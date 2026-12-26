#include <postplus/core.hpp>
#include <postplus/process.hpp>
#include <postplus/trust.hpp>
#include <postplus/dkim.hpp>
#include <postplus/data_lock.hpp>
#include <postplus/domains.hpp>
#include <postplus/domain_tls.hpp>
#include <pace/http_client.hpp>
#include <pace/runtime/channel.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <limits>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

namespace postplus {
std::string lower(std::string value) {
    for (auto& c : value) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    return value;
}
std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    return value.substr(first, value.find_last_not_of(" \t\r\n") - first + 1);
}
bool valid_address(std::string_view value) {
    if (value.empty() || value.size() > 254) return false;
    const auto at = value.find('@');
    if (at == std::string_view::npos || at == 0 || at > 64 || at + 1 == value.size() || value.find('@', at + 1) != std::string_view::npos) return false;
    if (value.front() == '.' || value[at - 1] == '.' || value.find("..") != std::string_view::npos) return false;
    constexpr std::string_view local_symbols = ".!#$%&'*+-/=?^_`{|}~";
    for (std::size_t i = 0; i < at; ++i) {
        const auto c = value[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || local_symbols.find(c) != std::string_view::npos)) return false;
    }
    std::size_t label = 0;
    for (std::size_t i = at + 1; i < value.size(); ++i) {
        const auto c = value[i];
        if (c == '.') {
            if (!label || value[i - 1] == '-') return false;
            label = 0;
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
            if ((!label && c == '-') || ++label > 63) return false;
        }
    }
    return label && value.back() != '-';
}
std::string random_hex(std::size_t bytes) {
    if (!bytes || bytes > 1024) throw std::invalid_argument("invalid random length");
    std::vector<unsigned char> data(bytes);
    if (RAND_bytes(data.data(), static_cast<int>(bytes)) != 1) throw std::runtime_error("secure random generator failed");
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes * 2);
    for (auto byte : data) { result += hex[byte >> 4]; result += hex[byte & 15]; }
    return result;
}
bool secure_equal(std::string_view a, std::string_view b) {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}
std::string base64_encode(std::string_view input) {
    if (input.size() > static_cast<std::size_t>(std::numeric_limits<int>::max() / 2)) throw std::length_error("base64 input too large");
    std::string output(4 * ((input.size() + 2) / 3) + 1, '\0');
    const int size = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(output.data()), reinterpret_cast<const unsigned char*>(input.data()), static_cast<int>(input.size()));
    output.resize(static_cast<std::size_t>(size));
    return output;
}
std::string base64_decode(std::string_view input) {
    if (input.empty()) return {};
    if (input.size() % 4 != 0 || input.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) throw std::invalid_argument("invalid base64");
    std::size_t padding = 0;
    if (input.back() == '=') ++padding;
    if (input.size() > 1 && input[input.size() - 2] == '=') ++padding;
    for (std::size_t i = 0; i < input.size() - padding; ++i) {
        const char c = input[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/')) throw std::invalid_argument("invalid base64");
    }
    std::string output(input.size() / 4 * 3, '\0');
    const int size = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(output.data()), reinterpret_cast<const unsigned char*>(input.data()), static_cast<int>(input.size()));
    if (size < 0) throw std::invalid_argument("invalid base64");
    output.resize(static_cast<std::size_t>(size) - padding);
    if (base64_encode(output) != input) throw std::invalid_argument("noncanonical base64");
    return output;
}
Config Config::load(int argc, char** argv) {
    std::filesystem::path path = "config/postplus.json";
    std::filesystem::path snapshot;
    for (int i = 1; i < argc; ++i) {
        const std::string_view argument(argv[i]);
        if (argument == "--config" || argument == "--config-snapshot") {
            if (++i >= argc) throw std::invalid_argument(std::string(argument) + " requires a path");
            (argument == "--config" ? path : snapshot) = argv[i];
        }
    }
    if(!snapshot.empty()) {
#ifdef _WIN32
        const auto* control=_wgetenv(L"POSTPLUS_SUPERVISOR_CONTROL");
#else
        const auto* control=std::getenv("POSTPLUS_SUPERVISOR_CONTROL");
#endif
        if(!control || !*control) throw std::invalid_argument("Configuration snapshots require the native supervisor.");
        snapshot=std::filesystem::absolute(snapshot).lexically_normal();
        if(snapshot.parent_path()!=std::filesystem::absolute(std::filesystem::path(control)).lexically_normal())
            throw std::invalid_argument("Configuration snapshot does not belong to this supervisor.");
        require_plain_path(snapshot);
    }
    auto config = from_file(snapshot.empty() ? path : snapshot);
    // The native supervisor supplies an immutable snapshot whose filesystem
    // paths are already absolute. Administrative saves still target the live
    // configuration, while every restarted child uses the same validated data.
    if (!snapshot.empty()) config.source = std::filesystem::absolute(path).lexically_normal();
    return config;
}
Config Config::from_file(const std::filesystem::path& path) {
    Config config;
    config.source = std::filesystem::absolute(path);
    std::ifstream file(config.source);
    if (!file) throw std::runtime_error("cannot open config: " + config.source.string());
    file >> config.values;
    if (!config.values.is_object()) throw std::invalid_argument("config must be a JSON object");
    for (const auto* key : {"data_dir", "web_root", "tls_certificate", "tls_private_key", "log_dir", "service_token_file", "smarthost_password_file", "dkim_private_key"}) {
        auto value = config.text(key);
        if (value.empty()) continue;
        auto resolved = std::filesystem::path(value);
        if (resolved.is_relative()) resolved = config.source.parent_path() / resolved;
        config.values[key] = resolved.lexically_normal().string();
    }
    if (config.text("data_dir").empty()) config.values["data_dir"] = (config.source.parent_path() / "../data").lexically_normal().string();
    if (config.text("log_dir").empty()) config.values["log_dir"] = (std::filesystem::path(config.text("data_dir")) / "logs").string();
    if (config.text("tls_certificate").empty() != config.text("tls_private_key").empty()) throw std::invalid_argument("both TLS certificate and private key are required");
    normalize_domain_tls(config);
    if (config.values.contains("ports") && !config.values.at("ports").is_object()) throw std::invalid_argument("ports must be a JSON object");
    for (const auto* name : {"auth", "storage", "filter", "transfer", "smtp", "submission", "smtps", "pop3", "pop3s", "imap", "imaps", "web", "admin"})
        (void)config.port(name);
    if (config.number("max_message_bytes", 10485760) < 1024 || config.number("max_message_bytes", 10485760) > 100 * 1024 * 1024) throw std::invalid_argument("max_message_bytes must be 1024..104857600");
    if (config.number("max_connections", 32) < 1 || config.number("max_connections", 32) > 1024) throw std::invalid_argument("max_connections must be 1..1024");
    if (config.number("timeout_seconds", 30) < 1 || config.number("timeout_seconds", 30) > 300) throw std::invalid_argument("timeout_seconds must be 1..300");
    // Keep legacy readers (hostname derivation, supervisor probes and DKIM key
    // paths) consistent with the canonical domain set used for mail routing.
    config.values["domain"] = config.mail_domains().front();
    for (const auto* key : {"admin_hostname", "webmail_shared_hostname"}) {
        const auto host = lower(trim(config.text(key)));
        if (!host.empty() && !valid_address("postmaster@" + host)) throw std::invalid_argument(std::string("invalid ") + key);
        if (config.values.contains(key)) config.values[key] = host;
    }
    validate_webmail_hostnames(config);
    const auto outbound = config.outbound_mode();
    if (outbound != "disabled" && outbound != "direct" && outbound != "relay") throw std::invalid_argument("outbound_mode must be disabled, direct, or relay");
    const auto hostname = config.mail_hostname();
    if (!valid_address("postmaster@" + hostname)) throw std::invalid_argument("invalid mail_hostname");
    if (outbound == "relay" && config.text("smarthost_host").empty()) throw std::invalid_argument("relay mode requires smarthost_host");
    if (outbound == "direct" && (!valid_dkim_domain(hostname) || !valid_dkim_domain(config.text("domain")) || config.text("dkim_private_key").empty())) throw std::invalid_argument("direct delivery requires public mail_hostname, domain and dkim_private_key");
    if (!valid_dkim_selector(config.text("dkim_selector","postplus"))) throw std::invalid_argument("invalid dkim_selector");
    if (outbound=="direct" && config.text("domain").size()+config.text("dkim_selector","postplus").size()+12>253) throw std::invalid_argument("DKIM record name is too long");
    if (outbound=="direct" || (outbound=="relay" && !config.text("dkim_private_key").empty()))
        for (const auto& domain : config.mail_domains())
            if (!valid_dkim_record_name(domain,config.text("dkim_selector","postplus"))) throw std::invalid_argument("configured DKIM signing requires public mail domains and a valid selector");
    if (!config.text("dkim_private_key").empty()) (void)load_dkim_private_key(config.text("dkim_private_key"));
    const auto budget = config.number("direct_timeout_seconds",120);
    if (budget < 1 || budget > 300) throw std::invalid_argument("direct_timeout_seconds must be 1..300");
    const auto direct_tls = config.text("direct_tls","starttls");
    if (direct_tls != "starttls" && direct_tls != "required") throw std::invalid_argument("direct_tls must be starttls or required");
    const auto retry_age=config.number("delivery_max_age_seconds",432000);
    if (retry_age<60 || retry_age>604800) throw std::invalid_argument("delivery_max_age_seconds must be 60..604800");
    (void)config.token();
    return config;
}
std::string Config::text(const std::string& key, const std::string& fallback) const { return values.value(key, fallback); }
int Config::number(const std::string& key, int fallback) const { return values.value(key, fallback); }
bool Config::flag(const std::string& key, bool fallback) const { return values.value(key, fallback); }
std::string Config::outbound_mode() const { return text("outbound_mode", text("smarthost_host").empty() ? "disabled" : "relay"); }
std::string Config::mail_hostname() const {
    const auto domain = text("domain", "localhost");
    return text("mail_hostname", domain == "localhost" || lower(domain).starts_with("mail.") ? domain : "mail." + domain);
}
std::vector<std::string> Config::mail_domains() const {
    std::vector<std::string> result;
    std::set<std::string> distinct;
    auto append = [&](const std::string& input) {
        const auto domain = lower(trim(input));
        if (!valid_address("postmaster@" + domain)) throw std::invalid_argument("invalid mail domain");
        if (distinct.insert(domain).second) result.push_back(domain);
    };
    append(text("domain", "localhost"));
    const auto key = values.contains("mail_domains") ? "mail_domains" : "additional_domains";
    if (values.contains(key)) {
        const auto& additional = values.at(key);
        if (!additional.is_array()) throw std::invalid_argument(std::string(key) + " must be an array of domains");
        for (const auto& domain : additional) {
            if (!domain.is_string()) throw std::invalid_argument(std::string(key) + " must contain domain strings");
            append(domain.get<std::string>());
        }
    }
    return result;
}
bool Config::hosts_domain(std::string_view input) const {
    const auto domain = lower(std::string(input));
    const auto domains = mail_domains();
    return std::find(domains.begin(), domains.end(), domain) != domains.end();
}
bool Config::local_address(std::string_view address) const {
    return valid_address(address) && hosts_domain(address.substr(address.rfind('@') + 1));
}
int Config::port(const std::string& service) const {
    static const std::map<std::string, int> defaults{{"auth",18081},{"storage",18082},{"filter",18083},{"transfer",18084},{"smtp",25},{"submission",587},{"smtps",465},{"pop3",110},{"pop3s",995},{"imap",143},{"imaps",993},{"web",80},{"admin",8081}};
    int port_value = service == "web" && !text("tls_certificate").empty() ? 443 : defaults.at(service);
    const bool optional = service == "submission" || service == "smtps" || service == "pop3s" || service == "imaps";
    if (values.contains("ports") && values.at("ports").contains(service)) {
        const auto& value=values.at("ports").at(service);
        if(!value.is_number_integer() || (value.is_number_unsigned() && value.get<std::uint64_t>()>65535)) throw std::invalid_argument("invalid service port");
        const auto number=value.get<std::int64_t>();
        if(number<(optional?0:1) || number>65535) throw std::invalid_argument("invalid service port");
        port_value=static_cast<int>(number);
    }
    if (port_value < (optional ? 0 : 1) || port_value > 65535) throw std::invalid_argument("invalid service port");
    return port_value;
}
std::vector<TcpListener> Config::listeners(const std::string& service) const {
    std::vector<TcpListener> result{{service, port(service), false}};
    if (text("tls_certificate").empty() || text("tls_private_key").empty()) return result;
    auto add = [&](const char* name, bool implicit) { if (const auto value = port(name); value) result.push_back({name, value, implicit}); };
    if (service == "smtp") { add("submission", false); add("smtps", true); }
    else if (service == "pop3") add("pop3s", true);
    else if (service == "imap") add("imaps", true);
    return result;
}
std::string Config::token() const {
    const auto name = text("service_token_env", "POSTPLUS_SERVICE_TOKEN");
    const char* token_value = std::getenv(name.c_str());
    std::string result;
    if (token_value && *token_value) result = token_value;
    else if (!text("service_token_file").empty()) {
        auto path = std::filesystem::path(text("service_token_file"));
        if (path.is_relative()) path = source.parent_path() / path;
        if (std::filesystem::is_symlink(std::filesystem::symlink_status(path)) || !std::filesystem::is_regular_file(path) || std::filesystem::file_size(path) > 1024)
            throw std::runtime_error("invalid service token file");
        std::ifstream file(path,std::ios::binary);
        if (!file) throw std::runtime_error("cannot read service token file");
        result.assign(std::istreambuf_iterator<char>(file),std::istreambuf_iterator<char>());
        result = trim(result);
    } else throw std::runtime_error("set " + name + " or configure service_token_file");
    if (result.size() < 32 || result.size() > 1024 || result.find_first_of("\r\n\0",0,3) != std::string::npos) throw std::invalid_argument("invalid service token");
    return result;
}

std::string Config::relay_password() const {
    const auto name = text("smarthost_password_env", "POSTPLUS_SMARTHOST_PASSWORD");
    std::string result;
    if (const char* value = std::getenv(name.c_str()); value && *value) result = value;
    else if (!text("smarthost_password_file").empty()) {
        auto path = std::filesystem::path(text("smarthost_password_file"));
        if (path.is_relative()) path = source.parent_path() / path;
        const auto status = std::filesystem::symlink_status(path);
        if (!std::filesystem::is_regular_file(status) || std::filesystem::file_size(path) > 4096)
            throw std::runtime_error("invalid smarthost password file");
        std::ifstream file(path, std::ios::binary);
        if (!file) throw std::runtime_error("cannot read smarthost password file");
        result.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
        // Permit a text file's final newline while preserving password spaces.
        if (result.ends_with('\n')) result.pop_back();
        if (result.ends_with('\r')) result.pop_back();
    }
    if (result.size() > 4096 || result.find_first_of("\r\n\0", 0, 3) != std::string::npos)
        throw std::invalid_argument("invalid smarthost password");
    return result;
}

using ConnectionTimeout = NetworkTimeout;

namespace {
Json wire_encode(Json value) {
    if (value.is_object()) {
        if (value.contains("raw")) {
            value["raw_base64"] = base64_encode(value.at("raw").get<std::string>());
            value.erase("raw");
        }
        for (auto& item : value.items()) item.value() = wire_encode(std::move(item.value()));
    } else if (value.is_array()) for (auto& item : value) item = wire_encode(std::move(item));
    return value;
}
Json wire_decode(Json value) {
    if (value.is_object()) {
        if (value.contains("raw_base64")) {
            if (value.contains("raw")) throw std::invalid_argument("ambiguous raw encoding");
            value["raw"] = base64_decode(value.at("raw_base64").get<std::string>());
            value.erase("raw_base64");
        }
        for (auto& item : value.items()) item.value() = wire_decode(std::move(item.value()));
    } else if (value.is_array()) for (auto& item : value) item = wire_decode(std::move(item));
    return value;
}
std::size_t body_size(const std::map<std::string,std::string>& headers, std::size_t limit) {
    if (headers.contains("transfer-encoding")) throw std::invalid_argument("chunked transfer is unsupported");
    const auto it = headers.find("content-length");
    if (it == headers.end()) return 0;
    std::size_t size = 0;
    const auto [end, ec] = std::from_chars(it->second.data(), it->second.data() + it->second.size(), size);
    if (ec != std::errc{} || end != it->second.data() + it->second.size() || size > limit) throw std::length_error("invalid content length");
    return size;
}
std::map<std::string,std::string> read_headers(Connection& connection) {
    std::map<std::string,std::string> headers;
    std::size_t bytes = 0;
    for (int count = 0; count < 100; ++count) {
        auto line = connection.line();
        if (line.empty()) return headers;
        bytes += line.size();
        if (bytes > 32768) throw std::length_error("headers too large");
        const auto split = line.find(':');
        if (!split || split == std::string::npos) throw std::invalid_argument("invalid header");
        auto name = lower(line.substr(0, split));
        for (char c : name) if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) throw std::invalid_argument("invalid header name");
        auto value = trim(line.substr(split + 1));
        for (unsigned char c : value) if ((c < 32 && c != '\t') || c == 127) throw std::invalid_argument("invalid header value");
        if (!headers.emplace(name, value).second) throw std::invalid_argument("duplicate header");
    }
    throw std::length_error("too many headers");
}
std::size_t rpc_limit(const Config& config) {
    // JSON escaping may expand a raw mail byte to six bytes.
    return static_cast<std::size_t>(config.number("max_message_bytes", 10485760)) * 6 + 1048576;
}
void check_json_depth(std::string_view body) {
    bool quoted = false, escaped = false;
    int depth = 0;
    for (const char c : body) {
        if (quoted) {
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') quoted = false;
        } else if (c == '"') quoted = true;
        else if (c == '{' || c == '[') { if (++depth > 64) throw std::invalid_argument("JSON nesting limit exceeded"); }
        else if (c == '}' || c == ']') --depth;
    }
}
std::size_t request_limit(const Config& config, const std::string& service, bool internal, const HttpRequest& request) {
    std::size_t limit = rpc_limit(config);
    if (!internal) {
        limit = (request.path == "/api/send" || request.path == "/api/drafts") ? static_cast<std::size_t>(config.number("max_message_bytes",10485760)) * 2 + 16384 : 16384;
        if (service == "admin" && request.path == "/api/admin/config") limit = 1024 * 1024;
        if (service == "web" && request.path == "/api/setup") limit = 1024 * 1024;
        if (service == "web" && lower(request.path.substr(0,request.path.find('?'))) == "/autodiscover/autodiscover.xml") limit = 4096;
        if (request.method == "GET" || (request.method == "DELETE" && !(service == "admin" && request.path == "/api/admin/users"))) limit = 0;
    }
    return limit;
}

// Synchronous portal handlers may themselves perform RPC on the shared reactor.
// Never run them on that reactor. A cancelled stream leaves only owned work on
// the bounded pool, which joins before the portal and its callbacks are released.
template<class Function>
pace::task<std::invoke_result_t<Function>> http_work(WorkerPool& pool, Function work) {
    using Result = std::invoke_result_t<Function>;
    pace::channel<std::future<Result>> replies(*pace::io_context::current(), 1);
    auto job = std::make_shared<std::packaged_task<Result()>>(std::move(work));
    if (!pool.try_post([job, replies]() mutable {
        (*job)();
        (void)replies.try_send(job->get_future());
    }, 64)) throw std::runtime_error("HTTP workers busy");
    auto result = co_await replies.receive();
    co_return result->get();
}

pace::task<void> send_http2(WorkerPool& workers, pace::http::body_writer& writer, HttpResponse response) {
    pace::http::response head;
    head.status = response.status;
    head.content_type = std::move(response.content_type);
    head.headers.push_back({"x-content-type-options", "nosniff"});
    for (const auto& [name, value] : response.headers) {
        auto key = lower(name);
        if (key == "connection" || key == "transfer-encoding" || key == "content-length") continue;
        head.headers.push_back({key, value, key == "set-cookie"});
    }
    co_await writer.start(std::move(head), response.file ? response.file_size : response.body.size());
    if (response.file) {
        auto remaining = response.file_size;
        while (remaining) {
            const auto count = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, 65536));
            auto read_chunk = [file = response.file, count] {
                std::string bytes(count, '\0');
                if (!file->read(bytes.data(), static_cast<std::streamsize>(count))) throw std::runtime_error("backup download read failed");
                return bytes;
            };
            auto bytes = co_await http_work(workers, std::move(read_chunk));
            co_await writer.write(bytes);
            remaining -= count;
        }
    } else if (!response.body.empty()) co_await writer.write(response.body);
    co_await writer.finish();
}

pace::http::handler portal_http2(const Config& config, const std::string& service, WorkerPool& workers,
                                 const HttpPreflight& preflight, const HttpHandler& handler, ip::address peer) {
    return [&, peer](pace::http::request incoming, pace::http::body_reader& reader, pace::http::body_writer& writer) -> pace::task<void> {
        auto request = std::make_shared<HttpRequest>();
        request->encrypted = true;
        request->peer_address = peer.to_string();
        request->peer_loopback = peer.is_loopback();
        request->method = std::move(incoming.method);
        request->path = std::move(incoming.target);
        std::optional<HttpResponse> response;
        try {
            if (!request->path.starts_with('/') || request->method == "CONNECT") throw std::invalid_argument("invalid request target");
            for (const auto& field : incoming.headers) {
                if (!request->headers.emplace(lower(field.name), trim(field.value)).second)
                    throw std::invalid_argument("duplicate header");
            }
            if (!request->headers.contains("host")) throw std::invalid_argument("Host required");
            if (preflight) {
                auto check = [request, &preflight] { return preflight(*request); };
                response = co_await http_work(workers, std::move(check));
            }
            if (!response) {
                const auto limit = request_limit(config, service, false, *request);
                const auto declared = body_size(request->headers, limit);
                if (request->headers.contains("expect")) throw std::invalid_argument("Expect unsupported");
                for (;;) {
                    auto chunk = co_await reader.read();
                    if (chunk.empty()) break;
                    if (chunk.size() > limit - request->body.size()) throw std::length_error("request too large");
                    request->body.append(chunk);
                }
                if (!reader.trailers().empty() || (request->headers.contains("content-length") && declared != request->body.size()))
                    throw std::invalid_argument("invalid body");
                auto dispatch = [request, &handler] {
                    check_json_depth(request->body);
                    return handler(*request);
                };
                response = co_await http_work(workers, std::move(dispatch));
            }
        } catch (const std::length_error&) {
            response = json_response({{"ok",false},{"error","request too large"}}, 413);
        } catch (const std::invalid_argument&) {
            response = json_response({{"ok",false},{"error","invalid request"}}, 400);
        } catch (const Json::exception&) {
            response = json_response({{"ok",false},{"error","invalid JSON request"}}, 400);
        } catch (const std::exception&) {
            response = json_response({{"ok",false},{"error","service unavailable"}}, 503);
        }
        co_await send_http2(workers, writer, std::move(*response));
    };
}
void send_response(Connection& connection, const HttpResponse& response, bool complete_request = false) {
    static const std::map<int,std::string> reasons{{200,"OK"},{201,"Created"},{202,"Accepted"},{204,"No Content"},{400,"Bad Request"},{401,"Unauthorized"},{403,"Forbidden"},{404,"Not Found"},{405,"Method Not Allowed"},{409,"Conflict"},{413,"Payload Too Large"},{429,"Too Many Requests"},{500,"Internal Server Error"},{503,"Service Unavailable"}};
    const auto it = reasons.find(response.status);
    std::string out = "HTTP/1.1 " + std::to_string(response.status) + " " + (it == reasons.end() ? "Response" : it->second) + "\r\n";
    out += "Content-Type: " + response.content_type + "\r\nContent-Length: " + std::to_string(response.file ? response.file_size : response.body.size()) + "\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n";
    for (const auto& [name,value] : response.headers) {
        if (name.find_first_of("\r\n:") != std::string::npos || value.find_first_of("\r\n") != std::string::npos) throw std::invalid_argument("invalid response header");
        out += name + ": " + value + "\r\n";
    }
    out += "\r\n";
    // Small responses are already resident in memory. Send headers and body in
    // one operation to avoid an extra worker/reactor handoff and TCP write.
    // Large responses and backups retain their bounded streaming behavior.
    if (!response.file && response.body.size() <= 65536) {
        out += response.body;
        if (complete_request && !connection.encrypted()) connection.write_and_close(out);
        else connection.write(out);
        return;
    }
    connection.write(out);
    if (response.file) {
        std::array<char, 65536> buffer{};
        auto remaining = response.file_size;
        while (remaining) {
            const auto count = static_cast<std::streamsize>(std::min<std::uint64_t>(remaining, buffer.size()));
            if (!response.file->read(buffer.data(), count)) throw std::runtime_error("backup download read failed");
            connection.write(std::string_view(buffer.data(), static_cast<std::size_t>(count)));
            remaining -= static_cast<std::uint64_t>(count);
        }
    } else connection.write(response.body);
}
void reject_request(Connection& connection, const HttpRequest& request, const HttpResponse& response) {
    connection.set_deadline(std::nullopt);
    send_response(connection,response);
    // Consume a small already-sent body so closing does not reset the response on Windows.
    // Never drain an attacker-controlled large body or wait for a full normal timeout.
    try {
        const auto size = body_size(request.headers,8192);
        connection.set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds(1));
        (void)connection.read(size);
    } catch (const std::exception&) {}
}
}
HttpResponse json_response(const Json& value, int status) {
    return {status, "application/json; charset=utf-8", value.dump(-1, ' ', false, Json::error_handler_t::replace), {}};
}
void serve_http(const Config& config, const std::string& service, HttpHandler handler, bool internal, HttpPreflight preflight, std::function<bool()> stop_requested, bool check_ip_bans) {
    std::unique_ptr<WorkerPool> https_workers;
    if (!internal && !config.text("tls_certificate").empty())
        https_workers = std::make_unique<WorkerPool>(std::clamp(config.number("max_connections", 32), 1, 8));
    serve_tcp(config, service, [&](Connection& connection) {
        if (https_workers && connection.start_https(config, portal_http2(config, service, *https_workers,
                preflight, handler, connection.peer_endpoint().address()))) return;
        bool request_complete = false, response_started = false;
        try {
            connection.set_deadline(std::chrono::steady_clock::now() + std::chrono::seconds(config.number("timeout_seconds",30)));
            HttpRequest request;
            request.encrypted = connection.encrypted();
            const auto peer = connection.peer_endpoint().address();
            request.peer_address = peer.to_string();
            request.peer_loopback = peer.is_loopback();
            std::istringstream line(connection.line());
            std::string version, extra;
            if (!(line >> request.method >> request.path >> version) || line >> extra || version != "HTTP/1.1" || request.path.empty() || request.path.front() != '/') throw std::invalid_argument("invalid request line");
            request.headers = read_headers(connection);
            if (!request.headers.contains("host")) throw std::invalid_argument("Host required");
            if (internal) {
                const auto auth = request.headers.find("authorization");
                if (auth == request.headers.end() || !secure_equal(auth->second, "Bearer " + config.token())) {
                    reject_request(connection, request, json_response({{"ok",false},{"error","unauthorized"}}, 401));
                    return;
                }
            }
            if (preflight) {
                if (auto response = preflight(request)) { reject_request(connection,request,*response); return; }
            }
            const auto limit = request_limit(config, service, internal, request);
            const auto size = body_size(request.headers, limit);
            if (request.headers.contains("expect")) throw std::invalid_argument("Expect unsupported");
            request.body = connection.read(size);
            check_json_depth(request.body);
            request_complete = true;
            connection.set_deadline(std::nullopt);
            const auto response = handler(request);
            response_started = true;
            send_response(connection, response, true);
        } catch (const ConnectionTimeout&) {
            // A timed-out sender may keep transmitting. Closing unread input
            // can reset TCP and truncate a freshly started error response, so
            // stop at the request budget without writing any response bytes.
            if (!request_complete || response_started) return;
            connection.set_deadline(std::nullopt);
            send_response(connection, json_response({{"ok",false},{"error","service unavailable"}}, 503));
        } catch (const std::invalid_argument&) {
            connection.set_deadline(std::nullopt);
            send_response(connection, json_response({{"ok",false},{"error","invalid request"}}, 400));
        } catch (const Json::exception&) {
            connection.set_deadline(std::nullopt);
            send_response(connection, json_response({{"ok",false},{"error","invalid JSON request"}}, 400));
        } catch (const std::length_error&) {
            connection.set_deadline(std::nullopt);
            send_response(connection, json_response({{"ok",false},{"error","request too large"}}, 413));
        } catch (const std::exception&) {
            connection.set_deadline(std::nullopt);
            send_response(connection, json_response({{"ok",false},{"error","service unavailable"}}, 503));
        }
    }, internal, std::move(stop_requested), check_ip_bans);
}
void serve_rpc(const Config& config, const std::string& service, std::function<Json(const Json&)> handler) {
    serve_http(config, service, [handler](const HttpRequest& request) {
        if (request.method != "POST" || request.path != "/rpc") return json_response({{"ok",false},{"error","not found"}},404);
        const auto input = wire_decode(Json::parse(request.body));
        if (!input.is_object()) throw std::invalid_argument("object required");
        return json_response(wire_encode(handler(input)));
    });
}
namespace {
pace::task<pace::http::response> fetch_rpc(std::string url, pace::http::request request, std::size_t limit) {
    pace::http::pool_options options;
    options.h1.max_header_bytes = options.h2.max_header_bytes = 32768;
    options.h1.max_body_bytes = options.h2.max_body_bytes = limit;
    options.max_idle_connections = 0;
    pace::http::client client(*pace::io_context::current(), std::move(options));
    co_return co_await client.fetch(std::move(url), std::move(request));
}
}
Json rpc(const Config& config, const std::string& service, const Json& request,
         std::optional<std::chrono::steady_clock::time_point> deadline) {
    int timeout = service == "transfer" ? (config.outbound_mode()=="direct" ? config.number("direct_timeout_seconds",120) : config.number("smarthost_timeout_seconds",30)) + 10 : config.number("timeout_seconds",30);
    if(service=="filter") timeout=std::max(timeout,(!config.text("clamav_host").empty()?config.number("clamav_timeout_seconds",15):0)+(config.flag("rspamd_enabled")?config.number("rspamd_timeout_seconds",5):0)+5);
    pace::http::request outgoing;
    outgoing.method = "POST";
    outgoing.keep_alive = false;
    outgoing.headers = {{"Authorization", "Bearer " + config.token(), true}, {"Content-Type", "application/json"}};
    outgoing.body = wire_encode(request).dump();
    auto expires = std::chrono::steady_clock::now() + std::chrono::seconds(timeout);
    if (deadline) expires = std::min(expires, *deadline);
    const auto url = "http://127.0.0.1:" + std::to_string(config.port(service)) + "/rpc";
    const auto response = network_executor().run(fetch_rpc(url, std::move(outgoing), rpc_limit(config)), expires);
    if (response.version != "HTTP/1.1" || response.status != 200) throw std::runtime_error(service + " RPC unavailable (HTTP " + std::to_string(response.status) + ")");
    const auto result = wire_decode(Json::parse(response.body));
    if (!result.is_object() || !result.contains("ok") || !result.at("ok").is_boolean()) throw std::runtime_error("invalid RPC response");
    return result;
}
int service_main(const std::string& name, int argc, char** argv, std::function<void(const Config&)> run) {
    try {
        for (int i = 1; i < argc; ++i) if (std::string_view(argv[i]) == "--help") {
            std::cout << "PostPlus " << name << " " << POSTPLUS_VERSION << "\nUsage: postplus-" << name << " --config PATH\n";
            return 0;
        }
        const auto config = Config::load(argc, argv);
        configure_logging(config,name);
        log(name,"service starting");
        run(config);
        log(name,"service stopped");
        return 0;
    } catch (const std::exception& error) {
        log(name, error.what(), "error");
        return 1;
    }
}
}
