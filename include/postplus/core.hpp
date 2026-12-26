#pragma once
#include <postplus/network.hpp>
#include <nlohmann/json.hpp>
#include <chrono>
#include <filesystem>
#include <functional>
#include <fstream>
#include <memory>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pace::http { class handler; }

namespace postplus {
using Json = nlohmann::json;
struct TcpListener {
    std::string name;
    int port;
    bool implicit_tls = false;
};
struct Config {
    Json values;
    std::filesystem::path source;
    static Config load(int argc, char** argv);
    static Config from_file(const std::filesystem::path& path);
    std::string text(const std::string& key, const std::string& fallback = "") const;
    int number(const std::string& key, int fallback) const;
    bool flag(const std::string& key, bool fallback = false) const;
    int port(const std::string& service) const;
    // TLS-only client listeners are omitted without credentials or at port 0.
    std::vector<TcpListener> listeners(const std::string& service) const;
    std::string token() const;
    std::string relay_password() const;
    // Preserve relay-only legacy installations until a mode is explicitly selected.
    std::string outbound_mode() const;
    std::string mail_hostname() const;
    // Primary domain first, followed by active hosted domains. Legacy
    // additional_domains remains readable until the next configuration save.
    std::vector<std::string> mail_domains() const;
    bool hosts_domain(std::string_view domain) const;
    bool local_address(std::string_view address) const;
};
std::string lower(std::string text);
std::string trim(std::string text);
bool valid_address(std::string_view value);
std::string random_hex(std::size_t bytes = 16);
bool secure_equal(std::string_view a, std::string_view b);
std::string base64_encode(std::string_view input);
std::string base64_decode(std::string_view input);
void configure_logging(const Config& config, const std::string& service);
void log(const std::string& service, const std::string& message, const std::string& level = "info");
Json read_logs(const Config& config, const std::string& service = "", const std::string& level = "", std::size_t limit = 100,
               const std::string& search = "", const std::string& cursor = "");

class SocketListener;
// Synchronous protocol facade over the shared PACE reactor, with absolute budgets.
class Connection {
public:
    explicit Connection(std::chrono::seconds timeout = std::chrono::seconds(30));
    ~Connection();
    tcp::endpoint peer_endpoint() const;
    void connect(const std::string& host, int port);
    void connect(const tcp::endpoint& endpoint);
    std::string line(std::size_t limit = 8192); // strips CRLF; requires CRLF
    std::string read(std::size_t count);
    // Wait without consuming input; polling timeout leaves the connection usable.
    bool wait_readable(std::chrono::milliseconds timeout);
    void write(std::string_view bytes);
    // Finish a plaintext response on the reactor, with bounded TCP input drain.
    // Call only after the complete request has been consumed.
    void write_and_close(std::string_view bytes);
    // Returns true after serving an h2 session, false for the HTTP/1.1 reader.
    bool start_https(const Config& config, pace::http::handler handler);
    void start_tls_server(const Config& config);
    void start_tls_client(const std::string& hostname);
    bool encrypted() const;
    void set_deadline(std::optional<std::chrono::steady_clock::time_point> deadline);
    void request_stop(); // Thread safe; active operation exits within its deadline.
    // Private readiness probes pin the configured leaf, independently of DNS/CA.
    void start_tls_pinned(const std::string& certificate_file);
private:
    friend class SocketListener;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
class SocketListener {
public:
    explicit SocketListener(const tcp::endpoint& endpoint);
    ~SocketListener();
    tcp::endpoint local_endpoint() const;
    void accept(Connection& connection, std::chrono::milliseconds timeout = std::chrono::seconds(30));
    void close();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
using Session = std::function<void(Connection&)>;
void serve_tcp(const Config& config, const std::string& service, Session handler, bool internal = false,
               std::function<bool()> stop_requested = {}, bool check_ip_bans = true);
using ListenerSession = std::function<void(Connection&, const TcpListener&)>;
void serve_tcp_listeners(const Config& config, const std::string& service, ListenerSession handler,
                         std::function<bool()> stop_requested = {});

struct HttpRequest {
    std::string method, path, body;
    std::map<std::string, std::string> headers;
    bool encrypted = false;
    bool peer_loopback = false;
    std::string peer_address;
};
struct HttpResponse {
    int status = 200;
    std::string content_type = "application/json; charset=utf-8";
    std::string body;
    std::map<std::string, std::string> headers;
    // An already-open private file keeps downloads bounded in memory and pins
    // the snapshot while a later backup replaces its on-disk name.
    std::shared_ptr<std::ifstream> file;
    std::uint64_t file_size = 0;
};
HttpResponse json_response(const Json& value, int status = 200);
using HttpHandler = std::function<HttpResponse(const HttpRequest&)>;
using HttpPreflight = std::function<std::optional<HttpResponse>(const HttpRequest&)>;
void serve_http(const Config& config, const std::string& service, HttpHandler handler, bool internal = true,
                HttpPreflight preflight = {}, std::function<bool()> stop_requested = {}, bool check_ip_bans = true);
void serve_rpc(const Config& config, const std::string& service, std::function<Json(const Json&)> handler);
Json rpc(const Config& config, const std::string& service, const Json& request,
         std::optional<std::chrono::steady_clock::time_point> deadline = {});
int service_main(const std::string& name, int argc, char** argv, std::function<void(const Config&)> run);
}
