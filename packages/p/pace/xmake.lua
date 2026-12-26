-- Adapted from https://github.com/TabNahida/repo-xmake, MIT license: ../../LICENSE.
-- Pins the checksum-verified official PACE v1.3.3 release.
package("pace")
    set_homepage("https://github.com/TabNahida/PACE")
    set_description("Parallel Async Coroutine Engine: C++20 coroutine networking from sockets to HTTP/3.")
    set_license("MIT")

    add_urls("https://github.com/TabNahida/PACE/archive/refs/tags/v$(version).tar.gz",
             "https://github.com/TabNahida/PACE.git")
    add_versions("1.3.3", "1728ec18ebe232e26c8fcb35ed6f80149dc0c88477555bcd3cdd847df6f76ef5")

    add_configs("shared", {description = "Build shared libraries.", default = false, type = "boolean", readonly = true})
    add_configs("http2", {description = "Build the unified HTTP/1 and HTTP/2 client and servers.", default = true, type = "boolean", readonly = true})
    add_deps("openssl3 3.5.7")
    add_defines("PACE_HAS_HTTP_CLIENT", "PACE_HAS_HTTP1", "PACE_HAS_HTTP2", "PACE_HAS_DOH", "PACE_HAS_TLS", "PACE_HAS_CRYPTO", "PACE_HAS_DNS", "PACE_HAS_DNS_ENCRYPTED")
    -- Keep static dependents before their dependencies (upstream xmake/targets.lua).
    add_links("pace_http_client", "pace_http1", "pace_dns_encrypted", "pace_http2", "pace_http", "pace_tls", "pace_crypto",
              "pace_dns", "pace_net", "pace_runtime")

    on_load(function (package)
        if package:is_plat("windows", "mingw") then
            package:add("syslinks", "ws2_32", "bcrypt", "crypt32", "iphlpapi", "advapi32")
            package:add("defines", "WIN32_LEAN_AND_MEAN", "NOMINMAX", "_WIN32_WINNT=0x0A00")
        else
            package:add("syslinks", "pthread")
            if package:is_plat("macosx") then
                package:add("syslinks", "resolv")
                package:add("frameworks", "Security", "SystemConfiguration", "CoreFoundation")
            end
        end
    end)

    on_install("linux", "macosx", "bsd", "windows", "mingw", function (package)
        import("package.tools.xmake").install(package, {
            cxxstandard = "cxx20", tests = false, examples = false,
            http1 = true, http2 = true, http_client = true, tls = true, dns = true, websocket = false
        })
    end)

    on_test(function (package)
        assert(package:check_cxxsnippets({test = [[
            #include <pace/pace.hpp>
            #include <pace/http_client.hpp>
            #include <pace/http2.hpp>
            void test() {
                pace::io_context io;
                pace::dns::resolver lookup(io);
                pace::http::client client(io);
                auto request = client.get("http://127.0.0.1:8080/");
                pace::http2::server_options h2;
            }
        ]]}, {configs = {languages = "c++20"}}))
    end)
