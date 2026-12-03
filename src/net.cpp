#include "net.h"
#include "cfg.h"
#include "util.h"

#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")

namespace vsp::net {

namespace {

struct Handle {
    HINTERNET h = nullptr;
    ~Handle() { if (h) WinHttpCloseHandle(h); }
    operator HINTERNET() const { return h; }
    HINTERNET* operator&() { return &h; }
    explicit operator bool() const { return h != nullptr; }
};

Handle open_session(u32 timeout_ms) {
    Handle s;
    s.h = WinHttpOpen(widen(CFG_HTTP_UA).c_str(),
                      WINHTTP_ACCESS_TYPE_NO_PROXY,
                      WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s) return s;

    WinHttpSetTimeouts(s, (int)timeout_ms, (int)timeout_ms, (int)timeout_ms, (int)timeout_ms);

    DWORD no_redirect = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(s, WINHTTP_OPTION_DISABLE_FEATURE, &no_redirect, sizeof no_redirect);

    DWORD tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    WinHttpSetOption(s, WINHTTP_OPTION_SECURE_PROTOCOLS, &tls, sizeof tls);

    return s;
}

bool read_all(HINTERNET req, std::string& out) {
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(req, &avail)) return !out.empty();
        if (!avail) return true;

        std::string chunk(avail, '\0');
        DWORD got = 0;
        if (!WinHttpReadData(req, chunk.data(), avail, &got)) return !out.empty();
        if (!got) return true;
        chunk.resize(got);
        out += chunk;
        if (out.size() > (1u << 20)) return true;
    }
}

} // namespace

bool parse(const std::string& url, Url& out) {
    std::string rest;
    if (starts_with_ci(url, "https://")) { out.tls = true; rest = url.substr(8); }
    else if (starts_with_ci(url, "http://")) { out.tls = false; rest = url.substr(7); }
    else return false;

    size_t slash = rest.find('/');
    std::string hostport = rest.substr(0, slash);
    out.path = slash == std::string::npos ? L"/" : widen(rest.substr(slash));

    size_t colon = hostport.find(':');
    if (colon != std::string::npos) {
        out.port = (u16)atoi(hostport.c_str() + colon + 1);
        hostport = hostport.substr(0, colon);
    } else {
        out.port = out.tls ? 443 : 80;
    }

    out.host = widen(hostport);
    return !out.host.empty();
}

std::string get(const std::string& url, u32 timeout_ms) {
    Url u;
    if (!parse(url, u)) return {};

    Handle session = open_session(timeout_ms);
    if (!session) return {};

    Handle conn;
    conn.h = WinHttpConnect(session, u.host.c_str(), u.port, 0);
    if (!conn) return {};

    Handle req;
    req.h = WinHttpOpenRequest(conn, L"GET", u.path.c_str(), nullptr,
                               WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                               u.tls ? WINHTTP_FLAG_SECURE : 0);
    if (!req) return {};

    if (!WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0))
        return {};
    if (!WinHttpReceiveResponse(req, nullptr)) return {};

    std::string body;
    read_all(req, body);
    return body;
}

bool post_file(const Url& u, const std::string& boundary,
               const std::vector<std::pair<std::string, std::string>>& fields,
               const std::wstring& file_path, const std::string& file_field,
               const std::string& file_name, const std::string& mime,
               u32 timeout_ms, std::string& response) {
    Byte file;
    if (!fs::read_file(file_path, file, CFG_MAX_DOC_BYTES)) return false;

    std::string body;
    for (auto& [name, value] : fields) {
        body += "--" + boundary + "\r\n";
        body += "Content-Disposition: form-data; name=\"" + name + "\"\r\n\r\n";
        body += value + "\r\n";
    }
    body += "--" + boundary + "\r\n";
    body += "Content-Disposition: form-data; name=\"" + file_field +
            "\"; filename=\"" + file_name + "\"\r\n";
    body += "Content-Type: " + mime + "\r\n\r\n";
    body.append((const char*)file.data(), file.size());
    body += "\r\n--" + boundary + "--\r\n";

    Handle session = open_session(timeout_ms);
    if (!session) return false;

    Handle conn;
    conn.h = WinHttpConnect(session, u.host.c_str(), u.port, 0);
    if (!conn) return false;

    Handle req;
    req.h = WinHttpOpenRequest(conn, L"POST", u.path.c_str(), nullptr,
                               WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                               u.tls ? WINHTTP_FLAG_SECURE : 0);
    if (!req) return false;

    std::wstring headers = L"Content-Type: multipart/form-data; boundary=" + widen(boundary);
    if (!WinHttpSendRequest(req, headers.c_str(), (DWORD)-1L,
                            (void*)body.data(), (DWORD)body.size(),
                            (DWORD)body.size(), 0))
        return false;
    if (!WinHttpReceiveResponse(req, nullptr)) return false;

    DWORD status = 0, len = sizeof status;
    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &len, WINHTTP_NO_HEADER_INDEX);

    read_all(req, response);
    return status == 200 && response.find("\"ok\":true") != std::string::npos;
}

namespace tg {

namespace {
    std::string api(const std::string& token, const char* method) {
        return "https://" + std::string(CFG_API_HOST) + "/bot" + token + "/" + method;
    }
}

bool message(const std::string& token, const std::string& chat, const std::string& text) {
    Url u;
    if (!parse(api(token, "sendMessage"), u)) return false;

    std::string boundary = "----vsp" + rand_hex(12);
    std::string response;
    return post_file(u, boundary,
                     { { "chat_id", chat }, { "text", text },
                       { "parse_mode", "HTML" }, { "disable_web_page_preview", "true" } },
                     L"", "document", "", "application/octet-stream", 15000, response);
}

bool document(const std::string& token, const std::string& chat,
              const std::string& caption, const std::wstring& zip_path) {
    Url u;
    if (!parse(api(token, "sendDocument"), u)) return false;

    std::string name = narrow(zip_path.substr(zip_path.find_last_of(L"\\/") + 1));
    std::string cap = caption.size() > 900 ? caption.substr(0, 900) + "..." : caption;

    std::string boundary = "----vsp" + rand_hex(12);
    std::string response;
    return post_file(u, boundary,
                     { { "chat_id", chat }, { "caption", cap }, { "parse_mode", "HTML" } },
                     zip_path, "document", name, "application/zip", 60000, response);
}

} // namespace tg

} // namespace vsp::net