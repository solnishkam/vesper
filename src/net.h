#pragma once
#include "common.h"

namespace vsp::net {

struct Url {
    bool        tls = true;
    std::wstring host;
    std::wstring path;
    u16         port = 0;
};

bool parse(const std::string& url, Url& out);

// Plain GET, returns the body (empty on any failure).
std::string get(const std::string& url, u32 timeout_ms);

// multipart/form-data POST with one file part. Response body in `response`.
bool post_file(const Url& u, const std::string& boundary,
               const std::vector<std::pair<std::string, std::string>>& fields,
               const std::wstring& file_path, const std::string& file_field,
               const std::string& file_name, const std::string& mime,
               u32 timeout_ms, std::string& response);

namespace tg {
    bool message(const std::string& token, const std::string& chat, const std::string& text);
    bool document(const std::string& token, const std::string& chat,
                  const std::string& caption, const std::wstring& zip_path);
}

} // namespace vsp::net