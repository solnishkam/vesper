#pragma once
#include "common.h"
#include <map>

namespace vsp {

// ------------------------------------------------------------------- paths
namespace fs {
    std::wstring system32();
    std::wstring windows_dir();
    std::wstring local_appdata();
    std::wstring app_data();
    std::wstring temp_dir();
    std::wstring user_profile();
    std::wstring program_files();
    std::wstring program_files_x86();
    std::wstring self_path();
    std::wstring self_dir();
    std::wstring join(const std::wstring& a, const std::wstring& b);
    std::wstring expand(const std::wstring& in);

    bool exists(const std::wstring& p);
    bool is_dir(const std::wstring& p);
    u64  size(const std::wstring& p);
    bool ensure_dir(const std::wstring& p);
    bool read_file(const std::wstring& p, Byte& out, size_t cap = 0);
    bool write_file(const std::wstring& p, const void* data, size_t len);
    bool append_text(const std::wstring& p, std::string_view text);
    bool copy_shared(const std::wstring& src, const std::wstring& dst, size_t cap = 0);
    bool remove_file(const std::wstring& p);
    bool remove_tree(const std::wstring& p);
    bool timestomp(const std::wstring& target, const std::wstring& template_file);
    std::vector<std::wstring> list_dir(const std::wstring& p, bool dirs_only = false);
}

// ---------------------------------------------------------------- registry
namespace reg {
    bool set_str(HKEY root, const std::wstring& key, const std::wstring& name, const std::wstring& value);
    bool set_expand(HKEY root, const std::wstring& key, const std::wstring& name, const std::wstring& value);
    std::wstring get_str(HKEY root, const std::wstring& key, const std::wstring& name);
    bool del_value(HKEY root, const std::wstring& key, const std::wstring& name);
    bool del_key(HKEY root, const std::wstring& key);
}

// ------------------------------------------------------------------ process
namespace proc {
    struct Entry { u32 pid; std::wstring name; };
    std::vector<Entry> snapshot();
    std::wstring capture(const std::wstring& cmdline, u32 timeout_ms = 15000);
}

// ---------------------------------------------------------------------- WMI
namespace wmi {
    using Row = std::map<std::wstring, std::wstring>;
    bool query(const wchar_t* ns, const wchar_t* wql,
               const std::vector<std::wstring>& props, std::vector<Row>& rows);
    bool available();
}

// --------------------------------------------------------------------- misc
bool is_admin();
HANDLE single_instance(const std::string& tag);
std::wstring computer_name();
std::wstring user_name();
std::wstring domain_name();
std::string clipboard_text();
std::wstring exe_from_pid(u32 pid);

} // namespace vsp