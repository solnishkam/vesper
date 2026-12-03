#include "util.h"
#include <tlhelp32.h>
#include <shlobj.h>
#include <wbemidl.h>

namespace vsp {

namespace fs {

static std::wstring known_folder(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &p))) return {};
    std::wstring out = p;
    CoTaskMemFree(p);
    return out;
}

static std::wstring env(const wchar_t* name) {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD n = GetEnvironmentVariableW(name, buf, (DWORD)std::size(buf));
    return (n && n < std::size(buf)) ? std::wstring(buf, n) : std::wstring();
}

std::wstring system32()      { return env(L"SystemRoot") + L"\\System32"; }
std::wstring windows_dir()   { return env(L"SystemRoot"); }
std::wstring local_appdata() { return env(L"LOCALAPPDATA"); }
std::wstring app_data()      { return env(L"APPDATA"); }
std::wstring user_profile()  { return env(L"USERPROFILE"); }
std::wstring program_files() { return env(L"ProgramFiles"); }
std::wstring program_files_x86() { return env(L"ProgramFiles(x86)"); }

std::wstring temp_dir() {
    std::wstring t = env(L"TEMP");
    if (t.empty()) t = env(L"TMP");
    if (t.empty()) t = known_folder(FOLDERID_LocalAppData) + L"\\Temp";
    return t;
}

std::wstring self_path() {
    wchar_t buf[MAX_PATH * 4]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)std::size(buf));
    return std::wstring(buf, n);
}

std::wstring self_dir() {
    std::wstring p = self_path();
    size_t s = p.find_last_of(L"\\/");
    return s == std::wstring::npos ? p : p.substr(0, s);
}

std::wstring join(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    if (b.empty()) return a;
    if (a.back() == L'\\' || a.back() == L'/') return a + b;
    return a + L"\\" + b;
}

std::wstring expand(const std::wstring& in) {
    wchar_t buf[4096]{};
    DWORD n = ExpandEnvironmentStringsW(in.c_str(), buf, (DWORD)std::size(buf));
    return (n && n <= std::size(buf)) ? std::wstring(buf, n - 1) : in;
}

bool exists(const std::wstring& p) {
    return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool is_dir(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

u64 size(const std::wstring& p) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &d)) return 0;
    return ((u64)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}

bool ensure_dir(const std::wstring& p) {
    if (p.empty()) return false;
    if (is_dir(p)) return true;
    std::wstring parent = p;
    size_t s = parent.find_last_of(L"\\/");
    if (s != std::wstring::npos && s > 2) ensure_dir(parent.substr(0, s));
    return CreateDirectoryW(p.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}

bool read_file(const std::wstring& p, Byte& out, size_t cap) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    VSP_DEFER(CloseHandle(h));

    LARGE_INTEGER li{};
    if (!GetFileSizeEx(h, &li)) return false;
    u64 total = (u64)li.QuadPart;
    if (cap && total > cap) total = cap;
    if (!total) { out.clear(); return true; }

    out.assign((size_t)total, 0);
    size_t got = 0;
    while (got < out.size()) {
        DWORD n = 0;
        if (!ReadFile(h, out.data() + got, (DWORD)(out.size() - got), &n, nullptr)) return false;
        if (!n) break;
        got += n;
    }
    out.resize(got);
    return true;
}

bool write_file(const std::wstring& p, const void* data, size_t len) {
    ensure_dir(p.substr(0, p.find_last_of(L"\\/")));
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    VSP_DEFER(CloseHandle(h));
    size_t put = 0;
    while (put < len) {
        DWORD n = 0;
        if (!WriteFile(h, (const u8*)data + put, (DWORD)(len - put), &n, nullptr)) return false;
        if (!n) break;
        put += n;
    }
    return put == len;
}

bool append_text(const std::wstring& p, std::string_view text) {
    ensure_dir(p.substr(0, p.find_last_of(L"\\/")));
    HANDLE h = CreateFileW(p.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    VSP_DEFER(CloseHandle(h));
    DWORD n = 0;
    return WriteFile(h, text.data(), (DWORD)text.size(), &n, nullptr) != 0;
}

bool copy_shared(const std::wstring& src, const std::wstring& dst, size_t cap) {
    Byte buf;
    if (!read_file(src, buf, cap)) return false;
    return write_file(dst, buf.data(), buf.size());
}

bool remove_file(const std::wstring& p) {
    SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
    return DeleteFileW(p.c_str()) != 0;
}

bool remove_tree(const std::wstring& p) {
    for (auto& child : list_dir(p, false)) {
        std::wstring full = join(p, child);
        if (is_dir(full)) remove_tree(full);
        else remove_file(full);
    }
    return RemoveDirectoryW(p.c_str()) != 0;
}

bool timestomp(const std::wstring& target, const std::wstring& template_file) {
    HANDLE t = CreateFileW(template_file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (t == INVALID_HANDLE_VALUE) return false;
    VSP_DEFER(CloseHandle(t));

    FILETIME c, a, w;
    if (!GetFileTime(t, &c, &a, &w)) return false;

    HANDLE d = CreateFileW(target.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (d == INVALID_HANDLE_VALUE) return false;
    VSP_DEFER(CloseHandle(d));
    return SetFileTime(d, &c, &a, &w) != 0;
}

std::vector<std::wstring> list_dir(const std::wstring& p, bool dirs_only) {
    std::vector<std::wstring> out;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(join(p, L"*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return out;
    VSP_DEFER(FindClose(h));

    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (dirs_only && !(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        out.push_back(name);
    } while (FindNextFileW(h, &fd));
    return out;
}

} // namespace fs

namespace reg {

bool set_str(HKEY root, const std::wstring& key, const std::wstring& name, const std::wstring& value) {
    HKEY h{};
    if (RegCreateKeyExW(root, key.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &h, nullptr) != ERROR_SUCCESS)
        return false;
    VSP_DEFER(RegCloseKey(h));
    return RegSetValueExW(h, name.empty() ? nullptr : name.c_str(), 0, REG_SZ,
                          (const BYTE*)value.c_str(),
                          (DWORD)((value.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

bool set_expand(HKEY root, const std::wstring& key, const std::wstring& name, const std::wstring& value) {
    HKEY h{};
    if (RegCreateKeyExW(root, key.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &h, nullptr) != ERROR_SUCCESS)
        return false;
    VSP_DEFER(RegCloseKey(h));
    return RegSetValueExW(h, name.c_str(), 0, REG_EXPAND_SZ, (const BYTE*)value.c_str(),
                          (DWORD)((value.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

std::wstring get_str(HKEY root, const std::wstring& key, const std::wstring& name) {
    HKEY h{};
    if (RegOpenKeyExW(root, key.c_str(), 0, KEY_QUERY_VALUE, &h) != ERROR_SUCCESS) return {};
    VSP_DEFER(RegCloseKey(h));

    DWORD type = 0, bytes = 0;
    if (RegQueryValueExW(h, name.empty() ? nullptr : name.c_str(), nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS)
        return {};
    if (type != REG_SZ && type != REG_EXPAND_SZ) return {};

    std::wstring out(bytes / sizeof(wchar_t) + 1, L'\0');
    if (RegQueryValueExW(h, name.empty() ? nullptr : name.c_str(), nullptr, &type,
                         (BYTE*)out.data(), &bytes) != ERROR_SUCCESS)
        return {};
    out.resize(wcslen(out.c_str()));
    return out;
}

bool del_value(HKEY root, const std::wstring& key, const std::wstring& name) {
    HKEY h{};
    if (RegOpenKeyExW(root, key.c_str(), 0, KEY_SET_VALUE, &h) != ERROR_SUCCESS) return false;
    VSP_DEFER(RegCloseKey(h));
    return RegDeleteValueW(h, name.c_str()) == ERROR_SUCCESS;
}

bool del_key(HKEY root, const std::wstring& key) {
    return RegDeleteKeyW(root, key.c_str()) == ERROR_SUCCESS;
}

} // namespace reg

namespace proc {

std::vector<Entry> snapshot() {
    std::vector<Entry> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    VSP_DEFER(CloseHandle(snap));

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof pe;
    if (!Process32FirstW(snap, &pe)) return out;
    do { out.push_back({ pe.th32ProcessID, pe.szExeFile }); } while (Process32NextW(snap, &pe));
    return out;
}

std::wstring capture(const std::wstring& cmdline, u32 timeout_ms) {
    SECURITY_ATTRIBUTES sa{ sizeof sa, nullptr, TRUE };
    HANDLE r{}, w{};
    if (!CreatePipe(&r, &w, &sa, 65536)) return {};
    VSP_DEFER(CloseHandle(r));

    STARTUPINFOW si{};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = w;
    si.hStdError = w;
    si.hStdInput = nullptr;

    PROCESS_INFORMATION pi{};
    std::wstring mutable_cmd = cmdline;
    if (!CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(w);
        return {};
    }
    CloseHandle(w);
    VSP_DEFER(CloseHandle(pi.hProcess));
    VSP_DEFER(CloseHandle(pi.hThread));

    std::string out;
    u64 deadline = GetTickCount64() + timeout_ms;
    char buf[4096];
    while (GetTickCount64() < deadline) {
        DWORD avail = 0;
        if (!PeekNamedPipe(r, nullptr, 0, nullptr, &avail, nullptr)) break;
        if (avail) {
            DWORD n = 0;
            if (!ReadFile(r, buf, (DWORD)std::min<size_t>(sizeof buf, avail), &n, nullptr) || !n) break;
            out.append(buf, n);
        } else if (WaitForSingleObject(pi.hProcess, 50) == WAIT_OBJECT_0) {
            while (ReadFile(r, buf, sizeof buf, &avail, nullptr) && avail) out.append(buf, avail);
            break;
        }
    }
    return widen(out);
}

} // namespace proc

namespace wmi {

static bool g_init = false;
static bool g_ok   = false;

bool available() { return g_ok; }

static std::wstring variant_to_string(const VARIANT& v) {
    if (v.vt == VT_BSTR) return v.bstrVal ? v.bstrVal : L"";
    if (v.vt == (VT_ARRAY | VT_BSTR) && v.parray) {
        std::wstring out;
        SAFEARRAY* a = v.parray;
        BSTR* data = nullptr;
        if (FAILED(SafeArrayAccessData(a, (void**)&data))) return {};
        for (LONG i = a->rgsabound[0].lLbound; i <= a->rgsabound[0].cElements - 1; ++i) {
            if (data[i]) { if (!out.empty()) out += L","; out += data[i]; }
        }
        SafeArrayUnaccessData(a);
        return out;
    }
    if (v.vt == VT_I4)  return std::to_wstring(v.lVal);
    if (v.vt == VT_UI4) return std::to_wstring(v.ulVal);
    if (v.vt == VT_I2)  return std::to_wstring(v.iVal);
    if (v.vt == VT_BOOL) return v.boolVal ? L"1" : L"0";
    if (v.vt == VT_NULL || v.vt == VT_EMPTY) return {};
    return {};
}

bool query(const wchar_t* ns, const wchar_t* wql,
           const std::vector<std::wstring>& props, std::vector<Row>& rows) {
    if (!g_init) {
        g_init = true;
        HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (hr == RPC_E_CHANGED_MODE) CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        g_ok = true;
        CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                             RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
    }
    if (!g_ok) return false;

    IWbemLocator* loc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                IID_IWbemLocator, (void**)&loc)) || !loc)
        return false;
    VSP_DEFER(loc->Release());

    IWbemServices* svc = nullptr;
    if (FAILED(loc->ConnectServer(_bstr_t(ns), nullptr, nullptr, nullptr, 0,
                                  nullptr, nullptr, &svc)) || !svc)
        return false;
    VSP_DEFER(svc->Release());

    CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                      RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);

    IEnumWbemClassObject* en = nullptr;
    if (FAILED(svc->ExecQuery(_bstr_t(L"WQL"), _bstr_t(wql),
                              WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                              nullptr, &en)) || !en)
        return false;
    VSP_DEFER(en->Release());

    for (;;) {
        IWbemClassObject* obj = nullptr;
        ULONG got = 0;
        if (en->Next(3000, 1, &obj, &got) != S_OK || !got || !obj) break;

        Row row;
        for (auto& p : props) {
            VARIANT v;
            VariantInit(&v);
            if (SUCCEEDED(obj->Get(p.c_str(), 0, &v, nullptr, nullptr)))
                row[p] = variant_to_string(v);
            VariantClear(&v);
        }
        rows.push_back(std::move(row));
        obj->Release();
    }
    return true;
}

} // namespace wmi

bool is_admin() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    VSP_DEFER(CloseHandle(tok));
    TOKEN_ELEVATION el{};
    DWORD n = 0;
    if (!GetTokenInformation(tok, TokenElevation, &el, sizeof el, &n)) return false;
    return el.TokenIsElevated != 0;
}

HANDLE single_instance(const std::string& tag) {
    std::string name = "Global\\" + tag;
    HANDLE h = CreateMutexW(nullptr, FALSE, widen(name).c_str());
    if (h && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(h);
        return nullptr;
    }
    return h;
}

std::wstring computer_name() {
    wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD n = (DWORD)std::size(buf);
    return GetComputerNameW(buf, &n) ? std::wstring(buf, n) : std::wstring();
}

std::wstring user_name() {
    wchar_t buf[256]{};
    DWORD n = (DWORD)std::size(buf);
    return GetUserNameW(buf, &n) ? std::wstring(buf, n ? n - 1 : 0) : std::wstring();
}

std::wstring domain_name() {
    wchar_t buf[256]{};
    DWORD n = (DWORD)std::size(buf);
    return GetComputerNameExW(ComputerNameDnsDomain, buf, &n) ? std::wstring(buf, n) : std::wstring();
}

std::string clipboard_text() {
    if (!OpenClipboard(nullptr)) return {};
    VSP_DEFER(CloseClipboard());
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    if (!h) return {};
    auto* p = (const wchar_t*)GlobalLock(h);
    if (!p) return {};
    std::string out = narrow(p);
    GlobalUnlock(h);
    return out;
}

std::wstring exe_from_pid(u32 pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    VSP_DEFER(CloseHandle(h));
    wchar_t buf[MAX_PATH]{};
    DWORD n = (DWORD)std::size(buf);
    if (!QueryFullProcessImageNameW(h, 0, buf, &n)) return {};
    std::wstring full(buf, n);
    size_t s = full.find_last_of(L"\\/");
    return s == std::wstring::npos ? full : full.substr(s + 1);
}

} // namespace vsp