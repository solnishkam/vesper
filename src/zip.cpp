#include "zip.h"
#include "crypto.h"
#include "util.h"

namespace vsp::zip {

namespace {

struct Entry {
    std::string name;
    u32 crc = 0;
    u32 size = 0;
    u32 offset = 0;
};

#pragma pack(push, 1)
struct LocalHeader {
    u32 sig = 0x04034B50;
    u16 version = 20;
    u16 flags = 0x0800;   // UTF-8 names
    u16 method = 0;       // stored
    u16 time = 0;
    u16 date = 0;
    u32 crc = 0;
    u32 csize = 0;
    u32 usize = 0;
    u16 name_len = 0;
    u16 extra_len = 0;
};

struct CentralHeader {
    u32 sig = 0x02014B50;
    u16 made_by = 20;
    u16 version = 20;
    u16 flags = 0x0800;
    u16 method = 0;
    u16 time = 0;
    u16 date = 0;
    u32 crc = 0;
    u32 csize = 0;
    u32 usize = 0;
    u16 name_len = 0;
    u16 extra_len = 0;
    u16 comment_len = 0;
    u16 disk = 0;
    u16 int_attrs = 0;
    u32 ext_attrs = 0;
    u32 offset = 0;
};

struct Eocd {
    u32 sig = 0x06054B50;
    u16 disk = 0;
    u16 cd_disk = 0;
    u16 here = 0;
    u16 total = 0;
    u32 cd_size = 0;
    u32 cd_offset = 0;
    u16 comment_len = 0;
};
#pragma pack(pop)

struct Writer {
    HANDLE file = INVALID_HANDLE_VALUE;
    u32    pos = 0;
    size_t payload = 0;
    size_t budget = 0;
    std::vector<Entry> entries;

    bool write(const void* data, size_t len) {
        if (file == INVALID_HANDLE_VALUE) return false;
        size_t put = 0;
        while (put < len) {
            DWORD n = 0;
            if (!WriteFile(file, (const u8*)data + put, (DWORD)(len - put), &n, nullptr)) return false;
            if (!n) return false;
            put += n;
        }
        pos += (u32)len;
        return true;
    }
};

void dos_stamp(u16& time, u16& date) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    time = (u16)((st.wHour << 11) | (st.wMinute << 5) | (st.wSecond / 2));
    date = (u16)(((st.wYear - 1980) << 9) | (st.wMonth << 5) | st.wDay);
}

std::string rel_name(const std::wstring& root, const std::wstring& full) {
    std::wstring rel = full.substr(root.size());
    while (!rel.empty() && (rel.front() == L'\\' || rel.front() == L'/')) rel.erase(rel.begin());
    std::string out = narrow(rel);
    return replace_all(out, "\\", "/");
}

bool add_file(Writer& w, const std::wstring& root, const std::wstring& full) {
    u64 sz = fs::size(full);
    if (!sz || sz > (8u << 20)) return true;              // skip empties and monsters
    if (w.payload + sz > w.budget) return false;          // budget spent

    Byte data;
    if (!fs::read_file(full, data, (size_t)sz)) return true;

    Entry e;
    e.name = rel_name(root, full);
    if (e.name.empty()) return true;
    e.crc = crypto::crc32(data.data(), data.size());
    e.size = (u32)data.size();
    e.offset = w.pos;

    LocalHeader lh;
    dos_stamp(lh.time, lh.date);
    lh.crc = e.crc;
    lh.csize = lh.usize = e.size;
    lh.name_len = (u16)e.name.size();

    if (!w.write(&lh, sizeof lh)) return false;
    if (!w.write(e.name.data(), e.name.size())) return false;
    if (!w.write(data.data(), data.size())) return false;

    w.payload += data.size();
    w.entries.push_back(std::move(e));
    return true;
}

bool walk(Writer& w, const std::wstring& root, const std::wstring& dir, int depth) {
    if (depth > 10) return true;
    for (auto& name : fs::list_dir(dir, false)) {
        std::wstring full = fs::join(dir, name);
        if (fs::is_dir(full)) {
            if (!walk(w, root, full, depth + 1)) return false;
        } else {
            if (!add_file(w, root, full)) return false;
        }
    }
    return true;
}

} // namespace

static size_t g_last = 0;
size_t last_size() { return g_last; }

bool pack(const std::wstring& root, const std::wstring& out_path, size_t max_total) {
    g_last = 0;
    if (!fs::is_dir(root)) return false;

    Writer w;
    w.budget = max_total;

    w.file = CreateFileW(out_path.c_str(), GENERIC_WRITE, 0, nullptr,
                         CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (w.file == INVALID_HANDLE_VALUE) return false;
    VSP_DEFER(CloseHandle(w.file));

    bool ok = walk(w, root, root, 0);

    u32 cd_start = w.pos;
    for (auto& e : w.entries) {
        CentralHeader ch;
        dos_stamp(ch.time, ch.date);
        ch.crc = e.crc;
        ch.csize = ch.usize = e.size;
        ch.name_len = (u16)e.name.size();
        ch.offset = e.offset;
        ok = ok && w.write(&ch, sizeof ch);
        ok = ok && w.write(e.name.data(), e.name.size());
    }
    u32 cd_size = w.pos - cd_start;

    Eocd eo;
    eo.here = eo.total = (u16)w.entries.size();
    eo.cd_size = cd_size;
    eo.cd_offset = cd_start;
    ok = ok && w.write(&eo, sizeof eo);

    if (!ok) { w.file = INVALID_HANDLE_VALUE; return false; }
    g_last = w.payload;
    return true;
}

} // namespace vsp::zip