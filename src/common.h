#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <shellapi.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace vsp {

using u8   = uint8_t;
using u16  = uint16_t;
using u32  = uint32_t;
using u64  = uint64_t;
using i64  = int64_t;
using Byte = std::vector<u8>;

constexpr u32 kBuildSeed = 0x9E3779B9u;

// ============================================================ string obfuscation
// Literals are encrypted at compile time, so only ciphertext lands in .rdata.
// Decryption happens on demand into a thread-local ring buffer; plaintext never
// survives longer than the ring.

template <u32 SEED, size_t N>
struct XEnc {
    char d[N];

    static constexpr char k(size_t i) {
        u32 x = SEED ^ (u32)(i * 0x9E3779B9u);
        x ^= x >> 13; x *= 0x85EBCA6Bu; x ^= x >> 11;
        return (char)(x & 0xFF);
    }

    constexpr explicit XEnc(const char (&s)[N]) {
        for (size_t i = 0; i < N; ++i) d[i] = (char)(s[i] ^ k(i));
    }

    constexpr size_t size() const { return N; }

    const char* decrypt() const {
        struct Ring { char s[16][320]; int i = 0; };
        static thread_local Ring ring;
        char* slot = ring.s[ring.i = (ring.i + 1) & 15];
        for (size_t j = 0; j < N && j < 319; ++j) slot[j] = (char)(d[j] ^ k(j));
        slot[N < 319 ? N : 319] = 0;
        return slot;
    }
};

template <u32 SEED, size_t N>
constexpr XEnc<SEED, N> make_xenc(const char (&s)[N]) { return XEnc<SEED, N>(s); }

#define XS(s)  (make_xenc<((__COUNTER__ + 1) * 2654435761u) ^ kBuildSeed>(s).decrypt())

// Wide variant, same scheme, wchar_t element granularity.
template <u32 SEED, size_t N>
struct XEncW {
    wchar_t d[N];

    static constexpr wchar_t k(size_t i) {
        u32 x = (SEED ^ (u32)(i * 0x85EBCA6Bu)) + 0x7F4A7C15u;
        x ^= x >> 15; x *= 0xC2B2AE35u; x ^= x >> 13;
        return (wchar_t)(x & 0xFFFF);
    }

    constexpr explicit XEncW(const wchar_t (&s)[N]) {
        for (size_t i = 0; i < N; ++i) d[i] = (wchar_t)(s[i] ^ k(i));
    }

    const wchar_t* decrypt() const {
        struct Ring { wchar_t s[16][320]; int i = 0; };
        static thread_local Ring ring;
        wchar_t* slot = ring.s[ring.i = (ring.i + 1) & 15];
        for (size_t j = 0; j < N && j < 319; ++j) slot[j] = (wchar_t)(d[j] ^ k(j));
        slot[N < 319 ? N : 319] = 0;
        return slot;
    }
};

template <u32 SEED, size_t N>
constexpr XEncW<SEED, N> make_xencw(const wchar_t (&s)[N]) { return XEncW<SEED, N>(s); }

#define XSW(s) (make_xencw<((__COUNTER__ + 1) * 2246822519u) ^ kBuildSeed>(s).decrypt())

// ================================================================ hash helpers
constexpr u32 fnv1a(const char* s) {
    u32 h = 2166136261u;
    while (*s) { h ^= (u8)*s++; h *= 16777619u; }
    return h;
}

constexpr u32 fnv1a_w(const wchar_t* s) {
    u32 h = 2166136261u;
    while (*s) { h ^= (u8)(*s++ & 0xFF); h *= 16777619u; }
    return h;
}

constexpr u32 fnv1a_n(const char* s, size_t n) {
    u32 h = 2166136261u;
    for (size_t i = 0; i < n; ++i) { h ^= (u8)s[i]; h *= 16777619u; }
    return h;
}

constexpr u32 operator""_h(const char* s, size_t n) { return fnv1a_n(s, n); }

// ================================================================== conversions
inline std::wstring widen(std::string_view s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n);
    return out;
}

inline std::string narrow(std::wstring_view s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n, nullptr, nullptr);
    return out;
}

inline std::string to_lower(std::string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

inline std::string to_upper(std::string s) {
    for (auto& c : s) c = (char)toupper((unsigned char)c);
    return s;
}

inline std::string trim(std::string s) {
    size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    size_t e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

inline std::vector<std::string> split(std::string_view s, char sep) {
    std::vector<std::string> out;
    size_t start = 0, pos;
    while ((pos = s.find(sep, start)) != std::string_view::npos) {
        out.emplace_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    out.emplace_back(s.substr(start));
    return out;
}

inline bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    return true;
}

inline bool starts_with_ci(std::string_view s, std::string_view p) {
    return s.size() >= p.size() && iequals(s.substr(0, p.size()), p);
}

inline bool ends_with_ci(std::string_view s, std::string_view p) {
    return s.size() >= p.size() && iequals(s.substr(s.size() - p.size()), p);
}

// ====================================================================== base64
inline const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

inline std::string b64_encode(const u8* d, size_t n) {
    std::string out;
    out.reserve(((n + 2) / 3) * 4);
    for (size_t i = 0; i < n; i += 3) {
        u32 v = (u32)d[i] << 16;
        if (i + 1 < n) v |= (u32)d[i + 1] << 8;
        if (i + 2 < n) v |= d[i + 2];
        out += kB64[(v >> 18) & 63];
        out += kB64[(v >> 12) & 63];
        out += (i + 1 < n) ? kB64[(v >> 6) & 63] : '=';
        out += (i + 2 < n) ? kB64[v & 63] : '=';
    }
    return out;
}

inline std::string b64_encode(std::string_view s) {
    return b64_encode((const u8*)s.data(), s.size());
}

inline Byte b64_decode(std::string_view in) {
    static int8_t rev[256];
    static bool init = false;
    if (!init) {
        memset(rev, -1, sizeof rev);
        for (int i = 0; i < 64; ++i) rev[(u8)kB64[i]] = (int8_t)i;
        init = true;
    }
    Byte out;
    out.reserve(in.size() / 4 * 3);
    u32 buf = 0;
    int bits = 0;
    for (char c : in) {
        int8_t v = rev[(u8)c];
        if (v < 0) continue;
        buf = (buf << 6) | (u32)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back((u8)(buf >> bits));
        }
    }
    return out;
}

// Config decode: base64 -> XOR.
inline std::string cfg_decode(const u8* enc, size_t n, const u8* key, size_t klen) {
    Byte tmp(n);
    for (size_t i = 0; i < n; ++i) tmp[i] = (u8)(enc[i] ^ key[i % klen]);
    Byte plain = b64_decode(std::string_view((const char*)tmp.data(), tmp.size()));
    return std::string(plain.begin(), plain.end());
}

// ======================================================================= misc
inline Byte hex_decode(std::string_view in) {
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    Byte out;
    out.reserve(in.size() / 2);
    int hi = -1;
    for (char c : in) {
        int v = nib(c);
        if (v < 0) continue;
        if (hi < 0) hi = v;
        else { out.push_back((u8)((hi << 4) | v)); hi = -1; }
    }
    return out;
}

inline std::string hex_encode(const u8* d, size_t n) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { out += kHex[d[i] >> 4]; out += kHex[d[i] & 15]; }
    return out;
}

inline std::string replace_all(std::string s, std::string_view from, std::string_view to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

inline u64 rand64() {
    static thread_local u64 s = 0;
    if (!s) {
        LARGE_INTEGER q; QueryPerformanceCounter(&q);
        s = (u64)q.QuadPart ^ ((u64)GetCurrentThreadId() << 32) ^ (u64)GetTickCount64();
    }
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    return s;
}

inline std::string rand_hex(size_t bytes) {
    Byte b(bytes);
    for (auto& x : b) x = (u8)(rand64() & 0xFF);
    return hex_encode(b.data(), b.size());
}

inline u32 rand_range(u32 lo, u32 hi) {
    return hi <= lo ? lo : lo + (u32)(rand64() % (hi - lo + 1));
}

// ====================================================================== scope
template <class F>
struct ScopeExit {
    F f;
    bool armed = true;
    ~ScopeExit() { if (armed) f(); }
    void dismiss() { armed = false; }
};

template <class F>
ScopeExit<F> on_exit(F f) { return ScopeExit<F>{ std::move(f) }; }

#define VSP_DEFER(code) auto ANON_CONCAT(_defer, __LINE__) = ::vsp::on_exit([&]{ code; })

// ===================================================================== logging
#ifdef VSP_DEBUG
  #define LOG(fmt, ...) do { \
      wchar_t _b[1024]; \
      swprintf_s(_b, L"[vsp] " fmt L"\n", __VA_ARGS__); \
      OutputDebugStringW(_b); } while (0)
  #define LOGS(msg) do { \
      OutputDebugStringW((std::wstring(L"[vsp] ") + ::vsp::widen(msg) + L"\n").c_str()); } while (0)
#else
  #define LOG(fmt, ...) do {} while (0)
  #define LOGS(msg)     do {} while (0)
#endif

} // namespace vsp

#define ANON_CONCAT_INNER(a, b) a##b
#define ANON_CONCAT(a, b) ANON_CONCAT_INNER(a, b)