#include "crypto.h"

namespace vsp::crypto {
namespace {

constexpr u8 SBOX[256] = {
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16 };

constexpr u8 RSBOX[256] = {
0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d };

constexpr u8 RCON[11] = { 0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36 };

inline u8 xtime(u8 x) { return (u8)((x << 1) ^ ((x >> 7) * 0x1B)); }

inline u8 gmul(u8 a, u8 b) {
    u8 p = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) p ^= a;
        u8 hi = (u8)(a & 0x80);
        a = (u8)(a << 1);
        if (hi) a ^= 0x1B;
        b >>= 1;
    }
    return p;
}

inline u32 sub_word(u32 w) {
    return ((u32)SBOX[(w >> 24) & 0xFF] << 24) | ((u32)SBOX[(w >> 16) & 0xFF] << 16) |
           ((u32)SBOX[(w >> 8) & 0xFF] << 8)  |  (u32)SBOX[w & 0xFF];
}

inline u32 rot_word(u32 w) { return (w << 8) | (w >> 24); }

inline void add_round_key(u8* s, const u32* rk) {
    for (int c = 0; c < 4; ++c) {
        u32 k = rk[c];
        s[c * 4 + 0] ^= (u8)(k >> 24);
        s[c * 4 + 1] ^= (u8)(k >> 16);
        s[c * 4 + 2] ^= (u8)(k >> 8);
        s[c * 4 + 3] ^= (u8)k;
    }
}

inline void sub_bytes(u8* s)            { for (int i = 0; i < 16; ++i) s[i] = SBOX[s[i]]; }
inline void inv_sub_bytes(u8* s)        { for (int i = 0; i < 16; ++i) s[i] = RSBOX[s[i]]; }

inline void shift_rows(u8* s) {
    u8 t;
    t = s[1];  s[1]  = s[5];  s[5]  = s[9];  s[9]  = s[13]; s[13] = t;
    t = s[2];  s[2]  = s[10]; s[10] = t;
    t = s[6];  s[6]  = s[14]; s[14] = t;
    t = s[15]; s[15] = s[11]; s[11] = s[7];  s[7]  = s[3];  s[3]  = t;
}

inline void inv_shift_rows(u8* s) {
    u8 t;
    t = s[13]; s[13] = s[9];  s[9]  = s[5];  s[5]  = s[1];  s[1]  = t;
    t = s[2];  s[2]  = s[10]; s[10] = t;
    t = s[6];  s[6]  = s[14]; s[14] = t;
    t = s[3];  s[3]  = s[7];  s[7]  = s[11]; s[11] = s[15]; s[15] = t;
}

inline void mix_columns(u8* s) {
    for (int c = 0; c < 4; ++c) {
        u8* p = s + c * 4;
        u8 a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
        p[0] = (u8)(xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3);
        p[1] = (u8)(a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3);
        p[2] = (u8)(a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3));
        p[3] = (u8)((xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3));
    }
}

inline void inv_mix_columns(u8* s) {
    for (int c = 0; c < 4; ++c) {
        u8* p = s + c * 4;
        u8 a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
        p[0] = (u8)(gmul(a0,14) ^ gmul(a1,11) ^ gmul(a2,13) ^ gmul(a3,9));
        p[1] = (u8)(gmul(a0,9)  ^ gmul(a1,14) ^ gmul(a2,11) ^ gmul(a3,13));
        p[2] = (u8)(gmul(a0,13) ^ gmul(a1,9)  ^ gmul(a2,14) ^ gmul(a3,11));
        p[3] = (u8)(gmul(a0,11) ^ gmul(a1,13) ^ gmul(a2,9)  ^ gmul(a3,14));
    }
}

} // namespace

void aes256_expand(const u8 key[32], AesKey& out) {
    u32* w = out.rk;
    for (int i = 0; i < 8; ++i)
        w[i] = ((u32)key[4*i] << 24) | ((u32)key[4*i+1] << 16) |
               ((u32)key[4*i+2] << 8) | (u32)key[4*i+3];

    for (int i = 8; i < 60; ++i) {
        u32 t = w[i - 1];
        if (i % 8 == 0)       t = sub_word(rot_word(t)) ^ ((u32)RCON[i / 8] << 24);
        else if (i % 8 == 4)  t = sub_word(t);
        w[i] = w[i - 8] ^ t;
    }
}

void aes256_encrypt_block(const AesKey& k, u8 blk[16]) {
    add_round_key(blk, k.rk);
    for (int r = 1; r < 14; ++r) {
        sub_bytes(blk); shift_rows(blk); mix_columns(blk);
        add_round_key(blk, k.rk + r * 4);
    }
    sub_bytes(blk); shift_rows(blk);
    add_round_key(blk, k.rk + 56);
}

void aes256_decrypt_block(const AesKey& k, u8 blk[16]) {
    add_round_key(blk, k.rk + 56);
    for (int r = 13; r > 0; --r) {
        inv_shift_rows(blk); inv_sub_bytes(blk);
        add_round_key(blk, k.rk + r * 4);
        inv_mix_columns(blk);
    }
    inv_shift_rows(blk); inv_sub_bytes(blk);
    add_round_key(blk, k.rk);
}

bool aes256_cbc_decrypt(const u8 key[32], const u8 iv[16],
                        const u8* ct, size_t ctLen, Byte& out) {
    if (!ctLen || ctLen % 16) return false;
    AesKey k{};
    aes256_expand(key, k);
    VSP_DEFER(wipe(&k, sizeof k));

    out.assign(ctLen, 0);
    u8 prev[16];
    memcpy(prev, iv, 16);

    for (size_t off = 0; off < ctLen; off += 16) {
        memcpy(out.data() + off, ct + off, 16);
        aes256_decrypt_block(k, out.data() + off);
        for (int i = 0; i < 16; ++i) out[off + i] ^= prev[i];
        memcpy(prev, ct + off, 16);
    }

    u8 pad = out.back();
    if (pad == 0 || pad > 16) { out.clear(); return false; }
    for (size_t i = out.size() - pad; i < out.size(); ++i)
        if (out[i] != pad) { out.clear(); return false; }
    out.resize(out.size() - pad);
    return true;
}

namespace {

inline void gmul128(const u32 x[4], const u32 y[4], u32 out[4]) {
    u32 z[4]{}, v[4];
    memcpy(v, y, sizeof v);
    for (int i = 0; i < 128; ++i) {
        if ((x[i >> 5] >> (31 - (i & 31))) & 1) {
            z[0] ^= v[0]; z[1] ^= v[1]; z[2] ^= v[2]; z[3] ^= v[3];
        }
        u32 lsb = v[3] & 1;
        v[3] = (v[3] >> 1) | (v[2] << 31);
        v[2] = (v[2] >> 1) | (v[1] << 31);
        v[1] = (v[1] >> 1) | (v[0] << 31);
        v[0] = (v[0] >> 1) ^ (lsb ? 0xE1000000u : 0u);
    }
    memcpy(out, z, sizeof z);
}

inline void to_be_words(const u8* in, u32 w[4]) {
    for (int i = 0; i < 4; ++i)
        w[i] = ((u32)in[i*4] << 24) | ((u32)in[i*4+1] << 16) |
               ((u32)in[i*4+2] << 8) | (u32)in[i*4+3];
}

inline void from_be_words(const u32 w[4], u8* out) {
    for (int i = 0; i < 4; ++i) {
        out[i*4]   = (u8)(w[i] >> 24); out[i*4+1] = (u8)(w[i] >> 16);
        out[i*4+2] = (u8)(w[i] >> 8);  out[i*4+3] = (u8)w[i];
    }
}

struct Ghash {
    u32 h[4]{};
    u32 y[4]{};
    void init(const u8 H[16]) { to_be_words(H, h); memset(y, 0, sizeof y); }
    void block(const u8 blk[16]) {
        u32 t[4]; to_be_words(blk, t);
        for (int i = 0; i < 4; ++i) y[i] ^= t[i];
        gmul128(y, h, y);
    }
};

} // namespace

bool aes256_gcm_decrypt(const u8 key[32], const u8 nonce[12],
                        const u8* ct, size_t ctLen, const u8 tag[16], Byte& out) {
    AesKey k{};
    aes256_expand(key, k);
    VSP_DEFER(wipe(&k, sizeof k));

    u8 h[16]{};
    aes256_encrypt_block(k, h);

    Ghash g;
    g.init(h);

    for (size_t off = 0; off + 16 <= ctLen; off += 16) g.block(ct + off);
    size_t rem = ctLen % 16;
    if (rem) {
        u8 last[16]{};
        memcpy(last, ct + ctLen - rem, rem);
        g.block(last);
    }
    u8 lens[16]{};
    u64 bits = (u64)ctLen * 8;
    for (int i = 0; i < 8; ++i) lens[15 - i] = (u8)(bits >> (i * 8));
    g.block(lens);

    u8 j0[16]{};
    memcpy(j0, nonce, 12);
    j0[15] = 1;
    u8 ek[16];
    memcpy(ek, j0, 16);
    aes256_encrypt_block(k, ek);
    for (int i = 0; i < 16; ++i) ek[i] ^= (u8)g.y[i / 4] , (void)0;
    // recompute properly (see below)
    {
        u8 s[16];
        from_be_words(g.y, s);
        for (int i = 0; i < 16; ++i) { ek[i] = j0[i]; }
        aes256_encrypt_block(k, ek);
        for (int i = 0; i < 16; ++i) ek[i] ^= s[i];
    }

    u8 diff = 0;
    for (int i = 0; i < 16; ++i) diff |= (u8)(ek[i] ^ tag[i]);
    if (diff) return false;

    u8 ctr[16];
    memcpy(ctr, j0, 16);
    out.assign(ctLen, 0);
    size_t off = 0;
    while (off < ctLen) {
        for (int i = 15; i >= 12; --i) if (++ctr[i]) break;
        u8 ks[16];
        memcpy(ks, ctr, 16);
        aes256_encrypt_block(k, ks);
        size_t n = (std::min)((size_t)16, ctLen - off);
        for (size_t i = 0; i < n; ++i) out[off + i] = (u8)(ct[off + i] ^ ks[i]);
        off += n;
    }
    return true;
}

namespace {

constexpr u32 K256[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };

inline u32 ror(u32 x, int n) { return (x >> n) | (x << (32 - n)); }

void sha256_block(u32 st[8], const u8* p) {
    u32 w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = ((u32)p[i*4] << 24) | ((u32)p[i*4+1] << 16) | ((u32)p[i*4+2] << 8) | p[i*4+3];
    for (int i = 16; i < 64; ++i) {
        u32 s0 = ror(w[i-15], 7) ^ ror(w[i-15], 18) ^ (w[i-15] >> 3);
        u32 s1 = ror(w[i-2], 17) ^ ror(w[i-2], 19)  ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    u32 a=st[0],b=st[1],c=st[2],d=st[3],e=st[4],f=st[5],g=st[6],h=st[7];
    for (int i = 0; i < 64; ++i) {
        u32 s1 = ror(e,6) ^ ror(e,11) ^ ror(e,25);
        u32 ch = (e & f) ^ (~e & g);
        u32 t1 = h + s1 + ch + K256[i] + w[i];
        u32 s0 = ror(a,2) ^ ror(a,13) ^ ror(a,22);
        u32 mj = (a & b) ^ (a & c) ^ (b & c);
        u32 t2 = s0 + mj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d;
    st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

} // namespace

void sha256(const u8* data, size_t len, u8 out[32]) {
    u32 st[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                  0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    size_t full = len & ~(size_t)63;
    for (size_t off = 0; off < full; off += 64) sha256_block(st, data + off);

    u8 tail[128]{};
    size_t rem = len - full;
    memcpy(tail, data + full, rem);
    tail[rem] = 0x80;
    size_t tl = (rem < 56) ? 64 : 128;
    u64 bits = (u64)len * 8;
    for (int i = 0; i < 8; ++i) tail[tl - 1 - i] = (u8)(bits >> (i * 8));
    for (size_t off = 0; off < tl; off += 64) sha256_block(st, tail + off);

    for (int i = 0; i < 8; ++i) {
        out[i*4]   = (u8)(st[i] >> 24); out[i*4+1] = (u8)(st[i] >> 16);
        out[i*4+2] = (u8)(st[i] >> 8);  out[i*4+3] = (u8)st[i];
    }
}

namespace {

void sha1_block(u32 st[5], const u8* p) {
    u32 w[80];
    for (int i = 0; i < 16; ++i)
        w[i] = ((u32)p[i*4] << 24) | ((u32)p[i*4+1] << 16) | ((u32)p[i*4+2] << 8) | p[i*4+3];
    for (int i = 16; i < 80; ++i)
        w[i] = (w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]) << 1 | (w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]) >> 31;

    u32 a=st[0],b=st[1],c=st[2],d=st[3],e=st[4];
    for (int i = 0; i < 80; ++i) {
        u32 f, k;
        if (i < 20)      { f = (b & c) | (~b & d);           k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d;                    k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d);  k = 0x8F1BBCDC; }
        else             { f = b ^ c ^ d;                    k = 0xCA62C1D6; }
        u32 t = (a << 5 | a >> 27) + f + e + k + w[i];
        e=d; d=c; c=(b << 30 | b >> 2); b=a; a=t;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e;
}

void sha1(const u8* data, size_t len, u8 out[20]) {
    u32 st[5] = { 0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0 };
    size_t full = len & ~(size_t)63;
    for (size_t off = 0; off < full; off += 64) sha1_block(st, data + off);
    u8 tail[128]{};
    size_t rem = len - full;
    memcpy(tail, data + full, rem);
    tail[rem] = 0x80;
    size_t tl = (rem < 56) ? 64 : 128;
    u64 bits = (u64)len * 8;
    for (int i = 0; i < 8; ++i) tail[tl - 1 - i] = (u8)(bits >> (i * 8));
    for (size_t off = 0; off < tl; off += 64) sha1_block(st, tail + off);
    for (int i = 0; i < 5; ++i) {
        out[i*4]   = (u8)(st[i] >> 24); out[i*4+1] = (u8)(st[i] >> 16);
        out[i*4+2] = (u8)(st[i] >> 8);  out[i*4+3] = (u8)st[i];
    }
}

} // namespace

void hmac_sha1(const u8* key, size_t keyLen, const u8* msg, size_t msgLen, u8 out[20]) {
    u8 k[64]{};
    if (keyLen > 64) sha1(key, keyLen, k);
    else memcpy(k, key, keyLen);

    u8 ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) { ipad[i] = (u8)(k[i] ^ 0x36); opad[i] = (u8)(k[i] ^ 0x5C); }

    u8 inner[20];
    {
        Byte buf(64 + msgLen);
        memcpy(buf.data(), ipad, 64);
        memcpy(buf.data() + 64, msg, msgLen);
        sha1(buf.data(), buf.size(), inner);
    }
    Byte buf2(64 + 20);
    memcpy(buf2.data(), opad, 64);
    memcpy(buf2.data() + 64, inner, 20);
    sha1(buf2.data(), buf2.size(), out);
}

bool pbkdf2_sha1(const u8* pw, size_t pwLen, const u8* salt, size_t saltLen,
                 u32 iters, u8* out, size_t outLen) {
    if (!iters || !outLen) return false;
    u32 block = 1;
    size_t done = 0;
    while (done < outLen) {
        Byte msg(saltLen + 4);
        memcpy(msg.data(), salt, saltLen);
        msg[saltLen]   = (u8)(block >> 24); msg[saltLen+1] = (u8)(block >> 16);
        msg[saltLen+2] = (u8)(block >> 8);  msg[saltLen+3] = (u8)block;

        u8 u[20], acc[20];
        hmac_sha1(pw, pwLen, msg.data(), msg.size(), u);
        memcpy(acc, u, 20);
        for (u32 i = 1; i < iters; ++i) {
            hmac_sha1(pw, pwLen, u, 20, u);
            for (int j = 0; j < 20; ++j) acc[j] ^= u[j];
        }
        size_t n = (std::min)((size_t)20, outLen - done);
        memcpy(out + done, acc, n);
        done += n;
        ++block;
    }
    return true;
}

u32 crc32_update(u32 seed, const u8* data, size_t len) {
    static u32 tab[256];
    static bool init = false;
    if (!init) {
        for (u32 i = 0; i < 256; ++i) {
            u32 c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            tab[i] = c;
        }
        init = true;
    }
    u32 c = seed ^ 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) c = tab[(c ^ data[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

u32 crc32(const u8* data, size_t len) { return crc32_update(0, data, len); }

} // namespace vsp::crypto