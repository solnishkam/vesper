#pragma once
#include "common.h"

namespace vsp::crypto {

// ---------------------------------------------------------------- AES-256
struct AesKey { u32 rk[60]; };

void aes256_expand(const u8 key[32], AesKey& out);
void aes256_encrypt_block(const AesKey& k, u8 blk[16]);
void aes256_decrypt_block(const AesKey& k, u8 blk[16]);

// Both return false on padding / tag failure. Output is resized to plaintext.
bool aes256_cbc_decrypt(const u8 key[32], const u8 iv[16],
                        const u8* ct, size_t ctLen, Byte& out);
bool aes256_gcm_decrypt(const u8 key[32], const u8 nonce[12],
                        const u8* ct, size_t ctLen, const u8 tag[16], Byte& out);

// ---------------------------------------------------------------- hashes
void sha256(const u8* data, size_t len, u8 out[32]);
void hmac_sha1(const u8* key, size_t keyLen, const u8* msg, size_t msgLen, u8 out[20]);
bool pbkdf2_sha1(const u8* pw, size_t pwLen, const u8* salt, size_t saltLen,
                 u32 iters, u8* out, size_t outLen);

u32 crc32(const u8* data, size_t len);
u32 crc32_update(u32 seed, const u8* data, size_t len);

inline void wipe(void* p, size_t n) { SecureZeroMemory(p, n); }

} // namespace vsp::crypto