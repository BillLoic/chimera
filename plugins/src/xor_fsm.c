/* plugins/src/plugin_xor_fsm.c - Zero-Dependency Stateful Stream Cipher */
#include "cipher_abi.h"
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
  #define EXPORT_API __declspec(dllexport)
#else
  #define EXPORT_API __attribute__((visibility("default")))
#endif

static void plugin_free(void *ptr) {
    free(ptr);
}

static uint32_t derive_seed(const uint8_t *key, size_t len) {
    uint32_t h = 0x811C9DC5u;
    for (size_t i = 0; i < len; ++i) {
        h ^= key[i];
        h *= 0x01000193u;
    }
    return h ? h : 0xA5A55A5Au;
}

static inline uint8_t next_keystream(uint32_t *st) {
    uint32_t x = *st;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *st = x;
    return (uint8_t)((x >> 24) ^ (x >> 8) ^ (x & 0xFF));
}

static uint32_t compute_mac(const uint8_t *data, size_t len, uint32_t seed) {
    uint32_t mac = seed ^ 0x5BD1E995u;
    for (size_t i = 0; i < len; ++i) {
        mac = (mac * 31u) ^ data[i];
    }
    return mac;
}

EXPORT_API int cipher_encrypt(
    const uint8_t *in_buf, size_t in_len,
    const uint8_t *key_buf, size_t key_len,
    uint8_t **out_buf, size_t *out_len,
    void (**free_fn)(void *)
) {
    if (!in_buf || !key_buf || key_len == 0 || !out_buf || !out_len || !free_fn) {
        return -1;
    }

    uint8_t *buf = (uint8_t *)malloc(in_len + 4);
    if (!buf) return -2;

    uint32_t seed = derive_seed(key_buf, key_len);
    uint32_t st = seed;
    for (size_t i = 0; i < in_len; ++i) {
        buf[i] = in_buf[i] ^ next_keystream(&st);
    }

    /* 附加 4-byte 密文完整性驗證碼 */
    uint32_t mac = compute_mac(in_buf, in_len, seed);
    buf[in_len + 0] = (uint8_t)(mac & 0xFF);
    buf[in_len + 1] = (uint8_t)((mac >> 8) & 0xFF);
    buf[in_len + 2] = (uint8_t)((mac >> 16) & 0xFF);
    buf[in_len + 3] = (uint8_t)((mac >> 24) & 0xFF);

    *out_buf = buf;
    *out_len = in_len + 4;
    *free_fn = plugin_free;
    return 0;
}

EXPORT_API int cipher_decrypt(
    const ChunkSlice *chunks, size_t num_chunks,
    const uint8_t *key_buf, size_t key_len,
    uint8_t *out_plain_buf, size_t *out_plain_len
) {
    if (!chunks || num_chunks == 0 || !key_buf || key_len == 0 || !out_plain_buf || !out_plain_len) {
        return -1;
    }

    size_t total_len = 0;
    for (size_t c = 0; c < num_chunks; ++c) total_len += chunks[c].len;
    if (total_len < 4) return -2;

    size_t plain_len = total_len - 4;
    uint32_t seed = derive_seed(key_buf, key_len);
    uint32_t st = seed;

    size_t pos = 0;
    uint8_t tag_bytes[4] = {0};
    size_t tag_pos = 0;

    for (size_t c = 0; c < num_chunks; ++c) {
        for (size_t i = 0; i < chunks[c].len; ++i) {
            if (pos < plain_len) {
                out_plain_buf[pos++] = chunks[c].data[i] ^ next_keystream(&st);
            } else {
                tag_bytes[tag_pos++] = chunks[c].data[i];
            }
        }
    }

    uint32_t expected_mac = compute_mac(out_plain_buf, plain_len, seed);
    uint32_t actual_mac = (uint32_t)tag_bytes[0]
                        | ((uint32_t)tag_bytes[1] << 8)
                        | ((uint32_t)tag_bytes[2] << 16)
                        | ((uint32_t)tag_bytes[3] << 24);

    if (expected_mac != actual_mac) {
        memset(out_plain_buf, 0, plain_len);
        return -5; /* 金鑰錯誤或資料遭竄改 */
    }

    *out_plain_len = plain_len;
    return 0;
}