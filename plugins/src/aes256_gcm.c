/* plugins/src/plugin_aes256_gcm.c - OpenSSL HKDF-SHA256 + AES-256-GCM AEAD Plugin */
#include "../../include/cipher_abi.h"
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#ifdef _WIN32
  #define EXPORT_API __declspec(dllexport)
#else
  #define EXPORT_API __attribute__((visibility("default")))
#endif

#define SALT_LEN 16
#define KEY_LEN  32
#define IV_LEN   12
#define TAG_LEN  16

static void plugin_free(void *ptr) {
    free(ptr);
}

static void secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

/* 使用 OpenSSL EVP_KDF (HKDF-SHA256) 從 Master Key 與隨機 Salt 推導 32B AES Key + 12B GCM IV */
static int derive_key_and_iv(
    const uint8_t *master_key, size_t master_len,
    const uint8_t *salt, size_t salt_len,
    uint8_t out_key[KEY_LEN], uint8_t out_iv[IV_LEN]
) {
    uint8_t okm[KEY_LEN + IV_LEN];
    size_t okm_len = sizeof(okm);
    int ret = -1;

    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!pctx) return -1;

    if (EVP_PKEY_derive_init(pctx) <= 0) goto cleanup;
    if (EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0) goto cleanup;
    if (EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, (int)salt_len) <= 0) goto cleanup;
    if (EVP_PKEY_CTX_set1_hkdf_key(pctx, master_key, (int)master_len) <= 0) goto cleanup;

    static const uint8_t info[] = "pidlock-aes256-gcm-v1";
    if (EVP_PKEY_CTX_add1_hkdf_info(pctx, info, sizeof(info) - 1) <= 0) goto cleanup;

    if (EVP_PKEY_derive(pctx, okm, &okm_len) <= 0 || okm_len != sizeof(okm)) goto cleanup;

    memcpy(out_key, okm, KEY_LEN);
    memcpy(out_iv, okm + KEY_LEN, IV_LEN);
    ret = 0;

cleanup:
    secure_zero(okm, sizeof(okm));
    EVP_PKEY_CTX_free(pctx);
    return ret;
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

    size_t total_out = SALT_LEN + in_len + TAG_LEN;
    uint8_t *buf = (uint8_t *)malloc(total_out);
    if (!buf) return -2;

    uint8_t salt[SALT_LEN];
    uint8_t aes_key[KEY_LEN];
    uint8_t gcm_iv[IV_LEN];

    if (RAND_bytes(salt, SALT_LEN) != 1) {
        free(buf);
        return -3;
    }

    if (derive_key_and_iv(key_buf, key_len, salt, SALT_LEN, aes_key, gcm_iv) != 0) {
        free(buf);
        return -4;
    }

    memcpy(buf, salt, SALT_LEN);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        secure_zero(aes_key, sizeof(aes_key));
        secure_zero(gcm_iv, sizeof(gcm_iv));
        free(buf);
        return -5;
    }

    int len = 0;
    size_t cipher_offset = SALT_LEN;
    int rc = -6;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto enc_cleanup;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) goto enc_cleanup;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, aes_key, gcm_iv) != 1) goto enc_cleanup;

    /* 將 Salt 納入 Additional Authenticated Data (AAD) 綁定完整性 */
    if (EVP_EncryptUpdate(ctx, NULL, &len, salt, SALT_LEN) != 1) goto enc_cleanup;

    if (EVP_EncryptUpdate(ctx, buf + cipher_offset, &len, in_buf, (int)in_len) != 1) goto enc_cleanup;
    cipher_offset += (size_t)len;

    if (EVP_EncryptFinal_ex(ctx, buf + cipher_offset, &len) != 1) goto enc_cleanup;
    cipher_offset += (size_t)len;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, buf + cipher_offset) != 1) goto enc_cleanup;
    cipher_offset += TAG_LEN;

    *out_buf = buf;
    *out_len = cipher_offset;
    *free_fn = plugin_free;
    rc = 0;

enc_cleanup:
    secure_zero(aes_key, sizeof(aes_key));
    secure_zero(gcm_iv, sizeof(gcm_iv));
    EVP_CIPHER_CTX_free(ctx);
    if (rc != 0) free(buf);
    return rc;
}

/* 從非連續的 ChunkSlice 陣列中按邏輯偏移讀取指定位元組數 */
static size_t read_from_chunks(
    const ChunkSlice *chunks, size_t num_chunks,
    size_t *chunk_idx, size_t *chunk_off,
    uint8_t *dst, size_t want_len
) {
    size_t copied = 0;
    while (copied < want_len && *chunk_idx < num_chunks) {
        const ChunkSlice *cur = &chunks[*chunk_idx];
        size_t avail = cur->len - *chunk_off;
        size_t take = (want_len - copied < avail) ? (want_len - copied) : avail;

        memcpy(dst + copied, cur->data + *chunk_off, take);
        copied += take;
        *chunk_off += take;

        if (*chunk_off == cur->len) {
            (*chunk_idx)++;
            *chunk_off = 0;
        }
    }
    return copied;
}

EXPORT_API int cipher_decrypt(
    const ChunkSlice *chunks, size_t num_chunks,
    const uint8_t *key_buf, size_t key_len,
    uint8_t *out_plain_buf, size_t *out_plain_len
) {
    if (!chunks || num_chunks == 0 || !key_buf || key_len == 0 || !out_plain_buf || !out_plain_len) {
        return -1;
    }

    size_t total_enc = 0;
    for (size_t i = 0; i < num_chunks; ++i) total_enc += chunks[i].len;
    if (total_enc < SALT_LEN + TAG_LEN) return -2;

    size_t cipher_len = total_enc - SALT_LEN - TAG_LEN;
    size_t c_idx = 0, c_off = 0;

    uint8_t salt[SALT_LEN];
    if (read_from_chunks(chunks, num_chunks, &c_idx, &c_off, salt, SALT_LEN) != SALT_LEN) {
        return -3;
    }

    uint8_t aes_key[KEY_LEN];
    uint8_t gcm_iv[IV_LEN];
    if (derive_key_and_iv(key_buf, key_len, salt, SALT_LEN, aes_key, gcm_iv) != 0) {
        return -4;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        secure_zero(aes_key, sizeof(aes_key));
        secure_zero(gcm_iv, sizeof(gcm_iv));
        return -5;
    }

    int len = 0;
    size_t plain_written = 0;
    int rc = -6;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto dec_cleanup;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) goto dec_cleanup;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, aes_key, gcm_iv) != 1) goto dec_cleanup;

    /* 驗證 AAD (Salt) */
    if (EVP_DecryptUpdate(ctx, NULL, &len, salt, SALT_LEN) != 1) goto dec_cleanup;

    /* 逐塊餵入密文主體 */
    size_t remaining_cipher = cipher_len;
    uint8_t stage_buf[4096];
    while (remaining_cipher > 0) {
        size_t step = (remaining_cipher < sizeof(stage_buf)) ? remaining_cipher : sizeof(stage_buf);
        if (read_from_chunks(chunks, num_chunks, &c_idx, &c_off, stage_buf, step) != step) {
            goto dec_cleanup;
        }
        if (EVP_DecryptUpdate(ctx, out_plain_buf + plain_written, &len, stage_buf, (int)step) != 1) {
            goto dec_cleanup;
        }
        plain_written += (size_t)len;
        remaining_cipher -= step;
    }

    /* 讀取末尾 16B GCM Tag 並執行完整性驗證 */
    uint8_t tag[TAG_LEN];
    if (read_from_chunks(chunks, num_chunks, &c_idx, &c_off, tag, TAG_LEN) != TAG_LEN) {
        goto dec_cleanup;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag) != 1) {
        goto dec_cleanup;
    }

    if (EVP_DecryptFinal_ex(ctx, out_plain_buf + plain_written, &len) <= 0) {
        rc = -7; /* GCM Authentication Tag 驗證失敗（金鑰錯誤或資料遭竄改） */
        goto dec_cleanup;
    }
    plain_written += (size_t)len;

    *out_plain_len = plain_written;
    rc = 0;

dec_cleanup:
    secure_zero(stage_buf, sizeof(stage_buf));
    secure_zero(aes_key, sizeof(aes_key));
    secure_zero(gcm_iv, sizeof(gcm_iv));
    EVP_CIPHER_CTX_free(ctx);
    if (rc != 0) {
        secure_zero(out_plain_buf, cipher_len);
    }
    return rc;
}