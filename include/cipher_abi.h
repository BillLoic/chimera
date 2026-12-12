/* include/cipher_abi.h */
#ifndef CIPHER_ABI_H
#define CIPHER_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const uint8_t *data;
    size_t len;
} ChunkSlice;

typedef int (*CipherEncryptFn)(
    const uint8_t *in_buf,
    size_t in_len,
    const uint8_t *key_buf,
    size_t key_len,
    uint8_t **out_buf,
    size_t *out_len,
    void (**free_fn)(void *)
);

typedef int (*CipherDecryptFn)(
    const ChunkSlice *chunks,
    size_t num_chunks,
    const uint8_t *key_buf,
    size_t key_len,
    uint8_t *out_plain_buf,
    size_t *out_plain_len
);

#ifdef __cplusplus
}
#endif

#endif /* CIPHER_ABI_H */