#ifndef crypto_hash_sm3_H
#define crypto_hash_sm3_H

/*
 * SM3 (GB/T 32905-2016) — Chinese national cryptographic hash algorithm.
 *
 * 256-bit output, 512-bit blocks, Merkle-Damgard construction (like SHA-256,
 * so it is vulnerable to length extension attacks unless used via HMAC).
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "export.h"

#ifdef __cplusplus
# ifdef __GNUC__
#  pragma GCC diagnostic ignored "-Wlong-long"
# endif
extern "C" {
#endif

typedef struct crypto_hash_sm3_state {
    uint32_t state[8];
    uint64_t count;
    uint8_t  buf[64];
} crypto_hash_sm3_state;

SODIUM_EXPORT
size_t crypto_hash_sm3_statebytes(void);

#define crypto_hash_sm3_BYTES 32U
SODIUM_EXPORT
size_t crypto_hash_sm3_bytes(void);

SODIUM_EXPORT
int crypto_hash_sm3(unsigned char *out, const unsigned char *in,
                    unsigned long long inlen) __attribute__ ((nonnull(1)));

SODIUM_EXPORT
int crypto_hash_sm3_init(crypto_hash_sm3_state *state)
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_hash_sm3_update(crypto_hash_sm3_state *state,
                           const unsigned char *in,
                           unsigned long long inlen)
            __attribute__ ((nonnull(1)));

SODIUM_EXPORT
int crypto_hash_sm3_final(crypto_hash_sm3_state *state,
                          unsigned char *out)
            __attribute__ ((nonnull));

#ifdef __cplusplus
}
#endif

#endif
