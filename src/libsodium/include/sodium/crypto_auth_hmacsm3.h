#ifndef crypto_auth_hmacsm3_H
#define crypto_auth_hmacsm3_H

#include <stddef.h>
#include "crypto_hash_sm3.h"
#include "export.h"

#ifdef __cplusplus
# ifdef __GNUC__
#  pragma GCC diagnostic ignored "-Wlong-long"
# endif
extern "C" {
#endif

#define crypto_auth_hmacsm3_BYTES 32U
SODIUM_EXPORT
size_t crypto_auth_hmacsm3_bytes(void);

#define crypto_auth_hmacsm3_KEYBYTES 32U
SODIUM_EXPORT
size_t crypto_auth_hmacsm3_keybytes(void);

SODIUM_EXPORT
int crypto_auth_hmacsm3(unsigned char *out,
                        const unsigned char *in,
                        unsigned long long inlen,
                        const unsigned char *k) __attribute__ ((nonnull(1, 4)));

SODIUM_EXPORT
int crypto_auth_hmacsm3_verify(const unsigned char *h,
                               const unsigned char *in,
                               unsigned long long inlen,
                               const unsigned char *k)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(1, 4)));

/* ------------------------------------------------------------------------- */

typedef struct crypto_auth_hmacsm3_state {
    crypto_hash_sm3_state ictx;
    crypto_hash_sm3_state octx;
} crypto_auth_hmacsm3_state;

SODIUM_EXPORT
size_t crypto_auth_hmacsm3_statebytes(void);

SODIUM_EXPORT
int crypto_auth_hmacsm3_init(crypto_auth_hmacsm3_state *state,
                             const unsigned char *key,
                             size_t keylen) __attribute__ ((nonnull(1)));

SODIUM_EXPORT
int crypto_auth_hmacsm3_update(crypto_auth_hmacsm3_state *state,
                               const unsigned char *in,
                               unsigned long long inlen)
            __attribute__ ((nonnull(1)));

SODIUM_EXPORT
int crypto_auth_hmacsm3_final(crypto_auth_hmacsm3_state *state,
                              unsigned char *out) __attribute__ ((nonnull));

SODIUM_EXPORT
void crypto_auth_hmacsm3_keygen(unsigned char k[crypto_auth_hmacsm3_KEYBYTES])
            __attribute__ ((nonnull));

#ifdef __cplusplus
}
#endif

#endif
