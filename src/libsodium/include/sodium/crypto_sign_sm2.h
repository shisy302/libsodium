#ifndef crypto_sign_sm2_H
#define crypto_sign_sm2_H

/*
 * SM2 signature (GB/T 32918.2-2016).
 *
 * libsodium-style fixed-size encoding (no ASN.1 DER):
 *   public key: X(32 BE) || Y(32 BE)          (64 bytes)
 *   secret key: d                              (32 bytes BE)
 *   signature:  r(32 BE) || s(32 BE)           (64 bytes)
 *
 * The ZA value is computed with the GB/T 32918 default user id
 * "1234567812345678", matching OpenSSL/GmSSL defaults.
 */

#include <stddef.h>
#include "export.h"

#ifdef __cplusplus
# ifdef __GNUC__
#  pragma GCC diagnostic ignored "-Wlong-long"
# endif
extern "C" {
#endif

#define crypto_sign_sm2_BYTES 64U
SODIUM_EXPORT
size_t crypto_sign_sm2_bytes(void);

#define crypto_sign_sm2_SEEDBYTES 32U
SODIUM_EXPORT
size_t crypto_sign_sm2_seedbytes(void);

#define crypto_sign_sm2_PUBLICKEYBYTES 64U
SODIUM_EXPORT
size_t crypto_sign_sm2_publickeybytes(void);

#define crypto_sign_sm2_SECRETKEYBYTES 32U
SODIUM_EXPORT
size_t crypto_sign_sm2_secretkeybytes(void);

#define crypto_sign_sm2_MESSAGEBYTES_MAX \
    (SODIUM_SIZE_MAX - crypto_sign_sm2_BYTES)
SODIUM_EXPORT
size_t crypto_sign_sm2_messagebytes_max(void);

SODIUM_EXPORT
int crypto_sign_sm2(unsigned char *sm, unsigned long long *smlen_p,
                    const unsigned char *m, unsigned long long mlen,
                    const unsigned char *sk)
            __attribute__ ((nonnull(1, 5)));

SODIUM_EXPORT
int crypto_sign_sm2_open(unsigned char *m, unsigned long long *mlen_p,
                         const unsigned char *sm, unsigned long long smlen,
                         const unsigned char *pk)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(3, 5)));

SODIUM_EXPORT
int crypto_sign_sm2_detached(unsigned char *sig, unsigned long long *siglen_p,
                             const unsigned char *m, unsigned long long mlen,
                             const unsigned char *sk)
            __attribute__ ((nonnull(1, 5)));

SODIUM_EXPORT
int crypto_sign_sm2_verify_detached(const unsigned char *sig,
                                    const unsigned char *m,
                                    unsigned long long mlen,
                                    const unsigned char *pk)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(1, 4)));

SODIUM_EXPORT
int crypto_sign_sm2_keypair(unsigned char *pk, unsigned char *sk)
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_sign_sm2_seed_keypair(unsigned char *pk, unsigned char *sk,
                                 const unsigned char *seed)
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_sign_sm2_sk_to_pk(unsigned char *pk, const unsigned char *sk)
            __attribute__ ((nonnull));

#ifdef __cplusplus
}
#endif

#endif
