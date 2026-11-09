#ifndef crypto_kx_sm2_H
#define crypto_kx_sm2_H

/*
 * SM2 key exchange (libsodium crypto_kx style).
 *
 * SM2 ECDH (GB/T 32918.3) + SM3-based KDF. Session keys are 32 bytes.
 */

#include <stddef.h>

#include "export.h"

#ifdef __cplusplus
# ifdef __GNUC__
#  pragma GCC diagnostic ignored "-Wlong-long"
# endif
extern "C" {
#endif

#define crypto_kx_sm2_PUBLICKEYBYTES 64U
SODIUM_EXPORT
size_t crypto_kx_sm2_publickeybytes(void);

#define crypto_kx_sm2_SECRETKEYBYTES 32U
SODIUM_EXPORT
size_t crypto_kx_sm2_secretkeybytes(void);

#define crypto_kx_sm2_SEEDBYTES 32U
SODIUM_EXPORT
size_t crypto_kx_sm2_seedbytes(void);

#define crypto_kx_sm2_SESSIONKEYBYTES 32U
SODIUM_EXPORT
size_t crypto_kx_sm2_sessionkeybytes(void);

#define crypto_kx_sm2_PRIMITIVE "sm2sm3"
SODIUM_EXPORT
const char *crypto_kx_sm2_primitive(void);

SODIUM_EXPORT
int crypto_kx_sm2_seed_keypair(unsigned char pk[crypto_kx_sm2_PUBLICKEYBYTES],
                               unsigned char sk[crypto_kx_sm2_SECRETKEYBYTES],
                               const unsigned char seed[crypto_kx_sm2_SEEDBYTES])
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_kx_sm2_keypair(unsigned char pk[crypto_kx_sm2_PUBLICKEYBYTES],
                          unsigned char sk[crypto_kx_sm2_SECRETKEYBYTES])
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_kx_sm2_client_session_keys(unsigned char rx[crypto_kx_sm2_SESSIONKEYBYTES],
                                      unsigned char tx[crypto_kx_sm2_SESSIONKEYBYTES],
                                      const unsigned char client_pk[crypto_kx_sm2_PUBLICKEYBYTES],
                                      const unsigned char client_sk[crypto_kx_sm2_SECRETKEYBYTES],
                                      const unsigned char server_pk[crypto_kx_sm2_PUBLICKEYBYTES])
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(3, 4, 5)));

SODIUM_EXPORT
int crypto_kx_sm2_server_session_keys(unsigned char rx[crypto_kx_sm2_SESSIONKEYBYTES],
                                      unsigned char tx[crypto_kx_sm2_SESSIONKEYBYTES],
                                      const unsigned char server_pk[crypto_kx_sm2_PUBLICKEYBYTES],
                                      const unsigned char server_sk[crypto_kx_sm2_SECRETKEYBYTES],
                                      const unsigned char client_pk[crypto_kx_sm2_PUBLICKEYBYTES])
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(3, 4, 5)));

#ifdef __cplusplus
}
#endif

#endif
