#ifndef crypto_box_sm2sm4gcm_H
#define crypto_box_sm2sm4gcm_H

/*
 * crypto_box variant using SM2 ECDH key agreement and SM4-GCM AEAD.
 */

#include <stddef.h>

#include "crypto_aead_sm4gcm.h"
#include "export.h"

#ifdef __cplusplus
# ifdef __GNUC__
#  pragma GCC diagnostic ignored "-Wlong-long"
# endif
extern "C" {
#endif

#define crypto_box_sm2sm4gcm_SEEDBYTES 32U
SODIUM_EXPORT
size_t crypto_box_sm2sm4gcm_seedbytes(void);

#define crypto_box_sm2sm4gcm_PUBLICKEYBYTES 64U
SODIUM_EXPORT
size_t crypto_box_sm2sm4gcm_publickeybytes(void);

#define crypto_box_sm2sm4gcm_SECRETKEYBYTES 32U
SODIUM_EXPORT
size_t crypto_box_sm2sm4gcm_secretkeybytes(void);

#define crypto_box_sm2sm4gcm_BEFORENMBYTES 32U
SODIUM_EXPORT
size_t crypto_box_sm2sm4gcm_beforenmbytes(void);

#define crypto_box_sm2sm4gcm_NONCEBYTES crypto_aead_sm4gcm_NPUBBYTES
SODIUM_EXPORT
size_t crypto_box_sm2sm4gcm_noncebytes(void);

#define crypto_box_sm2sm4gcm_MACBYTES crypto_aead_sm4gcm_ABYTES
SODIUM_EXPORT
size_t crypto_box_sm2sm4gcm_macbytes(void);

#define crypto_box_sm2sm4gcm_MESSAGEBYTES_MAX \
    crypto_aead_sm4gcm_MESSAGEBYTES_MAX
SODIUM_EXPORT
size_t crypto_box_sm2sm4gcm_messagebytes_max(void);

#define crypto_box_sm2sm4gcm_PRIMITIVE "sm2sm4gcm"
SODIUM_EXPORT
const char *crypto_box_sm2sm4gcm_primitive(void);

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_seed_keypair(unsigned char *pk, unsigned char *sk,
                                      const unsigned char *seed)
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_keypair(unsigned char *pk, unsigned char *sk)
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_beforenm(unsigned char *k, const unsigned char *pk,
                                  const unsigned char *sk)
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_easy_afternm(unsigned char *c, const unsigned char *m,
                                      unsigned long long mlen,
                                      const unsigned char *n,
                                      const unsigned char *k)
            __attribute__ ((nonnull(1, 4, 5)));

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_open_easy_afternm(unsigned char *m,
                                           const unsigned char *c,
                                           unsigned long long clen,
                                           const unsigned char *n,
                                           const unsigned char *k)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(2, 4, 5)));

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_detached_afternm(unsigned char *c, unsigned char *mac,
                                          const unsigned char *m,
                                          unsigned long long mlen,
                                          const unsigned char *n,
                                          const unsigned char *k)
            __attribute__ ((nonnull(1, 2, 5, 6)));

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_open_detached_afternm(unsigned char *m,
                                               const unsigned char *c,
                                               const unsigned char *mac,
                                               unsigned long long clen,
                                               const unsigned char *n,
                                               const unsigned char *k)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(2, 3, 5, 6)));

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_easy(unsigned char *c, const unsigned char *m,
                              unsigned long long mlen, const unsigned char *n,
                              const unsigned char *pk, const unsigned char *sk)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(1, 4, 5, 6)));

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_open_easy(unsigned char *m, const unsigned char *c,
                                   unsigned long long clen,
                                   const unsigned char *n,
                                   const unsigned char *pk,
                                   const unsigned char *sk)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(2, 4, 5, 6)));

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_detached(unsigned char *c, unsigned char *mac,
                                  const unsigned char *m,
                                  unsigned long long mlen,
                                  const unsigned char *n,
                                  const unsigned char *pk,
                                  const unsigned char *sk)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(1, 2, 5, 6, 7)));

SODIUM_EXPORT
int crypto_box_sm2sm4gcm_open_detached(unsigned char *m,
                                       const unsigned char *c,
                                       const unsigned char *mac,
                                       unsigned long long clen,
                                       const unsigned char *n,
                                       const unsigned char *pk,
                                       const unsigned char *sk)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(2, 3, 5, 6, 7)));

#ifdef __cplusplus
}
#endif

#endif
