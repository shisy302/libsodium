#include <stddef.h>
#include <string.h>

#include "crypto_aead_sm4gcm.h"
#include "crypto_box_sm2sm4gcm.h"
#include "crypto_hash_sm3.h"
#include "crypto_scalarmult_sm2.h"
#include "crypto_sign_sm2.h"
#include "private/common.h"
#include "utils.h"

size_t
crypto_box_sm2sm4gcm_seedbytes(void)
{
    return crypto_box_sm2sm4gcm_SEEDBYTES;
}

size_t
crypto_box_sm2sm4gcm_publickeybytes(void)
{
    return crypto_box_sm2sm4gcm_PUBLICKEYBYTES;
}

size_t
crypto_box_sm2sm4gcm_secretkeybytes(void)
{
    return crypto_box_sm2sm4gcm_SECRETKEYBYTES;
}

size_t
crypto_box_sm2sm4gcm_beforenmbytes(void)
{
    return crypto_box_sm2sm4gcm_BEFORENMBYTES;
}

size_t
crypto_box_sm2sm4gcm_noncebytes(void)
{
    return crypto_box_sm2sm4gcm_NONCEBYTES;
}

size_t
crypto_box_sm2sm4gcm_macbytes(void)
{
    return crypto_box_sm2sm4gcm_MACBYTES;
}

size_t
crypto_box_sm2sm4gcm_messagebytes_max(void)
{
    return crypto_box_sm2sm4gcm_MESSAGEBYTES_MAX;
}

const char *
crypto_box_sm2sm4gcm_primitive(void)
{
    return crypto_box_sm2sm4gcm_PRIMITIVE;
}

int
crypto_box_sm2sm4gcm_seed_keypair(unsigned char *pk, unsigned char *sk,
                                  const unsigned char *seed)
{
    return crypto_sign_sm2_seed_keypair(pk, sk, seed);
}

int
crypto_box_sm2sm4gcm_keypair(unsigned char *pk, unsigned char *sk)
{
    return crypto_sign_sm2_keypair(pk, sk);
}

int
crypto_box_sm2sm4gcm_beforenm(unsigned char *k, const unsigned char *pk,
                              const unsigned char *sk)
{
    unsigned char q[crypto_scalarmult_sm2_BYTES];

    if (crypto_scalarmult_sm2(q, sk, pk) != 0) {
        return -1;
    }
    crypto_hash_sm3(k, q, sizeof q);

    sodium_memzero(q, sizeof q);
    return 0;
}

int
crypto_box_sm2sm4gcm_easy_afternm(unsigned char *c, const unsigned char *m,
                                  unsigned long long mlen,
                                  const unsigned char *n,
                                  const unsigned char *k)
{
    unsigned long long clen = 0;
    int                ret;

    ret = crypto_aead_sm4gcm_encrypt(c, &clen, m, mlen, NULL, 0, NULL, n, k);
    (void) clen;

    return ret;
}

int
crypto_box_sm2sm4gcm_open_easy_afternm(unsigned char *m,
                                       const unsigned char *c,
                                       unsigned long long clen,
                                       const unsigned char *n,
                                       const unsigned char *k)
{
    unsigned long long mlen = 0;
    int                ret;

    ret = crypto_aead_sm4gcm_decrypt(m, &mlen, NULL, c, clen, NULL, 0, n, k);
    (void) mlen;

    return ret;
}

int
crypto_box_sm2sm4gcm_detached_afternm(unsigned char *c, unsigned char *mac,
                                      const unsigned char *m,
                                      unsigned long long mlen,
                                      const unsigned char *n,
                                      const unsigned char *k)
{
    return crypto_aead_sm4gcm_encrypt_detached(c, mac, NULL, m, mlen, NULL, 0,
                                               NULL, n, k);
}

int
crypto_box_sm2sm4gcm_open_detached_afternm(unsigned char *m,
                                           const unsigned char *c,
                                           const unsigned char *mac,
                                           unsigned long long clen,
                                           const unsigned char *n,
                                           const unsigned char *k)
{
    return crypto_aead_sm4gcm_decrypt_detached(m, NULL, c, clen, mac, NULL, 0,
                                               n, k);
}

int
crypto_box_sm2sm4gcm_easy(unsigned char *c, const unsigned char *m,
                          unsigned long long mlen, const unsigned char *n,
                          const unsigned char *pk, const unsigned char *sk)
{
    unsigned char k[crypto_box_sm2sm4gcm_BEFORENMBYTES];
    int           ret;

    if (crypto_box_sm2sm4gcm_beforenm(k, pk, sk) != 0) {
        return -1;
    }
    ret = crypto_box_sm2sm4gcm_easy_afternm(c, m, mlen, n, k);
    sodium_memzero(k, sizeof k);

    return ret;
}

int
crypto_box_sm2sm4gcm_open_easy(unsigned char *m, const unsigned char *c,
                               unsigned long long clen,
                               const unsigned char *n,
                               const unsigned char *pk,
                               const unsigned char *sk)
{
    unsigned char k[crypto_box_sm2sm4gcm_BEFORENMBYTES];
    int           ret;

    if (crypto_box_sm2sm4gcm_beforenm(k, pk, sk) != 0) {
        return -1;
    }
    ret = crypto_box_sm2sm4gcm_open_easy_afternm(m, c, clen, n, k);
    sodium_memzero(k, sizeof k);

    return ret;
}

int
crypto_box_sm2sm4gcm_detached(unsigned char *c, unsigned char *mac,
                              const unsigned char *m,
                              unsigned long long mlen,
                              const unsigned char *n,
                              const unsigned char *pk,
                              const unsigned char *sk)
{
    unsigned char k[crypto_box_sm2sm4gcm_BEFORENMBYTES];
    int           ret;

    if (crypto_box_sm2sm4gcm_beforenm(k, pk, sk) != 0) {
        return -1;
    }
    ret = crypto_box_sm2sm4gcm_detached_afternm(c, mac, m, mlen, n, k);
    sodium_memzero(k, sizeof k);

    return ret;
}

int
crypto_box_sm2sm4gcm_open_detached(unsigned char *m,
                                   const unsigned char *c,
                                   const unsigned char *mac,
                                   unsigned long long clen,
                                   const unsigned char *n,
                                   const unsigned char *pk,
                                   const unsigned char *sk)
{
    unsigned char k[crypto_box_sm2sm4gcm_BEFORENMBYTES];
    int           ret;

    if (crypto_box_sm2sm4gcm_beforenm(k, pk, sk) != 0) {
        return -1;
    }
    ret = crypto_box_sm2sm4gcm_open_detached_afternm(m, c, mac, clen, n, k);
    sodium_memzero(k, sizeof k);

    return ret;
}
