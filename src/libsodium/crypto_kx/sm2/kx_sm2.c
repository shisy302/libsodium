#include <stddef.h>
#include <string.h>

#include "core.h"
#include "crypto_hash_sm3.h"
#include "crypto_kx_sm2.h"
#include "crypto_scalarmult_sm2.h"
#include "crypto_sign_sm2.h"
#include "private/common.h"
#include "utils.h"

int
crypto_kx_sm2_seed_keypair(unsigned char pk[crypto_kx_sm2_PUBLICKEYBYTES],
                           unsigned char sk[crypto_kx_sm2_SECRETKEYBYTES],
                           const unsigned char seed[crypto_kx_sm2_SEEDBYTES])
{
    return crypto_sign_sm2_seed_keypair(pk, sk, seed);
}

int
crypto_kx_sm2_keypair(unsigned char pk[crypto_kx_sm2_PUBLICKEYBYTES],
                      unsigned char sk[crypto_kx_sm2_SECRETKEYBYTES])
{
    return crypto_sign_sm2_keypair(pk, sk);
}

static int
kx_sm2_session_keys(unsigned char rx[crypto_kx_sm2_SESSIONKEYBYTES],
                    unsigned char tx[crypto_kx_sm2_SESSIONKEYBYTES],
                    const unsigned char my_sk[crypto_kx_sm2_SECRETKEYBYTES],
                    const unsigned char peer_pk[crypto_kx_sm2_PUBLICKEYBYTES],
                    const unsigned char client_pk[crypto_kx_sm2_PUBLICKEYBYTES],
                    const unsigned char server_pk[crypto_kx_sm2_PUBLICKEYBYTES])
{
    crypto_hash_sm3_state st;
    unsigned char q[crypto_scalarmult_sm2_BYTES];
    unsigned char b;

    if (rx == NULL) {
        rx = tx;
    }
    if (tx == NULL) {
        tx = rx;
    }
    if (rx == NULL) {
        sodium_misuse(); /* LCOV_EXCL_LINE */
    }
    if (crypto_scalarmult_sm2(q, my_sk, peer_pk) != 0) {
        return -1;
    }

    b = 0;
    crypto_hash_sm3_init(&st);
    crypto_hash_sm3_update(&st, q, sizeof q);
    crypto_hash_sm3_update(&st, client_pk, crypto_kx_sm2_PUBLICKEYBYTES);
    crypto_hash_sm3_update(&st, server_pk, crypto_kx_sm2_PUBLICKEYBYTES);
    crypto_hash_sm3_update(&st, &b, 1);
    crypto_hash_sm3_final(&st, rx);

    b = 1;
    crypto_hash_sm3_init(&st);
    crypto_hash_sm3_update(&st, q, sizeof q);
    crypto_hash_sm3_update(&st, client_pk, crypto_kx_sm2_PUBLICKEYBYTES);
    crypto_hash_sm3_update(&st, server_pk, crypto_kx_sm2_PUBLICKEYBYTES);
    crypto_hash_sm3_update(&st, &b, 1);
    crypto_hash_sm3_final(&st, tx);

    sodium_memzero(&st, sizeof st);
    sodium_memzero(q, sizeof q);

    return 0;
}

int
crypto_kx_sm2_client_session_keys(unsigned char rx[crypto_kx_sm2_SESSIONKEYBYTES],
                                  unsigned char tx[crypto_kx_sm2_SESSIONKEYBYTES],
                                  const unsigned char client_pk[crypto_kx_sm2_PUBLICKEYBYTES],
                                  const unsigned char client_sk[crypto_kx_sm2_SECRETKEYBYTES],
                                  const unsigned char server_pk[crypto_kx_sm2_PUBLICKEYBYTES])
{
    return kx_sm2_session_keys(rx, tx, client_sk, server_pk, client_pk,
                               server_pk);
}

int
crypto_kx_sm2_server_session_keys(unsigned char rx[crypto_kx_sm2_SESSIONKEYBYTES],
                                  unsigned char tx[crypto_kx_sm2_SESSIONKEYBYTES],
                                  const unsigned char server_pk[crypto_kx_sm2_PUBLICKEYBYTES],
                                  const unsigned char server_sk[crypto_kx_sm2_SECRETKEYBYTES],
                                  const unsigned char client_pk[crypto_kx_sm2_PUBLICKEYBYTES])
{
    return kx_sm2_session_keys(tx, rx, server_sk, client_pk, client_pk,
                               server_pk);
}

size_t
crypto_kx_sm2_publickeybytes(void)
{
    return crypto_kx_sm2_PUBLICKEYBYTES;
}

size_t
crypto_kx_sm2_secretkeybytes(void)
{
    return crypto_kx_sm2_SECRETKEYBYTES;
}

size_t
crypto_kx_sm2_seedbytes(void)
{
    return crypto_kx_sm2_SEEDBYTES;
}

size_t
crypto_kx_sm2_sessionkeybytes(void)
{
    return crypto_kx_sm2_SESSIONKEYBYTES;
}

const char *
crypto_kx_sm2_primitive(void)
{
    return crypto_kx_sm2_PRIMITIVE;
}
