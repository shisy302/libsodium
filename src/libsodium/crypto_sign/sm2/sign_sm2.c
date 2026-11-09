#include <stdint.h>
#include <string.h>

#include "../../crypto_core/sm2/ref/constants.h"
#include "../../crypto_core/sm2/ref/fe.h"
#include "../../crypto_core/sm2/ref/ge.h"
#include "crypto_hash_sm3.h"
#include "crypto_sign_sm2.h"
#include "private/common.h"
#include "randombytes.h"
#include "utils.h"

#include "ref/sign_sm2_ref.h"

size_t
crypto_sign_sm2_bytes(void)
{
    return crypto_sign_sm2_BYTES;
}

size_t
crypto_sign_sm2_seedbytes(void)
{
    return crypto_sign_sm2_SEEDBYTES;
}

size_t
crypto_sign_sm2_publickeybytes(void)
{
    return crypto_sign_sm2_PUBLICKEYBYTES;
}

size_t
crypto_sign_sm2_secretkeybytes(void)
{
    return crypto_sign_sm2_SECRETKEYBYTES;
}

size_t
crypto_sign_sm2_messagebytes_max(void)
{
    return crypto_sign_sm2_MESSAGEBYTES_MAX;
}

static void
sm2_scalar_from_bytes(bn r, const unsigned char in[32])
{
    bn512 t;

    bn_from_bytes(r, in);
    bn_set_zero(t);
    t[0] = r[0];
    t[1] = r[1];
    t[2] = r[2];
    t[3] = r[3];
    t[4] = t[5] = t[6] = t[7] = 0;
    bn_reduce(r, t, SM2_N, SM2_CN);
}

int
crypto_sign_sm2_sk_to_pk(unsigned char *pk, const unsigned char *sk)
{
    bn d;
    sm2_point P;
    sm2_affine A;

    bn_from_bytes(d, sk);
    if (bn_is_zero(d) || bn_cmp(d, SM2_N) >= 0) {
        sodium_memzero(&d, sizeof d);
        return -1;
    }
    sm2_point_mul_generator(&P, d);
    sm2_point_to_affine(&A, &P);
    bn_to_bytes(pk, A.x);
    bn_to_bytes(pk + 32, A.y);

    sodium_memzero(&d, sizeof d);
    sodium_memzero(&P, sizeof P);
    sodium_memzero(&A, sizeof A);

    return 0;
}

int
crypto_sign_sm2_keypair(unsigned char *pk, unsigned char *sk)
{
    unsigned char seed[32];

    randombytes_buf(seed, sizeof seed);

    return crypto_sign_sm2_seed_keypair(pk, sk, seed);
}

int
crypto_sign_sm2_seed_keypair(unsigned char *pk, unsigned char *sk,
                             const unsigned char *seed)
{
    unsigned char counter = 0;
    unsigned char hash[32];
    bn d;

    do {
        crypto_hash_sm3_state st;

        crypto_hash_sm3_init(&st);
        crypto_hash_sm3_update(&st, seed, crypto_sign_sm2_SEEDBYTES);
        crypto_hash_sm3_update(&st, &counter, 1);
        crypto_hash_sm3_final(&st, hash);
        counter++;
        sm2_scalar_from_bytes(d, hash);
    } while (bn_is_zero(d));

    bn_to_bytes(sk, d);

    sodium_memzero(&hash, sizeof hash);
    sodium_memzero(&d, sizeof d);

    return crypto_sign_sm2_sk_to_pk(pk, sk);
}

int
crypto_sign_sm2_detached(unsigned char *sig, unsigned long long *siglen_p,
                         const unsigned char *m, unsigned long long mlen,
                         const unsigned char *sk)
{
    if (siglen_p != NULL) {
        *siglen_p = crypto_sign_sm2_BYTES;
    }
    return crypto_sign_sm2_detached_ref(sig, m, mlen, sk);
}

int
crypto_sign_sm2_verify_detached(const unsigned char *sig,
                                const unsigned char *m, unsigned long long mlen,
                                const unsigned char *pk)
{
    return crypto_sign_sm2_verify_detached_ref(sig, m, mlen, pk);
}

int
crypto_sign_sm2(unsigned char *sm, unsigned long long *smlen_p,
                const unsigned char *m, unsigned long long mlen,
                const unsigned char *sk)
{
    unsigned long long siglen = crypto_sign_sm2_BYTES;
    int                ret;

    memcpy(sm, m, mlen);
    ret = crypto_sign_sm2_detached_ref(sm + mlen, m, mlen, sk);
    if (smlen_p != NULL) {
        *smlen_p = mlen + siglen;
    }
    return ret;
}

int
crypto_sign_sm2_open(unsigned char *m, unsigned long long *mlen_p,
                     const unsigned char *sm, unsigned long long smlen,
                     const unsigned char *pk)
{
    unsigned long long mlen;

    if (smlen < crypto_sign_sm2_BYTES) {
        return -1;
    }
    mlen = smlen - crypto_sign_sm2_BYTES;
    if (crypto_sign_sm2_verify_detached_ref(sm + mlen, sm, mlen, pk) != 0) {
        sodium_memzero(m, mlen);
        return -1;
    }
    memmove(m, sm, mlen);
    if (mlen_p != NULL) {
        *mlen_p = mlen;
    }
    return 0;
}
