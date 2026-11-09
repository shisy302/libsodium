#define TEST_NAME "sm2_sign"
#include "cmptest.h"

static const unsigned char seed[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

static const unsigned char sk_kat[32] = {
    0xf4, 0xfc, 0xa2, 0x7d, 0x08, 0x09, 0x89, 0x16,
    0x7f, 0xb0, 0xe3, 0xcb, 0x15, 0x78, 0x19, 0x6c,
    0xd1, 0xb3, 0x7a, 0x96, 0x81, 0x8a, 0x15, 0x2a,
    0x6c, 0xcf, 0x9f, 0x66, 0x4b, 0x0e, 0x30, 0xdc
};

static const unsigned char pk_kat[64] = {
    0x96, 0x37, 0xc2, 0xcb, 0xc7, 0xe4, 0xa8, 0x6e,
    0x98, 0x9f, 0x11, 0x27, 0x7b, 0x3e, 0x80, 0x54,
    0x76, 0xa0, 0x9f, 0xf6, 0x2c, 0x85, 0x15, 0xa4,
    0x9c, 0xf0, 0x3a, 0x4e, 0xdd, 0x53, 0xcd, 0xbe,
    0x44, 0xde, 0x36, 0x56, 0x37, 0x29, 0x5d, 0xa5,
    0x5c, 0xd7, 0xd3, 0xfd, 0x64, 0x50, 0x2b, 0x53,
    0x22, 0xd6, 0x0e, 0x67, 0x25, 0x2d, 0xc8, 0x73,
    0x5e, 0x63, 0xfa, 0xcc, 0xe3, 0x0e, 0x8c, 0xd8
};

static unsigned char m[] = "hello sm2";

int
main(void)
{
    unsigned char pk[64];
    unsigned char sk[32];
    unsigned char sig[64];
    unsigned char sm[sizeof m + 64];
    unsigned char m2[sizeof m];
    unsigned long long siglen;
    unsigned long long smlen;
    unsigned long long mlen;
    size_t i;

    assert(crypto_sign_sm2_bytes() == 64);
    assert(crypto_sign_sm2_seedbytes() == 32);
    assert(crypto_sign_sm2_publickeybytes() == 64);
    assert(crypto_sign_sm2_secretkeybytes() == 32);

    crypto_sign_sm2_seed_keypair(pk, sk, seed);
    assert(memcmp(sk, sk_kat, 32) == 0);
    assert(memcmp(pk, pk_kat, 64) == 0);
    printf("seed keypair = ");
    for (i = 0; i < 64; i++) {
        printf("%02x", pk[i]);
    }
    printf("\n");

    crypto_sign_sm2_sk_to_pk(pk, sk);
    assert(memcmp(pk, pk_kat, 64) == 0);
    printf("sk_to_pk test passed\n");

    crypto_sign_sm2_detached(sig, &siglen, m, sizeof m - 1U, sk);
    assert(siglen == 64);
    assert(crypto_sign_sm2_verify_detached(sig, m, sizeof m - 1U, pk) == 0);
    printf("detached sign/verify test passed\n");

    sig[0] ^= 1;
    assert(crypto_sign_sm2_verify_detached(sig, m, sizeof m - 1U, pk) == -1);
    sig[0] ^= 1;
    printf("tamper detection test passed\n");

    crypto_sign_sm2(sm, &smlen, m, sizeof m - 1U, sk);
    assert(smlen == sizeof m - 1U + 64);
    assert(crypto_sign_sm2_open(m2, &mlen, sm, smlen, pk) == 0);
    assert(mlen == sizeof m - 1U);
    assert(memcmp(m, m2, mlen) == 0);
    printf("combined sign/open test passed\n");

    printf("OK\n");

    return 0;
}
