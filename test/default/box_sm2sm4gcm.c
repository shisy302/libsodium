#define TEST_NAME "box_sm2sm4gcm"
#include "cmptest.h"

static const unsigned char seed_a[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

static const unsigned char seed_b[32] = {
    0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8,
    0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0,
    0xef, 0xee, 0xed, 0xec, 0xeb, 0xea, 0xe9, 0xe8,
    0xe7, 0xe6, 0xe5, 0xe4, 0xe3, 0xe2, 0xe1, 0xe0
};

static unsigned char m[] = "box sm2sm4gcm test";
static unsigned char nonce[12] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b
};

int
main(void)
{
    unsigned char pka[64], ska[32];
    unsigned char pkb[64], skb[32];
    unsigned char ka[32], kb[32];
    unsigned char c[sizeof m + 16];
    unsigned char mac[16];
    unsigned char m2[sizeof m];
    size_t i;

    assert(crypto_box_sm2sm4gcm_publickeybytes() == 64);
    assert(crypto_box_sm2sm4gcm_secretkeybytes() == 32);
    assert(crypto_box_sm2sm4gcm_beforenmbytes() == 32);
    assert(crypto_box_sm2sm4gcm_noncebytes() == 12);
    assert(crypto_box_sm2sm4gcm_macbytes() == 16);

    crypto_box_sm2sm4gcm_seed_keypair(pka, ska, seed_a);
    crypto_box_sm2sm4gcm_seed_keypair(pkb, skb, seed_b);

    crypto_box_sm2sm4gcm_beforenm(ka, pkb, ska);
    crypto_box_sm2sm4gcm_beforenm(kb, pka, skb);
    assert(memcmp(ka, kb, 32) == 0);
    printf("shared key agreement test passed\n");

    crypto_box_sm2sm4gcm_easy(c, m, sizeof m - 1U, nonce, pkb, ska);
    assert(crypto_box_sm2sm4gcm_open_easy(m2, c, sizeof m - 1U + 16,
                                          nonce, pka, skb) == 0);
    assert(memcmp(m, m2, sizeof m - 1U) == 0);
    printf("easy roundtrip test passed\n");

    c[0] ^= 1;
    assert(crypto_box_sm2sm4gcm_open_easy(m2, c, sizeof m - 1U + 16,
                                          nonce, pka, skb) == -1);
    c[0] ^= 1;
    printf("tamper detection test passed\n");

    crypto_box_sm2sm4gcm_detached(c, mac, m, sizeof m - 1U, nonce, pka, skb);
    assert(crypto_box_sm2sm4gcm_open_detached(m2, c, mac, sizeof m - 1U,
                                              nonce, pkb, ska) == 0);
    assert(memcmp(m, m2, sizeof m - 1U) == 0);
    printf("detached roundtrip test passed\n");

    crypto_box_sm2sm4gcm_easy_afternm(c, m, sizeof m - 1U, nonce, ka);
    assert(crypto_box_sm2sm4gcm_open_easy_afternm(m2, c, sizeof m - 1U + 16,
                                                  nonce, kb) == 0);
    assert(memcmp(m, m2, sizeof m - 1U) == 0);
    printf("afternm roundtrip test passed\n");

    printf("OK\n");

    return 0;
}
