#define TEST_NAME "hmacsm3"
#include "cmptest.h"

static unsigned char key1[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

static unsigned char key2[32] = "Jefe";
static unsigned char c[]     = "what do ya want for nothing?";

static unsigned char out1[32] = {
    0xa8, 0xf9, 0x5c, 0xf2, 0x6f, 0x20, 0x49, 0x57, 0xe7, 0xca, 0x73, 0xc9,
    0x60, 0x2a, 0x25, 0xdd, 0xa3, 0x5f, 0x16, 0x8b, 0x28, 0x10, 0x3b, 0x51,
    0xdf, 0xc9, 0x68, 0xc8, 0x10, 0x41, 0x6b, 0x63
};

static unsigned char out2[32] = {
    0x2e, 0x87, 0xf1, 0xd1, 0x68, 0x62, 0xe6, 0xd9, 0x64, 0xb5, 0x0a, 0x52,
    0x00, 0xbf, 0x2b, 0x10, 0xb7, 0x64, 0xfa, 0xa9, 0x68, 0x0a, 0x29, 0x6a,
    0x24, 0x05, 0xf2, 0x4b, 0xec, 0x39, 0xf8, 0x82
};

int
main(void)
{
    unsigned char             h[32];
    crypto_auth_hmacsm3_state state;
    size_t                    i;

    assert(crypto_auth_hmacsm3_bytes() == 32);
    assert(crypto_auth_hmacsm3_keybytes() == 32);
    assert(crypto_auth_hmacsm3_statebytes() == sizeof(crypto_auth_hmacsm3_state));

    crypto_auth_hmacsm3(h, (const unsigned char *) "abc", 3, key1);
    assert(memcmp(h, out1, 32) == 0);
    printf("HMAC-SM3(key=0..31, \"abc\") = ");
    for (i = 0; i < 32; i++) {
        printf("%02x", h[i]);
    }
    printf("\n");

    crypto_auth_hmacsm3(h, c, sizeof c - 1U, key2);
    assert(memcmp(h, out2, 32) == 0);
    printf("HMAC-SM3(key=\"Jefe\", \"what do ya want for nothing?\") = ");
    for (i = 0; i < 32; i++) {
        printf("%02x", h[i]);
    }
    printf("\n");

    assert(crypto_auth_hmacsm3_verify(out1, (const unsigned char *) "abc", 3,
                                      key1) == 0);
    printf("Verify test passed\n");

    crypto_auth_hmacsm3_init(&state, key1, crypto_auth_hmacsm3_keybytes());
    crypto_auth_hmacsm3_update(&state, (const unsigned char *) "a", 1);
    crypto_auth_hmacsm3_update(&state, (const unsigned char *) "bc", 2);
    crypto_auth_hmacsm3_final(&state, h);
    assert(memcmp(h, out1, 32) == 0);
    printf("Streaming API test passed\n");

    {
        unsigned char khash[32];

        crypto_auth_hmacsm3_init(&state, key2, sizeof key2);
        crypto_auth_hmacsm3_update(&state, c, sizeof c - 1U);
        crypto_auth_hmacsm3_final(&state, khash);
        assert(memcmp(khash, out2, 32) == 0);
        printf("Long key (sizeof key2) test passed\n");
    }

    printf("OK\n");

    return 0;
}
