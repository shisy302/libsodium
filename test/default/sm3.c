#define TEST_NAME "sm3"
#include "cmptest.h"

static const unsigned char msg_abc[] = { 0x61, 0x62, 0x63 };

static const unsigned char msg_abcd64[64] = {
    0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64,
    0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64,
    0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64,
    0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64,
    0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64, 0x61, 0x62, 0x63, 0x64,
    0x61, 0x62, 0x63, 0x64
};

static const unsigned char out_empty[32] = {
    0x1a, 0xb2, 0x1d, 0x83, 0x55, 0xcf, 0xa1, 0x7f, 0x8e, 0x61, 0x19, 0x48,
    0x31, 0xe8, 0x1a, 0x8f, 0x22, 0xbe, 0xc8, 0xc7, 0x28, 0xfe, 0xfb, 0x74,
    0x7e, 0xd0, 0x35, 0xeb, 0x50, 0x82, 0xaa, 0x2b
};

static const unsigned char out_abc[32] = {
    0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9, 0xd1, 0xf2, 0xd4, 0x6b,
    0xdc, 0x10, 0xe4, 0xe2, 0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2,
    0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0
};

static const unsigned char out_abcd64[32] = {
    0xde, 0xbe, 0x9f, 0xf9, 0x22, 0x75, 0xb8, 0xa1, 0x38, 0x60, 0x48, 0x89,
    0xc1, 0x8e, 0x5a, 0x4d, 0x6f, 0xdb, 0x70, 0xe5, 0x38, 0x7e, 0x57, 0x65,
    0x29, 0x3d, 0xcb, 0xa3, 0x9c, 0x0c, 0x57, 0x32
};

int
main(void)
{
    unsigned char          out[32];
    crypto_hash_sm3_state state;
    size_t                 i;

    assert(crypto_hash_sm3_bytes() == 32);
    assert(crypto_hash_sm3_statebytes() == sizeof(crypto_hash_sm3_state));

    crypto_hash_sm3(out, NULL, 0);
    assert(memcmp(out, out_empty, 32) == 0);
    printf("SM3(\"\") = ");
    for (i = 0; i < 32; i++) {
        printf("%02x", out[i]);
    }
    printf("\n");

    crypto_hash_sm3(out, msg_abc, 3);
    assert(memcmp(out, out_abc, 32) == 0);
    printf("SM3(\"abc\") = ");
    for (i = 0; i < 32; i++) {
        printf("%02x", out[i]);
    }
    printf("\n");

    crypto_hash_sm3(out, msg_abcd64, 64);
    assert(memcmp(out, out_abcd64, 32) == 0);
    printf("SM3(\"abcd\" x 16) = ");
    for (i = 0; i < 32; i++) {
        printf("%02x", out[i]);
    }
    printf("\n");

    crypto_hash_sm3_init(&state);
    crypto_hash_sm3_update(&state, msg_abc, 3);
    crypto_hash_sm3_final(&state, out);
    assert(memcmp(out, out_abc, 32) == 0);
    printf("Streaming API test passed\n");

    crypto_hash_sm3_init(&state);
    crypto_hash_sm3_update(&state, msg_abc, 1);
    crypto_hash_sm3_update(&state, msg_abc + 1, 1);
    crypto_hash_sm3_update(&state, msg_abc + 2, 1);
    crypto_hash_sm3_final(&state, out);
    assert(memcmp(out, out_abc, 32) == 0);
    printf("Chunked update test passed\n");

    {
        unsigned char msg[64];
        unsigned char out1[32];
        unsigned char out2[32];

        memset(msg, 0xAB, sizeof msg);
        crypto_hash_sm3(out1, msg, sizeof msg);
        crypto_hash_sm3_init(&state);
        crypto_hash_sm3_update(&state, msg, sizeof msg);
        crypto_hash_sm3_final(&state, out2);
        assert(memcmp(out1, out2, 32) == 0);
        printf("Block boundary test passed\n");
    }

    {
        unsigned char msg[65];
        unsigned char out1[32];
        unsigned char out2[32];

        memset(msg, 0xCD, sizeof msg);
        crypto_hash_sm3(out1, msg, sizeof msg);
        crypto_hash_sm3_init(&state);
        crypto_hash_sm3_update(&state, msg, 40);
        crypto_hash_sm3_update(&state, msg + 40, 25);
        crypto_hash_sm3_final(&state, out2);
        assert(memcmp(out1, out2, 32) == 0);
        printf("Block+1 boundary test passed\n");
    }

    printf("OK\n");

    return 0;
}
