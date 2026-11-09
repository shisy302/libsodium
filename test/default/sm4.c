#define TEST_NAME "sm4"
#include "cmptest.h"

static const unsigned char key[16] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
};

static const unsigned char nonce[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};

/* SM4 block cipher KAT (GB/T 32907): E(key, key) */
static const unsigned char block_kat[16] = {
    0x68, 0x1e, 0xdf, 0x34, 0xd2, 0x06, 0x96, 0x5e,
    0x86, 0xb3, 0xe9, 0x4f, 0x53, 0x6e, 0x42, 0x46
};

/* SM4-CTR keystream (nonce above), cross-checked with OpenSSL */
static const unsigned char ctr_kat[32] = {
    0x06, 0x98, 0x9c, 0x61, 0x3d, 0xa6, 0x68, 0xad,
    0x2a, 0x8d, 0xf7, 0x82, 0xe1, 0xa8, 0xf9, 0x6a,
    0x6f, 0x07, 0x0d, 0x4b, 0x40, 0xa3, 0xfc, 0x01,
    0xda, 0x91, 0x13, 0xe5, 0x81, 0x00, 0xad, 0x1a
};

int
main(void)
{
    unsigned char out[32];
    unsigned char msg[32];
    size_t        i;

    assert(crypto_stream_sm4_keybytes() == 16);
    assert(crypto_stream_sm4_noncebytes() == 16);

    /* Block cipher test: keystream block = E(nonce); use key as counter */
    crypto_stream_sm4(out, 16, key, key);
    assert(memcmp(out, block_kat, 16) == 0);
    printf("SM4(key)(key) = ");
    for (i = 0; i < 16; i++) {
        printf("%02x", out[i]);
    }
    printf("\n");

    /* CTR keystream */
    crypto_stream_sm4(out, 32, nonce, key);
    assert(memcmp(out, ctr_kat, 32) == 0);
    printf("SM4-CTR keystream = ");
    for (i = 0; i < 32; i++) {
        printf("%02x", out[i]);
    }
    printf("\n");

    /* XOR roundtrip */
    for (i = 0; i < 32; i++) {
        msg[i] = (unsigned char) i;
    }
    crypto_stream_sm4_xor(out, msg, 32, nonce, key);
    crypto_stream_sm4_xor(out, out, 32, nonce, key);
    assert(memcmp(out, msg, 32) == 0);
    printf("XOR roundtrip test passed\n");

    /* xor_ic equals stream starting at the given counter offset */
    {
        unsigned char a[32];
        unsigned char b[16];
        unsigned char n1[16];
        unsigned char n2[16];

        memcpy(n1, nonce, 16);
        n1[15]++;
        memcpy(n2, n1, 16);
        n2[15]++;

        crypto_stream_sm4_xor_ic(a, msg, 32, nonce, 1, key);
        crypto_stream_sm4_xor(b, msg, 16, n1, key);
        assert(memcmp(a, b, 16) == 0);
        crypto_stream_sm4_xor(b, msg + 16, 16, n2, key);
        assert(memcmp(a + 16, b, 16) == 0);
        printf("xor_ic test passed\n");
    }

    printf("OK\n");

    return 0;
}
