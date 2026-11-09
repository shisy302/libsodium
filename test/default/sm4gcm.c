#define TEST_NAME "sm4gcm"
#include "cmptest.h"

static const unsigned char key[16] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
};

static const unsigned char nonce[12] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b
};

static const unsigned char ad[13] = {
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
    0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac
};

static const unsigned char ct_kat[40] = {
    0x55, 0x20, 0x1a, 0x92, 0xb5, 0xb4, 0xaf, 0x18,
    0x6c, 0x89, 0x89, 0xa0, 0xd7, 0x51, 0x68, 0x5a,
    0x98, 0xe8, 0x3b, 0xbe, 0x54, 0x44, 0xa8, 0xa8,
    0x5e, 0xad, 0xb3, 0x34, 0x8c, 0xf0, 0x0d, 0x64,
    0x69, 0x24, 0xef, 0x79, 0x00, 0x2c, 0x1b, 0x32
};

static const unsigned char tag_kat[16] = {
    0x42, 0x3e, 0x63, 0x6b, 0x5f, 0x45, 0x43, 0x23,
    0x54, 0x53, 0x7b, 0xe4, 0x75, 0x1b, 0x7c, 0x36
};

int
main(void)
{
    unsigned char m[40];
    unsigned char c[40];
    unsigned char mac[16];
    unsigned char m2[40];
    size_t        i;
    int           ret;

    assert(crypto_aead_sm4gcm_keybytes() == 16);
    assert(crypto_aead_sm4gcm_nsecbytes() == 0);
    assert(crypto_aead_sm4gcm_npubbytes() == 12);
    assert(crypto_aead_sm4gcm_abytes() == 16);

    for (i = 0; i < sizeof m; i++) {
        m[i] = (unsigned char) i;
    }

    crypto_aead_sm4gcm_encrypt_detached(c, mac, NULL, m, sizeof m, ad, sizeof ad,
                                        NULL, nonce, key);
    assert(memcmp(c, ct_kat, sizeof c) == 0);
    assert(memcmp(mac, tag_kat, sizeof mac) == 0);
    printf("SM4-GCM encrypt = ");
    for (i = 0; i < sizeof c; i++) {
        printf("%02x", c[i]);
    }
    for (i = 0; i < sizeof mac; i++) {
        printf("%02x", mac[i]);
    }
    printf("\n");

    ret = crypto_aead_sm4gcm_decrypt_detached(m2, NULL, c, sizeof c, mac, ad,
                                              sizeof ad, nonce, key);
    assert(ret == 0);
    assert(memcmp(m, m2, sizeof m) == 0);
    printf("Decrypt roundtrip test passed\n");

    mac[0] ^= 1;
    ret = crypto_aead_sm4gcm_decrypt_detached(m2, NULL, c, sizeof c, mac, ad,
                                              sizeof ad, nonce, key);
    assert(ret == -1);
    printf("Tamper detection test passed\n");

    {
        unsigned char bigc[sizeof c + crypto_aead_sm4gcm_ABYTES];
        unsigned long long bigc_len = 0;
        unsigned long long mlen = 0;

        ret = crypto_aead_sm4gcm_encrypt(bigc, &bigc_len, m, sizeof m, ad,
                                         sizeof ad, NULL, nonce, key);
        assert(ret == 0);
        assert(bigc_len == sizeof m + crypto_aead_sm4gcm_ABYTES);
        ret = crypto_aead_sm4gcm_decrypt(m2, &mlen, NULL, bigc, bigc_len, ad,
                                         sizeof ad, nonce, key);
        assert(ret == 0);
        assert(mlen == sizeof m);
        assert(memcmp(m, m2, sizeof m) == 0);
        printf("Combined API test passed\n");
    }

    printf("OK\n");

    return 0;
}
