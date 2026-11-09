#define TEST_NAME "secretstream_sm4gcm"
#include "cmptest.h"

static unsigned char msg1[] = "first message";
static unsigned char msg2[] = "second message with rekey";
static unsigned char msg3[] = "final message";
static unsigned char ad[] = "additional data";

int
main(void)
{
    unsigned char k[crypto_secretstream_sm4gcm_KEYBYTES];
    unsigned char header[crypto_secretstream_sm4gcm_HEADERBYTES];
    unsigned char c1[sizeof msg1 + crypto_secretstream_sm4gcm_ABYTES];
    unsigned char c2[sizeof msg2 + crypto_secretstream_sm4gcm_ABYTES];
    unsigned char c3[sizeof msg3 + crypto_secretstream_sm4gcm_ABYTES];
    unsigned char m1[sizeof msg1];
    unsigned char m2[sizeof msg2];
    unsigned char m3[sizeof msg3];
    unsigned long long clen;
    unsigned long long mlen;
    unsigned char tag;
    crypto_secretstream_sm4gcm_state st_push, st_pull;

    assert(crypto_secretstream_sm4gcm_abytes() == 17);
    assert(crypto_secretstream_sm4gcm_headerbytes() == 12);
    assert(crypto_secretstream_sm4gcm_keybytes() == 16);
    assert(crypto_secretstream_sm4gcm_statebytes() ==
           sizeof(crypto_secretstream_sm4gcm_state));

    crypto_secretstream_sm4gcm_keygen(k);
    crypto_secretstream_sm4gcm_init_push(&st_push, header, k);
    crypto_secretstream_sm4gcm_init_pull(&st_pull, header, k);

    crypto_secretstream_sm4gcm_push(&st_push, c1, &clen, msg1, sizeof msg1 - 1U,
                                    ad, sizeof ad - 1U,
                                    crypto_secretstream_sm4gcm_tag_message());
    assert(clen == sizeof msg1 - 1U + crypto_secretstream_sm4gcm_ABYTES);
    crypto_secretstream_sm4gcm_pull(&st_pull, m1, &mlen, &tag, c1, clen, ad,
                                    sizeof ad - 1U);
    assert(mlen == sizeof msg1 - 1U);
    assert(tag == crypto_secretstream_sm4gcm_tag_message());
    assert(memcmp(msg1, m1, mlen) == 0);
    printf("message 1 roundtrip test passed\n");

    crypto_secretstream_sm4gcm_push(&st_push, c2, &clen, msg2, sizeof msg2 - 1U,
                                    ad, sizeof ad - 1U,
                                    crypto_secretstream_sm4gcm_tag_rekey());
    crypto_secretstream_sm4gcm_pull(&st_pull, m2, &mlen, &tag, c2, clen, ad,
                                    sizeof ad - 1U);
    assert(mlen == sizeof msg2 - 1U);
    assert(tag == crypto_secretstream_sm4gcm_tag_rekey());
    assert(memcmp(msg2, m2, mlen) == 0);
    printf("message 2 (rekey) roundtrip test passed\n");

    crypto_secretstream_sm4gcm_push(&st_push, c3, &clen, msg3, sizeof msg3 - 1U,
                                    ad, sizeof ad - 1U,
                                    crypto_secretstream_sm4gcm_tag_final());
    crypto_secretstream_sm4gcm_pull(&st_pull, m3, &mlen, &tag, c3, clen, ad,
                                    sizeof ad - 1U);
    assert(mlen == sizeof msg3 - 1U);
    assert(tag == crypto_secretstream_sm4gcm_tag_final());
    assert(memcmp(msg3, m3, mlen) == 0);
    printf("message 3 (final) roundtrip test passed\n");

    crypto_secretstream_sm4gcm_init_pull(&st_pull, header, k);
    c1[0] ^= 1;
    assert(crypto_secretstream_sm4gcm_pull(&st_pull, m1, &mlen, &tag, c1,
                                           sizeof msg1 - 1U + crypto_secretstream_sm4gcm_ABYTES,
                                           ad, sizeof ad - 1U) == -1);
    printf("tamper detection test passed\n");

    printf("OK\n");

    return 0;
}
