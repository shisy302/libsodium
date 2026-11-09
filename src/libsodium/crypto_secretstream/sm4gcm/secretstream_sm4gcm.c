#include <stdint.h>
#include <string.h>

#include "core.h"
#include "crypto_aead_sm4gcm.h"
#include "crypto_hash_sm3.h"
#include "crypto_secretstream_sm4gcm.h"
#include "private/common.h"
#include "randombytes.h"
#include "utils.h"

size_t
crypto_secretstream_sm4gcm_abytes(void)
{
    return crypto_secretstream_sm4gcm_ABYTES;
}

size_t
crypto_secretstream_sm4gcm_headerbytes(void)
{
    return crypto_secretstream_sm4gcm_HEADERBYTES;
}

size_t
crypto_secretstream_sm4gcm_keybytes(void)
{
    return crypto_secretstream_sm4gcm_KEYBYTES;
}

size_t
crypto_secretstream_sm4gcm_messagebytes_max(void)
{
    return crypto_secretstream_sm4gcm_MESSAGEBYTES_MAX;
}

size_t
crypto_secretstream_sm4gcm_statebytes(void)
{
    return sizeof(crypto_secretstream_sm4gcm_state);
}

unsigned char
crypto_secretstream_sm4gcm_tag_message(void)
{
    return crypto_secretstream_sm4gcm_TAG_MESSAGE;
}

unsigned char
crypto_secretstream_sm4gcm_tag_push(void)
{
    return crypto_secretstream_sm4gcm_TAG_PUSH;
}

unsigned char
crypto_secretstream_sm4gcm_tag_rekey(void)
{
    return crypto_secretstream_sm4gcm_TAG_REKEY;
}

unsigned char
crypto_secretstream_sm4gcm_tag_final(void)
{
    return crypto_secretstream_sm4gcm_TAG_FINAL;
}

void
crypto_secretstream_sm4gcm_keygen(unsigned char k[crypto_secretstream_sm4gcm_KEYBYTES])
{
    randombytes_buf(k, crypto_secretstream_sm4gcm_KEYBYTES);
}

static void
secretstream_sm4gcm_nonce_inc(unsigned char nonce[12])
{
    unsigned int i;

    for (i = 12; i > 0; i--) {
        nonce[i - 1]++;
        if (nonce[i - 1] != 0) {
            break;
        }
    }
}

void
crypto_secretstream_sm4gcm_rekey(crypto_secretstream_sm4gcm_state *state)
{
    unsigned char buf[16 + 12 + 1];
    unsigned char h[32];

    memcpy(buf, state->k, 16);
    memcpy(buf + 16, state->nonce, 12);
    buf[28] = 0x00;
    crypto_hash_sm3(h, buf, sizeof buf);
    memcpy(state->k, h, 16);
    secretstream_sm4gcm_nonce_inc(state->nonce);

    sodium_memzero(buf, sizeof buf);
    sodium_memzero(h, sizeof h);
}

int
crypto_secretstream_sm4gcm_init_push(crypto_secretstream_sm4gcm_state *state,
                                     unsigned char header[crypto_secretstream_sm4gcm_HEADERBYTES],
                                     const unsigned char k[crypto_secretstream_sm4gcm_KEYBYTES])
{
    randombytes_buf(header, crypto_secretstream_sm4gcm_HEADERBYTES);
    memcpy(state->nonce, header, crypto_secretstream_sm4gcm_HEADERBYTES);
    memcpy(state->k, k, crypto_secretstream_sm4gcm_KEYBYTES);
    memset(state->_pad, 0, sizeof state->_pad);

    return 0;
}

int
crypto_secretstream_sm4gcm_init_pull(crypto_secretstream_sm4gcm_state *state,
                                     const unsigned char header[crypto_secretstream_sm4gcm_HEADERBYTES],
                                     const unsigned char k[crypto_secretstream_sm4gcm_KEYBYTES])
{
    memcpy(state->nonce, header, crypto_secretstream_sm4gcm_HEADERBYTES);
    memcpy(state->k, k, crypto_secretstream_sm4gcm_KEYBYTES);
    memset(state->_pad, 0, sizeof state->_pad);

    return 0;
}

int
crypto_secretstream_sm4gcm_push(crypto_secretstream_sm4gcm_state *state,
                                unsigned char *c, unsigned long long *clen_p,
                                const unsigned char *m, unsigned long long mlen,
                                const unsigned char *ad, unsigned long long adlen,
                                unsigned char tag)
{
    unsigned char       *mp;
    unsigned long long   clen = 0;
    int                  ret;

    if (clen_p != NULL) {
        *clen_p = 0;
    }
    if (mlen > crypto_secretstream_sm4gcm_MESSAGEBYTES_MAX) {
        sodium_misuse(); /* LCOV_EXCL_LINE */
    }

    /* Encrypt (m || tag) with the current key/nonce; the GCM tag is
     * appended by crypto_aead_sm4gcm_encrypt. */
    mp = (unsigned char *) sodium_malloc(mlen + 1U);
    if (mp == NULL) {
        return -1;
    }
    memcpy(mp, m, mlen);
    mp[mlen] = tag;

    ret = crypto_aead_sm4gcm_encrypt(c, &clen, mp, mlen + 1U, ad, adlen,
                                     NULL, state->nonce, state->k);
    sodium_memzero(mp, mlen + 1U);
    sodium_free(mp);
    if (ret != 0) {
        return -1;
    }

    crypto_secretstream_sm4gcm_rekey(state);

    if (clen_p != NULL) {
        *clen_p = clen;
    }
    return 0;
}

int
crypto_secretstream_sm4gcm_pull(crypto_secretstream_sm4gcm_state *state,
                                unsigned char *m, unsigned long long *mlen_p,
                                unsigned char *tag_p,
                                const unsigned char *c, unsigned long long clen,
                                const unsigned char *ad, unsigned long long adlen)
{
    unsigned char       *mp;
    unsigned long long   mplen = 0;
    unsigned long long   mlen;
    unsigned char        tag;
    int                  ret;

    if (mlen_p != NULL) {
        *mlen_p = 0;
    }
    if (tag_p != NULL) {
        *tag_p = 0xff;
    }
    if (clen < crypto_secretstream_sm4gcm_ABYTES) {
        return -1;
    }
    mplen = clen - crypto_aead_sm4gcm_ABYTES;
    if (mplen < 1U || mplen - 1U > crypto_secretstream_sm4gcm_MESSAGEBYTES_MAX) {
        return -1;
    }
    mp = (unsigned char *) sodium_malloc(mplen);
    if (mp == NULL) {
        return -1;
    }
    ret = crypto_aead_sm4gcm_decrypt(mp, &mplen, NULL, c, clen, ad, adlen,
                                     state->nonce, state->k);
    if (ret != 0) {
        sodium_memzero(mp, mplen);
        sodium_free(mp);
        return -1;
    }
    mlen = mplen - 1U;
    tag  = mp[mplen - 1U];
    memcpy(m, mp, mlen);

    sodium_memzero(mp, mplen);
    sodium_free(mp);

    crypto_secretstream_sm4gcm_rekey(state);

    if (mlen_p != NULL) {
        *mlen_p = mlen;
    }
    if (tag_p != NULL) {
        *tag_p = tag;
    }
    return 0;
}
