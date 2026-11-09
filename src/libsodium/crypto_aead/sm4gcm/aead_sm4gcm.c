#include <errno.h>
#include <stddef.h>

#include "crypto_aead_sm4gcm.h"
#include "randombytes.h"

#include "ref/aead_sm4gcm_ref.h"

size_t
crypto_aead_sm4gcm_keybytes(void)
{
    return crypto_aead_sm4gcm_KEYBYTES;
}

size_t
crypto_aead_sm4gcm_nsecbytes(void)
{
    return crypto_aead_sm4gcm_NSECBYTES;
}

size_t
crypto_aead_sm4gcm_npubbytes(void)
{
    return crypto_aead_sm4gcm_NPUBBYTES;
}

size_t
crypto_aead_sm4gcm_abytes(void)
{
    return crypto_aead_sm4gcm_ABYTES;
}

size_t
crypto_aead_sm4gcm_messagebytes_max(void)
{
    return crypto_aead_sm4gcm_MESSAGEBYTES_MAX;
}

void
crypto_aead_sm4gcm_keygen(unsigned char k[crypto_aead_sm4gcm_KEYBYTES])
{
    randombytes_buf(k, crypto_aead_sm4gcm_KEYBYTES);
}

int
crypto_aead_sm4gcm_encrypt_detached(unsigned char *c, unsigned char *mac,
                                    unsigned long long *maclen_p,
                                    const unsigned char *m,
                                    unsigned long long mlen,
                                    const unsigned char *ad,
                                    unsigned long long adlen,
                                    const unsigned char *nsec,
                                    const unsigned char *npub,
                                    const unsigned char *k)
{
    (void) nsec;
    if (maclen_p != NULL) {
        *maclen_p = crypto_aead_sm4gcm_ABYTES;
    }
    return crypto_aead_sm4gcm_encrypt_detached_ref(c, mac, m, mlen, ad, adlen,
                                                   npub, k);
}

int
crypto_aead_sm4gcm_encrypt(unsigned char *c, unsigned long long *clen_p,
                           const unsigned char *m, unsigned long long mlen,
                           const unsigned char *ad, unsigned long long adlen,
                           const unsigned char *nsec, const unsigned char *npub,
                           const unsigned char *k)
{
    unsigned long long clen = 0U;
    int                ret;

    (void) nsec;
    ret = crypto_aead_sm4gcm_encrypt_detached(c,
                                              c + mlen,
                                              NULL,
                                              m, mlen,
                                              ad, adlen,
                                              NULL, npub, k);
    if (clen_p != NULL) {
        if (ret == 0) {
            clen = mlen + crypto_aead_sm4gcm_ABYTES;
        }
        *clen_p = clen;
    }
    return ret;
}

int
crypto_aead_sm4gcm_decrypt_detached(unsigned char *m, unsigned char *nsec,
                                    const unsigned char *c,
                                    unsigned long long clen,
                                    const unsigned char *mac,
                                    const unsigned char *ad,
                                    unsigned long long adlen,
                                    const unsigned char *npub,
                                    const unsigned char *k)
{
    (void) nsec;
    return crypto_aead_sm4gcm_decrypt_detached_ref(m, c, clen, mac, ad, adlen,
                                                   npub, k);
}

int
crypto_aead_sm4gcm_decrypt(unsigned char *m, unsigned long long *mlen_p,
                           unsigned char *nsec, const unsigned char *c,
                           unsigned long long clen, const unsigned char *ad,
                           unsigned long long adlen, const unsigned char *npub,
                           const unsigned char *k)
{
    unsigned long long mlen = 0U;
    int                ret;

    (void) nsec;
    if (clen < crypto_aead_sm4gcm_ABYTES) {
        return -1;
    }
    ret = crypto_aead_sm4gcm_decrypt_detached(m,
                                              NULL,
                                              c,
                                              clen - crypto_aead_sm4gcm_ABYTES,
                                              c + clen - crypto_aead_sm4gcm_ABYTES,
                                              ad, adlen,
                                              npub, k);
    if (mlen_p != NULL) {
        if (ret == 0) {
            mlen = clen - crypto_aead_sm4gcm_ABYTES;
        }
        *mlen_p = mlen;
    }
    return ret;
}
