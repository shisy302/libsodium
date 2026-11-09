#ifndef aead_sm4gcm_ref_H
#define aead_sm4gcm_ref_H

#include <stddef.h>

int crypto_aead_sm4gcm_encrypt_detached_ref(unsigned char *c,
                                            unsigned char *mac,
                                            const unsigned char *m,
                                            unsigned long long mlen,
                                            const unsigned char *ad,
                                            unsigned long long adlen,
                                            const unsigned char *npub,
                                            const unsigned char *k);

int crypto_aead_sm4gcm_decrypt_detached_ref(unsigned char *m,
                                            const unsigned char *c,
                                            unsigned long long clen,
                                            const unsigned char *mac,
                                            const unsigned char *ad,
                                            unsigned long long adlen,
                                            const unsigned char *npub,
                                            const unsigned char *k);

#endif
