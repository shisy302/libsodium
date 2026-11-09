#ifndef sign_sm2_ref_H
#define sign_sm2_ref_H

#include <stddef.h>

int crypto_sign_sm2_detached_ref(unsigned char *sig,
                                 const unsigned char *m, unsigned long long mlen,
                                 const unsigned char *sk);

int crypto_sign_sm2_verify_detached_ref(const unsigned char *sig,
                                        const unsigned char *m,
                                        unsigned long long mlen,
                                        const unsigned char *pk);

#endif
