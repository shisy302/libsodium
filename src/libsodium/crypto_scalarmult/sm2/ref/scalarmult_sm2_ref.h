#ifndef scalarmult_sm2_ref_H
#define scalarmult_sm2_ref_H

int crypto_scalarmult_sm2_ref(unsigned char *q, const unsigned char *n,
                              const unsigned char *p);

int crypto_scalarmult_sm2_base_ref(unsigned char *q, const unsigned char *n);

#endif
