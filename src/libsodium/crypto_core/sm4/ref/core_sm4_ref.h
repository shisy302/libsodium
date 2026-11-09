#ifndef core_sm4_ref_H
#define core_sm4_ref_H

#include <stdint.h>

#include "private/quirks.h"

void sm4_key_schedule(uint32_t rk[32], const unsigned char key[16]);
void sm4_encrypt_block(const uint32_t rk[32], const unsigned char in[16],
                       unsigned char out[16]);

#endif
