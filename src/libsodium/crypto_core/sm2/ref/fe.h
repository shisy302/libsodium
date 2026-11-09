#ifndef sm2_fe_H
#define sm2_fe_H

#include <stdint.h>

#include "private/quirks.h"

/*
 * 256-bit big-number arithmetic, little-endian, 4 x 64-bit limbs.
 *
 * All modular operations take the modulus m (256-bit, prime) and
 * c = 2^256 - m (256-bit) for the fast reduction.
 */

typedef uint64_t bn[4];
typedef uint64_t bn512[8];

void bn_mul_512(bn512 r, const bn a, const bn b);
void bn_reduce(bn r, const bn512 t, const bn m, const bn c);

void bn_add_mod(bn r, const bn a, const bn b, const bn m);
void bn_sub_mod(bn r, const bn a, const bn b, const bn m);
void bn_neg_mod(bn r, const bn a, const bn m);
void bn_mul_mod(bn r, const bn a, const bn b, const bn m, const bn c);
void bn_sqr_mod(bn r, const bn a, const bn m, const bn c);
void bn_inv_mod(bn r, const bn a, const bn m, const bn c,
                const bn m_minus_2);
void bn_exp_mod(bn r, const bn a, const bn e, const bn m, const bn c);

void bn_set_zero(bn r);
void bn_set_one(bn r);
void bn_copy(bn r, const bn a);
void bn_cmov(bn r, const bn a, uint64_t move);
int  bn_is_zero(const bn a);
int  bn_cmp(const bn a, const bn b);
int  bn_is_one(const bn a);

void bn_from_bytes(bn r, const unsigned char in[32]);
void bn_to_bytes(unsigned char out[32], const bn a);

#endif
