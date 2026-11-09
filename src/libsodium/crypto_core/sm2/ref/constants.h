#ifndef sm2_constants_H
#define sm2_constants_H

#include <stdint.h>

#include "fe.h"

/*
 * SM2 curve parameters (GB/T 32918-2016), little-endian 64-bit limbs.
 */

static const bn SM2_P = {
    0xffffffffffffffffULL, 0xffffffff00000000ULL,
    0xffffffffffffffffULL, 0xfffffffeffffffffULL
};

static const bn SM2_N = {
    0x53bbf40939d54123ULL, 0x7203df6b21c6052bULL,
    0xffffffffffffffffULL, 0xfffffffeffffffffULL
};

static const bn SM2_A = {
    0xfffffffffffffffcULL, 0xffffffff00000000ULL,
    0xffffffffffffffffULL, 0xfffffffeffffffffULL
};

static const bn SM2_B = {
    0xddbcbd414d940e93ULL, 0xf39789f515ab8f92ULL,
    0x4d5a9e4bcf6509a7ULL, 0x28e9fa9e9d9f5e34ULL
};

static const bn SM2_GX = {
    0x715a4589334c74c7ULL, 0x8fe30bbff2660be1ULL,
    0x5f9904466a39c994ULL, 0x32c4ae2c1f198119ULL
};

static const bn SM2_GY = {
    0x02df32e52139f0a0ULL, 0xd0a9877cc62a4740ULL,
    0x59bdcee36b692153ULL, 0xbc3736a2f4f6779cULL
};

/* c = 2^256 - p */
static const bn SM2_CP = {
    0x0000000000000001ULL, 0x00000000ffffffffULL,
    0x0000000000000000ULL, 0x0000000100000000ULL
};

/* c = 2^256 - n */
static const bn SM2_CN = {
    0xac440bf6c62abeddULL, 0x8dfc2094de39fad4ULL,
    0x0000000000000000ULL, 0x0000000100000000ULL
};

/* p - 2 (Fermat exponent for inversion mod p) */
static const bn SM2_P_MINUS_2 = {
    0xfffffffffffffffdULL, 0xffffffff00000000ULL,
    0xffffffffffffffffULL, 0xfffffffeffffffffULL
};

/* n - 2 (Fermat exponent for inversion mod n) */
static const bn SM2_N_MINUS_2 = {
    0x53bbf40939d54121ULL, 0x7203df6b21c6052bULL,
    0xffffffffffffffffULL, 0xfffffffeffffffffULL
};

#endif
