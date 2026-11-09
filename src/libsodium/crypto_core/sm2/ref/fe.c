/*
 * 256-bit big-number arithmetic over the SM2 field and order.
 *
 * ISC License
 *
 * Copyright (c) 2025, libsodium contributors
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <stdint.h>
#include <string.h>

#include "fe.h"
#include "private/common.h"
#include "utils.h"

void
bn_set_zero(bn r)
{
    r[0] = r[1] = r[2] = r[3] = 0;
}

void
bn_set_one(bn r)
{
    r[0] = 1;
    r[1] = r[2] = r[3] = 0;
}

void
bn_copy(bn r, const bn a)
{
    r[0] = a[0];
    r[1] = a[1];
    r[2] = a[2];
    r[3] = a[3];
}

void
bn_cmov(bn r, const bn a, uint64_t move)
{
    uint64_t mask = 0U - move;
    int      i;

    for (i = 0; i < 4; i++) {
        r[i] = (r[i] & ~mask) | (a[i] & mask);
    }
}

int
bn_is_zero(const bn a)
{
    return (a[0] | a[1] | a[2] | a[3]) == 0;
}

int
bn_is_one(const bn a)
{
    return a[0] == 1 && a[1] == 0 && a[2] == 0 && a[3] == 0;
}

int
bn_cmp(const bn a, const bn b)
{
    int i;

    for (i = 3; i >= 0; i--) {
        if (a[i] < b[i]) {
            return -1;
        }
        if (a[i] > b[i]) {
            return 1;
        }
    }
    return 0;
}

void
bn_from_bytes(bn r, const unsigned char in[32])
{
    int i;

    for (i = 0; i < 4; i++) {
        r[i] = LOAD64_BE(in + 24 - 8 * i);
    }
}

void
bn_to_bytes(unsigned char out[32], const bn a)
{
    int i;

    for (i = 0; i < 4; i++) {
        STORE64_BE(out + 24 - 8 * i, a[i]);
    }
}

void
bn_mul_512(bn512 r, const bn a, const bn b)
{
    unsigned __int128 t;
    uint64_t          carry;
    int               i, j;

    memset(r, 0, sizeof(bn512));
    for (i = 0; i < 4; i++) {
        carry = 0;
        for (j = 0; j < 4; j++) {
            t = (unsigned __int128) a[i] * b[j] + r[i + j] + carry;
            r[i + j] = (uint64_t) t;
            carry = (uint64_t) (t >> 64);
        }
        r[i + 4] = carry;
    }
}

void
bn_reduce(bn r, const bn512 t, const bn m, const bn c)
{
    uint64_t u[8];
    uint64_t hi[4];
    uint64_t p[8];
    uint64_t carry;
    int      i, j, iters;

    for (i = 0; i < 8; i++) {
        u[i] = t[i];
    }

    for (iters = 0; iters < 16; iters++) {
        if ((u[4] | u[5] | u[6] | u[7]) == 0) {
            break;
        }
        for (i = 0; i < 4; i++) {
            hi[i] = u[4 + i];
            u[4 + i] = 0;
        }
        /* p = hi * c */
        memset(p, 0, sizeof p);
        for (i = 0; i < 4; i++) {
            carry = 0;
            for (j = 0; j < 4; j++) {
                unsigned __int128 t =
                    (unsigned __int128) hi[i] * c[j] + p[i + j] + carry;
                p[i + j] = (uint64_t) t;
                carry = (uint64_t) (t >> 64);
            }
            p[i + 4] = carry;
        }
        /* u += p */
        carry = 0;
        for (i = 0; i < 8; i++) {
            unsigned __int128 t = (unsigned __int128) u[i] + p[i] + carry;
            u[i] = (uint64_t) t;
            carry = (uint64_t) (t >> 64);
        }
    }

    /* u < 2^256; subtract m once if u >= m */
    if (bn_cmp(u, m) >= 0) {
        uint64_t borrow = 0;

        for (i = 0; i < 4; i++) {
            unsigned __int128 t =
                (unsigned __int128) u[i] - m[i] - borrow;
            u[i] = (uint64_t) t;
            borrow = (uint64_t) ((t >> 64) & 1ULL);
        }
    }

    for (i = 0; i < 4; i++) {
        r[i] = u[i];
    }
}

void
bn_add_mod(bn r, const bn a, const bn b, const bn m)
{
    uint64_t u[4];
    uint64_t carry = 0;
    int      i;

    for (i = 0; i < 4; i++) {
        unsigned __int128 t = (unsigned __int128) a[i] + b[i] + carry;
        u[i] = (uint64_t) t;
        carry = (uint64_t) (t >> 64);
    }
    if (carry != 0 || bn_cmp(u, m) >= 0) {
        uint64_t borrow = 0;

        for (i = 0; i < 4; i++) {
            unsigned __int128 t = (unsigned __int128) u[i] - m[i] - borrow;
            u[i] = (uint64_t) t;
            borrow = (uint64_t) ((t >> 64) & 1ULL);
        }
    }
    for (i = 0; i < 4; i++) {
        r[i] = u[i];
    }
}

void
bn_sub_mod(bn r, const bn a, const bn b, const bn m)
{
    uint64_t u[4];
    uint64_t borrow = 0;
    int      i;

    for (i = 0; i < 4; i++) {
        unsigned __int128 t = (unsigned __int128) a[i] - b[i] - borrow;
        u[i] = (uint64_t) t;
        borrow = (uint64_t) ((t >> 64) & 1ULL);
    }
    if (borrow != 0) {
        uint64_t carry = 0;

        for (i = 0; i < 4; i++) {
            unsigned __int128 t = (unsigned __int128) u[i] + m[i] + carry;
            u[i] = (uint64_t) t;
            carry = (uint64_t) (t >> 64);
        }
    }
    for (i = 0; i < 4; i++) {
        r[i] = u[i];
    }
}

void
bn_neg_mod(bn r, const bn a, const bn m)
{
    bn zero;

    bn_set_zero(zero);
    bn_sub_mod(r, zero, a, m);
}

void
bn_mul_mod(bn r, const bn a, const bn b, const bn m, const bn c)
{
    bn512 t;

    bn_mul_512(t, a, b);
    bn_reduce(r, t, m, c);
}

void
bn_sqr_mod(bn r, const bn a, const bn m, const bn c)
{
    bn_mul_mod(r, a, a, m, c);
}

void
bn_exp_mod(bn r, const bn a, const bn e, const bn m, const bn c)
{
    bn base;
    bn result;
    int i, j;

    bn_set_one(result);
    bn_copy(base, a);
    for (i = 3; i >= 0; i--) {
        for (j = 63; j >= 0; j--) {
            bn_sqr_mod(result, result, m, c);
            if ((e[i] >> j) & 1ULL) {
                bn_mul_mod(result, result, base, m, c);
            }
        }
    }
    bn_copy(r, result);
}

void
bn_inv_mod(bn r, const bn a, const bn m, const bn c, const bn m_minus_2)
{
    bn_exp_mod(r, a, m_minus_2, m, c);
}
