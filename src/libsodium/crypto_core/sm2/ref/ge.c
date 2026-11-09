/*
 * SM2 elliptic curve group operations (Jacobian coordinates).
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

#include "constants.h"
#include "ge.h"
#include "private/common.h"
#include "utils.h"

void
sm2_point_set_infinity(sm2_point *p)
{
    bn_set_zero(p->X);
    bn_set_one(p->Y);
    bn_set_zero(p->Z);
}

int
sm2_point_is_infinity(const sm2_point *p)
{
    return bn_is_zero(p->Z);
}

void
sm2_point_double(sm2_point *r, const sm2_point *p)
{
    bn XX, YY, YYYY, ZZ, S, M, T;
    bn X3, Y3, Z3;
    bn t0, t1;

    if (sm2_point_is_infinity(p) || bn_is_zero(p->Y)) {
        sm2_point_set_infinity(r);
        return;
    }

    bn_sqr_mod(XX, p->X, SM2_P, SM2_CP);
    bn_sqr_mod(YY, p->Y, SM2_P, SM2_CP);
    bn_sqr_mod(YYYY, YY, SM2_P, SM2_CP);
    bn_sqr_mod(ZZ, p->Z, SM2_P, SM2_CP);

    /* S = 2*((X + YY)^2 - XX - YYYY) */
    bn_add_mod(t0, p->X, YY, SM2_P);
    bn_sqr_mod(t0, t0, SM2_P, SM2_CP);
    bn_sub_mod(t0, t0, XX, SM2_P);
    bn_sub_mod(t0, t0, YYYY, SM2_P);
    bn_add_mod(S, t0, t0, SM2_P);

    /* M = 3*XX + a*ZZ^2 */
    bn_sqr_mod(t1, ZZ, SM2_P, SM2_CP);
    bn_mul_mod(t1, SM2_A, t1, SM2_P, SM2_CP);
    bn_add_mod(M, XX, XX, SM2_P);
    bn_add_mod(M, M, XX, SM2_P);
    bn_add_mod(M, M, t1, SM2_P);

    /* X3 = M^2 - 2*S */
    bn_sqr_mod(T, M, SM2_P, SM2_CP);
    bn_add_mod(t0, S, S, SM2_P);
    bn_sub_mod(X3, T, t0, SM2_P);

    /* Y3 = M*(S - X3) - 8*YYYY */
    bn_sub_mod(t0, S, X3, SM2_P);
    bn_mul_mod(t0, M, t0, SM2_P, SM2_CP);
    bn_add_mod(t1, YYYY, YYYY, SM2_P);
    bn_add_mod(t1, t1, t1, SM2_P);
    bn_add_mod(t1, t1, t1, SM2_P);
    bn_sub_mod(Y3, t0, t1, SM2_P);

    /* Z3 = (Y + Z)^2 - YY - ZZ */
    bn_add_mod(t0, p->Y, p->Z, SM2_P);
    bn_sqr_mod(t0, t0, SM2_P, SM2_CP);
    bn_sub_mod(t0, t0, YY, SM2_P);
    bn_sub_mod(Z3, t0, ZZ, SM2_P);

    bn_copy(r->X, X3);
    bn_copy(r->Y, Y3);
    bn_copy(r->Z, Z3);

    sodium_memzero(&XX, sizeof XX);
    sodium_memzero(&YY, sizeof YY);
    sodium_memzero(&YYYY, sizeof YYYY);
    sodium_memzero(&ZZ, sizeof ZZ);
    sodium_memzero(&S, sizeof S);
    sodium_memzero(&M, sizeof M);
    sodium_memzero(&T, sizeof T);
    sodium_memzero(&X3, sizeof X3);
    sodium_memzero(&Y3, sizeof Y3);
    sodium_memzero(&Z3, sizeof Z3);
    sodium_memzero(&t0, sizeof t0);
    sodium_memzero(&t1, sizeof t1);
}

void
sm2_point_add_affine(sm2_point *r, const sm2_point *p, const sm2_affine *q)
{
    bn Z1Z1, U2, S2, H, HH, I, J, rr, V;
    bn X3, Y3, Z3;
    bn t0, t1;

    if (sm2_point_is_infinity(p)) {
        bn_copy(r->X, q->x);
        bn_copy(r->Y, q->y);
        bn_set_one(r->Z);
        return;
    }

    bn_sqr_mod(Z1Z1, p->Z, SM2_P, SM2_CP);
    bn_mul_mod(U2, q->x, Z1Z1, SM2_P, SM2_CP);
    bn_mul_mod(t0, p->Z, Z1Z1, SM2_P, SM2_CP);
    bn_mul_mod(S2, q->y, t0, SM2_P, SM2_CP);

    bn_sub_mod(H, U2, p->X, SM2_P);
    bn_sub_mod(rr, S2, p->Y, SM2_P);

    if (bn_is_zero(H)) {
        if (bn_is_zero(rr)) {
            sm2_point_double(r, p);
        } else {
            sm2_point_set_infinity(r);
        }
        sodium_memzero(&Z1Z1, sizeof Z1Z1);
        sodium_memzero(&U2, sizeof U2);
        sodium_memzero(&S2, sizeof S2);
        sodium_memzero(&H, sizeof H);
        sodium_memzero(&HH, sizeof HH);
        sodium_memzero(&I, sizeof I);
        sodium_memzero(&J, sizeof J);
        sodium_memzero(&rr, sizeof rr);
        sodium_memzero(&V, sizeof V);
        sodium_memzero(&X3, sizeof X3);
        sodium_memzero(&Y3, sizeof Y3);
        sodium_memzero(&Z3, sizeof Z3);
        sodium_memzero(&t0, sizeof t0);
        sodium_memzero(&t1, sizeof t1);
        return;
    }

    bn_sqr_mod(HH, H, SM2_P, SM2_CP);
    bn_add_mod(I, HH, HH, SM2_P);
    bn_add_mod(I, I, I, SM2_P);            /* I = 4*HH */
    bn_mul_mod(J, H, I, SM2_P, SM2_CP);    /* J = H*I */
    bn_add_mod(rr, rr, rr, SM2_P);         /* r = 2*(S2 - Y1) */
    bn_mul_mod(V, p->X, I, SM2_P, SM2_CP); /* V = X1*I */

    /* X3 = r^2 - J - 2*V */
    bn_sqr_mod(t0, rr, SM2_P, SM2_CP);
    bn_sub_mod(t0, t0, J, SM2_P);
    bn_add_mod(t1, V, V, SM2_P);
    bn_sub_mod(X3, t0, t1, SM2_P);

    /* Y3 = r*(V - X3) - 2*Y1*J */
    bn_sub_mod(t0, V, X3, SM2_P);
    bn_mul_mod(t0, rr, t0, SM2_P, SM2_CP);
    bn_mul_mod(t1, p->Y, J, SM2_P, SM2_CP);
    bn_add_mod(t1, t1, t1, SM2_P);
    bn_sub_mod(Y3, t0, t1, SM2_P);

    /* Z3 = (Z1 + H)^2 - Z1Z1 - HH */
    bn_add_mod(t0, p->Z, H, SM2_P);
    bn_sqr_mod(t0, t0, SM2_P, SM2_CP);
    bn_sub_mod(t0, t0, Z1Z1, SM2_P);
    bn_sub_mod(Z3, t0, HH, SM2_P);

    bn_copy(r->X, X3);
    bn_copy(r->Y, Y3);
    bn_copy(r->Z, Z3);

    sodium_memzero(&Z1Z1, sizeof Z1Z1);
    sodium_memzero(&U2, sizeof U2);
    sodium_memzero(&S2, sizeof S2);
    sodium_memzero(&H, sizeof H);
    sodium_memzero(&HH, sizeof HH);
    sodium_memzero(&I, sizeof I);
    sodium_memzero(&J, sizeof J);
    sodium_memzero(&rr, sizeof rr);
    sodium_memzero(&V, sizeof V);
    sodium_memzero(&X3, sizeof X3);
    sodium_memzero(&Y3, sizeof Y3);
    sodium_memzero(&Z3, sizeof Z3);
    sodium_memzero(&t0, sizeof t0);
    sodium_memzero(&t1, sizeof t1);
}

void
sm2_point_cmov(sm2_point *r, const sm2_point *a, uint64_t move)
{
    bn_cmov(r->X, a->X, move);
    bn_cmov(r->Y, a->Y, move);
    bn_cmov(r->Z, a->Z, move);
}

void
sm2_point_mul(sm2_point *r, const bn k, const sm2_affine *p)
{
    sm2_point acc;
    sm2_point tmp;
    int       i, j;

    sm2_point_set_infinity(&acc);
    for (i = 3; i >= 0; i--) {
        for (j = 63; j >= 0; j--) {
            uint64_t bit;

            sm2_point_double(&acc, &acc);
            sm2_point_add_affine(&tmp, &acc, p);
            bit = (k[i] >> j) & 1ULL;
            sm2_point_cmov(&acc, &tmp, bit);
        }
    }
    *r = acc;

    sodium_memzero(&tmp, sizeof tmp);
}

void
sm2_point_mul_generator(sm2_point *r, const bn k)
{
    sm2_affine g;

    bn_copy(g.x, SM2_GX);
    bn_copy(g.y, SM2_GY);
    sm2_point_mul(r, k, &g);
    sodium_memzero(&g, sizeof g);
}

void
sm2_point_to_affine(sm2_affine *r, const sm2_point *p)
{
    bn z_inv, z_inv2, z_inv3;

    if (sm2_point_is_infinity(p)) {
        bn_set_zero(r->x);
        bn_set_zero(r->y);
        return;
    }

    bn_inv_mod(z_inv, p->Z, SM2_P, SM2_CP, SM2_P_MINUS_2);
    bn_sqr_mod(z_inv2, z_inv, SM2_P, SM2_CP);
    bn_mul_mod(z_inv3, z_inv2, z_inv, SM2_P, SM2_CP);
    bn_mul_mod(r->x, p->X, z_inv2, SM2_P, SM2_CP);
    bn_mul_mod(r->y, p->Y, z_inv3, SM2_P, SM2_CP);

    sodium_memzero(&z_inv, sizeof z_inv);
    sodium_memzero(&z_inv2, sizeof z_inv2);
    sodium_memzero(&z_inv3, sizeof z_inv3);
}

int
sm2_point_on_curve(const sm2_affine *p)
{
    bn left, right;
    bn t;
    int ret;

    /* left = y^2 */
    bn_sqr_mod(left, p->y, SM2_P, SM2_CP);
    /* right = x^3 + a*x + b */
    bn_sqr_mod(t, p->x, SM2_P, SM2_CP);
    bn_mul_mod(right, t, p->x, SM2_P, SM2_CP);
    bn_mul_mod(t, SM2_A, p->x, SM2_P, SM2_CP);
    bn_add_mod(right, right, t, SM2_P);
    bn_add_mod(right, right, SM2_B, SM2_P);

    ret = bn_cmp(left, right) == 0;

    sodium_memzero(&left, sizeof left);
    sodium_memzero(&right, sizeof right);
    sodium_memzero(&t, sizeof t);

    return ret;
}
