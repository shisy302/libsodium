/*
 * SM2 scalar multiplication / ECDH (GB/T 32918.3-2016).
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

#include "../../../crypto_core/sm2/ref/constants.h"
#include "../../../crypto_core/sm2/ref/fe.h"
#include "../../../crypto_core/sm2/ref/ge.h"
#include "crypto_scalarmult_sm2.h"
#include "utils.h"

#include "scalarmult_sm2_ref.h"

static int
sm2_public_from_bytes(sm2_affine *P, const unsigned char in[64])
{
    bn_from_bytes(P->x, in);
    bn_from_bytes(P->y, in + 32);

    if (bn_cmp(P->x, SM2_P) >= 0 || bn_cmp(P->y, SM2_P) >= 0) {
        return -1;
    }
    return sm2_point_on_curve(P) ? 0 : -1;
}

int
crypto_scalarmult_sm2_ref(unsigned char *q, const unsigned char *n,
                          const unsigned char *p)
{
    bn scalar;
    sm2_affine P;
    sm2_point R;
    sm2_affine A;

    bn_from_bytes(scalar, n);
    if (bn_is_zero(scalar) || bn_cmp(scalar, SM2_N) >= 0) {
        sodium_memzero(&scalar, sizeof scalar);
        return -1;
    }
    if (sm2_public_from_bytes(&P, p) != 0) {
        sodium_memzero(&scalar, sizeof scalar);
        sodium_memzero(&P, sizeof P);
        return -1;
    }

    sm2_point_mul(&R, scalar, &P);
    sm2_point_to_affine(&A, &R);
    bn_to_bytes(q, A.x);

    sodium_memzero(&scalar, sizeof scalar);
    sodium_memzero(&P, sizeof P);
    sodium_memzero(&R, sizeof R);
    sodium_memzero(&A, sizeof A);

    return 0;
}

int
crypto_scalarmult_sm2_base_ref(unsigned char *q, const unsigned char *n)
{
    bn scalar;
    sm2_point R;
    sm2_affine A;

    bn_from_bytes(scalar, n);
    if (bn_is_zero(scalar) || bn_cmp(scalar, SM2_N) >= 0) {
        sodium_memzero(&scalar, sizeof scalar);
        return -1;
    }

    sm2_point_mul_generator(&R, scalar);
    sm2_point_to_affine(&A, &R);
    bn_to_bytes(q, A.x);

    sodium_memzero(&scalar, sizeof scalar);
    sodium_memzero(&R, sizeof R);
    sodium_memzero(&A, sizeof A);

    return 0;
}
