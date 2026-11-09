/*
 * SM2 signature (GB/T 32918.2-2016).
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
#include "crypto_hash_sm3.h"
#include "crypto_sign_sm2.h"
#include "private/common.h"
#include "randombytes.h"
#include "utils.h"

#include "sign_sm2_ref.h"

static void
sm2_za(unsigned char za[32], const unsigned char pk[64])
{
    unsigned char buf[2 + 16 + 32 * 6];
    size_t        off = 0;

    /* ENTLA (bit length of IDA = 128) */
    buf[off++] = 0x00;
    buf[off++] = 0x80;
    /* IDA = default GB/T 32918 user id */
    memcpy(buf + off, "1234567812345678", 16);
    off += 16;

    bn_to_bytes(buf + off, SM2_A);
    off += 32;
    bn_to_bytes(buf + off, SM2_B);
    off += 32;
    bn_to_bytes(buf + off, SM2_GX);
    off += 32;
    bn_to_bytes(buf + off, SM2_GY);
    off += 32;
    memcpy(buf + off, pk, 64);
    off += 64;

    crypto_hash_sm3(za, buf, off);
    sodium_memzero(buf, sizeof buf);
}

static void
sm2_reduce_scalar(bn r, const unsigned char in[32])
{
    bn512 t;

    bn_from_bytes(r, in);
    bn_set_zero(t);
    t[0] = r[0];
    t[1] = r[1];
    t[2] = r[2];
    t[3] = r[3];
    t[4] = t[5] = t[6] = t[7] = 0;
    bn_reduce(r, t, SM2_N, SM2_CN);
}

int
crypto_sign_sm2_detached_ref(unsigned char *sig,
                             const unsigned char *m, unsigned long long mlen,
                             const unsigned char *sk)
{
    unsigned char za[32];
    unsigned char e_bytes[32];
    unsigned char k_bytes[32];
    unsigned char px[64];
    bn d, e, k, r, s, x1, t0, t1, t2, one;
    sm2_point P;
    sm2_affine A;
    int ret = -1;
    unsigned int attempts;

    bn_from_bytes(d, sk);

    /* public key P = d*G */
    sm2_point_mul_generator(&P, d);
    sm2_point_to_affine(&A, &P);
    bn_to_bytes(px, A.x);
    bn_to_bytes(px + 32, A.y);

    sm2_za(za, px);

    crypto_hash_sm3_state st;
    crypto_hash_sm3_init(&st);
    crypto_hash_sm3_update(&st, za, 32);
    crypto_hash_sm3_update(&st, m, mlen);
    crypto_hash_sm3_final(&st, e_bytes);
    sm2_reduce_scalar(e, e_bytes);

    bn_set_one(one);

    for (attempts = 0; attempts < 100; attempts++) {
        randombytes_buf(k_bytes, 32);
        sm2_reduce_scalar(k, k_bytes);
        if (bn_is_zero(k)) {
            continue;
        }

        sm2_point_mul_generator(&P, k);
        sm2_point_to_affine(&A, &P);
        bn_copy(x1, A.x);

        /* r = (e + x1) mod n */
        bn_add_mod(r, e, x1, SM2_N);
        if (bn_is_zero(r)) {
            continue;
        }
        /* check r + k != n */
        bn_add_mod(t0, r, k, SM2_N);
        if (bn_is_zero(t0)) {
            continue;
        }

        /* s = (1+d)^-1 * (k - r*d) mod n */
        bn_add_mod(t0, d, one, SM2_N);          /* 1 + d */
        bn_inv_mod(t0, t0, SM2_N, SM2_CN, SM2_N_MINUS_2);
        bn_mul_mod(t1, r, d, SM2_N, SM2_CN);    /* r*d */
        bn_sub_mod(t2, k, t1, SM2_N);           /* k - r*d */
        bn_mul_mod(s, t0, t2, SM2_N, SM2_CN);
        if (bn_is_zero(s)) {
            continue;
        }

        bn_to_bytes(sig, r);
        bn_to_bytes(sig + 32, s);
        ret = 0;
        break;
    }

    sodium_memzero(&za, sizeof za);
    sodium_memzero(&e_bytes, sizeof e_bytes);
    sodium_memzero(&k_bytes, sizeof k_bytes);
    sodium_memzero(&px, sizeof px);
    sodium_memzero(&d, sizeof d);
    sodium_memzero(&e, sizeof e);
    sodium_memzero(&k, sizeof k);
    sodium_memzero(&r, sizeof r);
    sodium_memzero(&s, sizeof s);
    sodium_memzero(&x1, sizeof x1);
    sodium_memzero(&t0, sizeof t0);
    sodium_memzero(&t1, sizeof t1);
    sodium_memzero(&t2, sizeof t2);
    sodium_memzero(&one, sizeof one);
    sodium_memzero(&P, sizeof P);
    sodium_memzero(&A, sizeof A);

    return ret;
}

int
crypto_sign_sm2_verify_detached_ref(const unsigned char *sig,
                                    const unsigned char *m,
                                    unsigned long long mlen,
                                    const unsigned char *pk)
{
    unsigned char za[32];
    unsigned char e_bytes[32];
    bn r, s, e, t, x1, R;
    bn px_bn, py_bn;
    sm2_affine P;
    sm2_point sG, tP;
    sm2_affine tP_aff, R_aff;
    int ret = -1;

    bn_from_bytes(r, sig);
    bn_from_bytes(s, sig + 32);
    bn_from_bytes(px_bn, pk);
    bn_from_bytes(py_bn, pk + 32);

    if (bn_is_zero(r) || bn_is_zero(s) || bn_cmp(r, SM2_N) >= 0 ||
        bn_cmp(s, SM2_N) >= 0) {
        ret = -1;
        goto cleanup;
    }
    bn_copy(P.x, px_bn);
    bn_copy(P.y, py_bn);
    if (!sm2_point_on_curve(&P)) {
        ret = -1;
        goto cleanup;
    }

    sm2_za(za, pk);
    crypto_hash_sm3_state st;
    crypto_hash_sm3_init(&st);
    crypto_hash_sm3_update(&st, za, 32);
    crypto_hash_sm3_update(&st, m, mlen);
    crypto_hash_sm3_final(&st, e_bytes);
    sm2_reduce_scalar(e, e_bytes);

    /* t = (r + s) mod n */
    bn_add_mod(t, r, s, SM2_N);
    if (bn_is_zero(t)) {
        ret = -1;
        goto cleanup;
    }

    /* (x1, y1) = s*G + t*P */
    sm2_point_mul_generator(&sG, s);
    sm2_point_mul(&tP, t, &P);
    sm2_point_to_affine(&tP_aff, &tP);
    sm2_point_add_affine(&sG, &sG, &tP_aff);
    sm2_point_to_affine(&R_aff, &sG);
    bn_copy(x1, R_aff.x);

    /* R = (e + x1) mod n */
    bn_add_mod(R, e, x1, SM2_N);

    ret = bn_cmp(R, r) == 0 ? 0 : -1;

cleanup:
    sodium_memzero(&za, sizeof za);
    sodium_memzero(&e_bytes, sizeof e_bytes);
    sodium_memzero(&r, sizeof r);
    sodium_memzero(&s, sizeof s);
    sodium_memzero(&e, sizeof e);
    sodium_memzero(&t, sizeof t);
    sodium_memzero(&x1, sizeof x1);
    sodium_memzero(&R, sizeof R);
    sodium_memzero(&px_bn, sizeof px_bn);
    sodium_memzero(&py_bn, sizeof py_bn);
    sodium_memzero(&P, sizeof P);
    sodium_memzero(&sG, sizeof sG);
    sodium_memzero(&tP, sizeof tP);
    sodium_memzero(&tP_aff, sizeof tP_aff);
    sodium_memzero(&R_aff, sizeof R_aff);

    return ret;
}
