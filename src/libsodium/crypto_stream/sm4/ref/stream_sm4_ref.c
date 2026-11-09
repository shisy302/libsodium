/*
 * SM4 block cipher (GB/T 32907-2016) in CTR mode.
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

#include "../../../crypto_core/sm4/ref/core_sm4_ref.h"
#include "crypto_stream_sm4.h"
#include "private/common.h"
#include "utils.h"

#include "../stream_sm4.h"
#include "stream_sm4_ref.h"

static void
sm4_ctr_inc(unsigned char counter[16])
{
    unsigned int i;

    for (i = 16; i > 0; i--) {
        counter[i - 1]++;
        if (counter[i - 1] != 0) {
            break;
        }
    }
}

static void
sm4_ctr_add64(unsigned char counter[16], uint64_t ic)
{
    unsigned int i;
    unsigned int carry = 0;

    for (i = 0; i < 8; i++) {
        unsigned int byte = (unsigned int) ((ic >> (8 * i)) & 0xffU);
        unsigned int sum  = counter[15 - i] + byte + carry;

        counter[15 - i] = (unsigned char) sum;
        carry = sum >> 8;
    }
}

static int
stream_ref_xor_ic(unsigned char *c, const unsigned char *m,
                  unsigned long long mlen, const unsigned char *n, uint64_t ic,
                  const unsigned char *k)
{
    unsigned char counter[16];
    unsigned char block[16];
    unsigned char kcopy[16];
    uint32_t      rk[32];
    size_t        i;

    if (!mlen) {
        return 0;
    }
    for (i = 0; i < 16; i++) {
        kcopy[i] = k[i];
        counter[i] = n[i];
    }
    sm4_ctr_add64(counter, ic);
    sm4_key_schedule(rk, kcopy);

    while (mlen >= 16) {
        sm4_encrypt_block(rk, counter, block);
        for (i = 0; i < 16; i++) {
            c[i] = m[i] ^ block[i];
        }
        sm4_ctr_inc(counter);
        mlen -= 16;
        c += 16;
        m += 16;
    }
    if (mlen) {
        sm4_encrypt_block(rk, counter, block);
        for (i = 0; i < (size_t) mlen; i++) {
            c[i] = m[i] ^ block[i];
        }
    }
    sodium_memzero(block, sizeof block);
    sodium_memzero(kcopy, sizeof kcopy);
    sodium_memzero(rk, sizeof rk);
    sodium_memzero(counter, sizeof counter);

    return 0;
}

static int
stream_ref(unsigned char *c, unsigned long long clen, const unsigned char *n,
           const unsigned char *k)
{
    unsigned char counter[16];
    unsigned char block[16];
    unsigned char kcopy[16];
    uint32_t      rk[32];
    size_t        i;

    if (!clen) {
        return 0;
    }
    for (i = 0; i < 16; i++) {
        kcopy[i] = k[i];
        counter[i] = n[i];
    }
    sm4_key_schedule(rk, kcopy);

    while (clen >= 16) {
        sm4_encrypt_block(rk, counter, c);
        sm4_ctr_inc(counter);
        clen -= 16;
        c += 16;
    }
    if (clen) {
        sm4_encrypt_block(rk, counter, block);
        for (i = 0; i < (size_t) clen; i++) {
            c[i] = block[i];
        }
    }
    sodium_memzero(block, sizeof block);
    sodium_memzero(kcopy, sizeof kcopy);
    sodium_memzero(rk, sizeof rk);
    sodium_memzero(counter, sizeof counter);

    return 0;
}

struct crypto_stream_sm4_implementation
    crypto_stream_sm4_ref_implementation = {
        stream_ref,
        stream_ref_xor_ic
    };
