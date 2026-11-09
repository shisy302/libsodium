/*
 * SM4-GCM (SM4 in Galois/Counter Mode).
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

#include "crypto_aead_sm4gcm.h"
#include "../../../crypto_core/sm4/ref/core_sm4_ref.h"
#include "crypto_verify_16.h"
#include "private/common.h"
#include "utils.h"

#include "aead_sm4gcm_ref.h"

#define R 0xe100000000000000ULL

static void
ghash_mul(uint64_t z[2], const uint64_t x[2], const uint64_t h[2])
{
    uint64_t v[2];
    uint64_t xx[2];
    uint64_t bit;
    uint64_t lsb;
    int      i, j;

    xx[0] = x[0];
    xx[1] = x[1];
    z[0]  = 0;
    z[1]  = 0;
    v[0]  = h[0];
    v[1]  = h[1];

    for (i = 0; i < 2; i++) {
        for (j = 63; j >= 0; j--) {
            bit = (xx[i] >> j) & 1ULL;
            if (bit) {
                z[0] ^= v[0];
                z[1] ^= v[1];
            }
            lsb  = v[1] & 1ULL;
            v[1] = (v[1] >> 1) | (v[0] << 63);
            v[0] = v[0] >> 1;
            if (lsb) {
                v[0] ^= R;
            }
        }
    }
}

static void
ghash(uint64_t acc[2], const uint64_t h[2], const unsigned char *in,
      unsigned long long len)
{
    unsigned char last[16];
    uint64_t      x[2];
    size_t        i;

    while (len >= 16) {
        x[0] = LOAD64_BE(in);
        x[1] = LOAD64_BE(in + 8);
        acc[0] ^= x[0];
        acc[1] ^= x[1];
        ghash_mul(acc, acc, h);
        in += 16;
        len -= 16;
    }
    if (len) {
        memset(last, 0, sizeof last);
        for (i = 0; i < (size_t) len; i++) {
            last[i] = in[i];
        }
        x[0] = LOAD64_BE(last);
        x[1] = LOAD64_BE(last + 8);
        acc[0] ^= x[0];
        acc[1] ^= x[1];
        ghash_mul(acc, acc, h);
        sodium_memzero(last, sizeof last);
    }
}

static void
gcm_inc32(unsigned char ctr[16])
{
    unsigned int i;

    for (i = 0; i < 4; i++) {
        ctr[15 - i]++;
        if (ctr[15 - i] != 0) {
            break;
        }
    }
}

static void
store_acc(unsigned char out[16], const uint64_t acc[2])
{
    STORE64_BE(out, acc[0]);
    STORE64_BE(out + 8, acc[1]);
}

int
crypto_aead_sm4gcm_encrypt_detached_ref(unsigned char *c,
                                        unsigned char *mac,
                                        const unsigned char *m,
                                        unsigned long long mlen,
                                        const unsigned char *ad,
                                        unsigned long long adlen,
                                        const unsigned char *npub,
                                        const unsigned char *k)
{
    uint32_t      rk[32];
    uint64_t      acc[2];
    uint64_t      h[2];
    unsigned char j0[16];
    unsigned char ctr[16];
    unsigned char block[16];
    unsigned char s[16];
    unsigned char *c0 = c;
    unsigned long long clen = mlen;
    size_t        i;

    sm4_key_schedule(rk, k);

    memset(block, 0, sizeof block);
    sm4_encrypt_block(rk, block, block);
    h[0] = LOAD64_BE(block);
    h[1] = LOAD64_BE(block + 8);

    memcpy(j0, npub, crypto_aead_sm4gcm_NPUBBYTES);
    STORE32_BE(j0 + 12, 1U);

    memcpy(ctr, j0, sizeof ctr);
    gcm_inc32(ctr);

    acc[0] = 0;
    acc[1] = 0;
    ghash(acc, h, ad, adlen);

    while (mlen >= 16) {
        sm4_encrypt_block(rk, ctr, block);
        for (i = 0; i < 16; i++) {
            c[i] = m[i] ^ block[i];
        }
        gcm_inc32(ctr);
        c += 16;
        m += 16;
        mlen -= 16;
    }
    if (mlen) {
        sm4_encrypt_block(rk, ctr, block);
        for (i = 0; i < (size_t) mlen; i++) {
            c[i] = m[i] ^ block[i];
        }
        gcm_inc32(ctr);
    }

    ghash(acc, h, c0, clen);

    {
        unsigned char lb[16];

        memset(lb, 0, sizeof lb);
        STORE64_BE(lb, (uint64_t) adlen << 3);
        STORE64_BE(lb + 8, (uint64_t) clen << 3);
        acc[0] ^= LOAD64_BE(lb);
        acc[1] ^= LOAD64_BE(lb + 8);
        ghash_mul(acc, acc, h);
    }

    store_acc(s, acc);
    sm4_encrypt_block(rk, j0, block);
    for (i = 0; i < 16; i++) {
        mac[i] = block[i] ^ s[i];
    }

    sodium_memzero(rk, sizeof rk);
    sodium_memzero(acc, sizeof acc);
    sodium_memzero(h, sizeof h);
    sodium_memzero(j0, sizeof j0);
    sodium_memzero(ctr, sizeof ctr);
    sodium_memzero(block, sizeof block);
    sodium_memzero(s, sizeof s);

    return 0;
}

int
crypto_aead_sm4gcm_decrypt_detached_ref(unsigned char *m,
                                        const unsigned char *c,
                                        unsigned long long clen,
                                        const unsigned char *mac,
                                        const unsigned char *ad,
                                        unsigned long long adlen,
                                        const unsigned char *npub,
                                        const unsigned char *k)
{
    uint32_t      rk[32];
    uint64_t      acc[2];
    uint64_t      h[2];
    unsigned char j0[16];
    unsigned char ctr[16];
    unsigned char block[16];
    unsigned char s[16];
    unsigned char tag[16];
    unsigned char *m0 = m;
    const unsigned char *c0 = c;
    unsigned long long mlen = clen;
    size_t        i;
    int           ret = -1;

    sm4_key_schedule(rk, k);

    memset(block, 0, sizeof block);
    sm4_encrypt_block(rk, block, block);
    h[0] = LOAD64_BE(block);
    h[1] = LOAD64_BE(block + 8);

    memcpy(j0, npub, crypto_aead_sm4gcm_NPUBBYTES);
    STORE32_BE(j0 + 12, 1U);

    memcpy(ctr, j0, sizeof ctr);
    gcm_inc32(ctr);

    acc[0] = 0;
    acc[1] = 0;
    ghash(acc, h, ad, adlen);

    while (clen >= 16) {
        sm4_encrypt_block(rk, ctr, block);
        for (i = 0; i < 16; i++) {
            m[i] = c[i] ^ block[i];
        }
        gcm_inc32(ctr);
        m += 16;
        c += 16;
        clen -= 16;
    }
    if (clen) {
        sm4_encrypt_block(rk, ctr, block);
        for (i = 0; i < (size_t) clen; i++) {
            m[i] = c[i] ^ block[i];
        }
        gcm_inc32(ctr);
    }

    ghash(acc, h, c0, mlen);

    {
        unsigned char lb[16];

        memset(lb, 0, sizeof lb);
        STORE64_BE(lb, (uint64_t) adlen << 3);
        STORE64_BE(lb + 8, (uint64_t) mlen << 3);
        acc[0] ^= LOAD64_BE(lb);
        acc[1] ^= LOAD64_BE(lb + 8);
        ghash_mul(acc, acc, h);
    }

    store_acc(s, acc);
    sm4_encrypt_block(rk, j0, block);
    for (i = 0; i < 16; i++) {
        tag[i] = block[i] ^ s[i];
    }

    ret = crypto_verify_16(mac, tag);
    if (ret != 0) {
        sodium_memzero(m0, mlen);
    }

    sodium_memzero(rk, sizeof rk);
    sodium_memzero(acc, sizeof acc);
    sodium_memzero(h, sizeof h);
    sodium_memzero(j0, sizeof j0);
    sodium_memzero(ctr, sizeof ctr);
    sodium_memzero(block, sizeof block);
    sodium_memzero(s, sizeof s);
    sodium_memzero(tag, sizeof tag);

    return ret;
}
