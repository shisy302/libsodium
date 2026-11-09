#ifndef crypto_scalarmult_sm2_H
#define crypto_scalarmult_sm2_H

/*
 * SM2 scalar multiplication / ECDH (GB/T 32918.3-2016).
 *
 * The result is the x-coordinate of the shared point (32 bytes, big-endian).
 * Public keys use the same 64-byte uncompressed encoding as crypto_sign_sm2.
 */

#include <stddef.h>

#include "export.h"

#ifdef __cplusplus
extern "C" {
#endif

#define crypto_scalarmult_sm2_BYTES 32U
SODIUM_EXPORT
size_t crypto_scalarmult_sm2_bytes(void);

#define crypto_scalarmult_sm2_SCALARBYTES 32U
SODIUM_EXPORT
size_t crypto_scalarmult_sm2_scalarbytes(void);

/*
 * NOTE: Do not use the result of this function directly for key exchange.
 *
 * Hash the result with the public keys in order to compute a shared secret
 * key (see crypto_kx_sm2), or use the crypto_kx_sm2() API directly.
 */
SODIUM_EXPORT
int crypto_scalarmult_sm2(unsigned char *q, const unsigned char *n,
                          const unsigned char *p)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_scalarmult_sm2_base(unsigned char *q, const unsigned char *n)
            __attribute__ ((nonnull));

#ifdef __cplusplus
}
#endif

#endif
