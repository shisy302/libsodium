#include "crypto_scalarmult_sm2.h"

#include "ref/scalarmult_sm2_ref.h"

size_t
crypto_scalarmult_sm2_bytes(void)
{
    return crypto_scalarmult_sm2_BYTES;
}

size_t
crypto_scalarmult_sm2_scalarbytes(void)
{
    return crypto_scalarmult_sm2_SCALARBYTES;
}

int
crypto_scalarmult_sm2(unsigned char *q, const unsigned char *n,
                      const unsigned char *p)
{
    return crypto_scalarmult_sm2_ref(q, n, p);
}

int
crypto_scalarmult_sm2_base(unsigned char *q, const unsigned char *n)
{
    return crypto_scalarmult_sm2_base_ref(q, n);
}
