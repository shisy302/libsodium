#include "crypto_hash_sm3.h"

size_t
crypto_hash_sm3_bytes(void)
{
    return crypto_hash_sm3_BYTES;
}

size_t
crypto_hash_sm3_statebytes(void)
{
    return sizeof(crypto_hash_sm3_state);
}
