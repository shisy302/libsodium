#ifndef crypto_secretstream_sm4gcm_H
#define crypto_secretstream_sm4gcm_H

/*
 * SM4-GCM secret stream with SM3-based ratcheting.
 */

#include <stddef.h>

#include "crypto_aead_sm4gcm.h"
#include "export.h"

#ifdef __cplusplus
# ifdef __GNUC__
#  pragma GCC diagnostic ignored "-Wlong-long"
# endif
extern "C" {
#endif

#define crypto_secretstream_sm4gcm_ABYTES \
    (1U + crypto_aead_sm4gcm_ABYTES)
SODIUM_EXPORT
size_t crypto_secretstream_sm4gcm_abytes(void);

#define crypto_secretstream_sm4gcm_HEADERBYTES \
    crypto_aead_sm4gcm_NPUBBYTES
SODIUM_EXPORT
size_t crypto_secretstream_sm4gcm_headerbytes(void);

#define crypto_secretstream_sm4gcm_KEYBYTES \
    crypto_aead_sm4gcm_KEYBYTES
SODIUM_EXPORT
size_t crypto_secretstream_sm4gcm_keybytes(void);

#define crypto_secretstream_sm4gcm_MESSAGEBYTES_MAX \
    SODIUM_MIN(SODIUM_SIZE_MAX - crypto_secretstream_sm4gcm_ABYTES, \
               (crypto_aead_sm4gcm_MESSAGEBYTES_MAX - 1ULL))
SODIUM_EXPORT
size_t crypto_secretstream_sm4gcm_messagebytes_max(void);

#define crypto_secretstream_sm4gcm_TAG_MESSAGE 0x00
SODIUM_EXPORT
unsigned char crypto_secretstream_sm4gcm_tag_message(void);

#define crypto_secretstream_sm4gcm_TAG_PUSH 0x01
SODIUM_EXPORT
unsigned char crypto_secretstream_sm4gcm_tag_push(void);

#define crypto_secretstream_sm4gcm_TAG_REKEY 0x02
SODIUM_EXPORT
unsigned char crypto_secretstream_sm4gcm_tag_rekey(void);

#define crypto_secretstream_sm4gcm_TAG_FINAL 0x03
SODIUM_EXPORT
unsigned char crypto_secretstream_sm4gcm_tag_final(void);

typedef struct crypto_secretstream_sm4gcm_state {
    unsigned char k[crypto_secretstream_sm4gcm_KEYBYTES];
    unsigned char nonce[crypto_secretstream_sm4gcm_HEADERBYTES];
    unsigned char _pad[4];
} crypto_secretstream_sm4gcm_state;

SODIUM_EXPORT
size_t crypto_secretstream_sm4gcm_statebytes(void);

SODIUM_EXPORT
void crypto_secretstream_sm4gcm_keygen
    (unsigned char k[crypto_secretstream_sm4gcm_KEYBYTES])
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_secretstream_sm4gcm_init_push
    (crypto_secretstream_sm4gcm_state *state,
     unsigned char header[crypto_secretstream_sm4gcm_HEADERBYTES],
     const unsigned char k[crypto_secretstream_sm4gcm_KEYBYTES])
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_secretstream_sm4gcm_init_pull
    (crypto_secretstream_sm4gcm_state *state,
     const unsigned char header[crypto_secretstream_sm4gcm_HEADERBYTES],
     const unsigned char k[crypto_secretstream_sm4gcm_KEYBYTES])
            __attribute__ ((nonnull));

SODIUM_EXPORT
void crypto_secretstream_sm4gcm_rekey
    (crypto_secretstream_sm4gcm_state *state) __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_secretstream_sm4gcm_push
    (crypto_secretstream_sm4gcm_state *state,
     unsigned char *c, unsigned long long *clen_p,
     const unsigned char *m, unsigned long long mlen,
     const unsigned char *ad, unsigned long long adlen,
     unsigned char tag) __attribute__ ((nonnull(1)));

SODIUM_EXPORT
int crypto_secretstream_sm4gcm_pull
    (crypto_secretstream_sm4gcm_state *state,
     unsigned char *m, unsigned long long *mlen_p, unsigned char *tag_p,
     const unsigned char *c, unsigned long long clen,
     const unsigned char *ad, unsigned long long adlen)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull(1)));

#ifdef __cplusplus
}
#endif

#endif
