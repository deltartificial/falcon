/*
 * FN-DSA (Falcon, FIPS 206 draft): C interface. See docs/ABI.md.
 *
 * The library never allocates and holds no randomness source: the caller passes every buffer
 * and every seed. Every function returns FALCON_OK or a negative FALCON_ERROR_* status.
 */
#ifndef FALCON_H
#define FALCON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Degrees, as log2(n). */
#define FALCON_LOGN_512 9
#define FALCON_LOGN_1024 10

/* Encoded sizes in bytes. */
#define FALCON_SEED_SIZE 32
#define FALCON_RANDOMNESS_SIZE 40
#define FALCON_CONTEXT_SIZE_MAX 255
#define FALCON_EXTERNAL_MU_SIZE 64
#define FALCON512_SIGNING_KEY_SIZE 1345
#define FALCON512_VERIFYING_KEY_SIZE 897
#define FALCON512_SIGNATURE_SIZE 666
#define FALCON1024_SIGNING_KEY_SIZE 2369
#define FALCON1024_VERIFYING_KEY_SIZE 1793
#define FALCON1024_SIGNATURE_SIZE 1280

/* Caller-allocated storage, for either degree: at least this size, aligned to FALCON_STORAGE_ALIGNMENT. */
#define FALCON_STORAGE_ALIGNMENT 8
#define FALCON_DECODED_SIGNING_KEY_SIZE 122880
#define FALCON_DECODED_VERIFYING_KEY_SIZE 4096
#define FALCON_KEYGEN_SCRATCH_SIZE 49152

/* Message identifiers: raw message, pre-hashed message (the hash named), or external mu (64 bytes). */
#define FALCON_HASH_RAW 0x00u
#define FALCON_HASH_SHA256 0x01u
#define FALCON_HASH_SHA384 0x02u
#define FALCON_HASH_SHA512 0x03u
#define FALCON_HASH_SHA512_256 0x06u
#define FALCON_HASH_SHA3_256 0x08u
#define FALCON_HASH_SHA3_384 0x09u
#define FALCON_HASH_SHA3_512 0x0Au
#define FALCON_HASH_SHAKE128 0x0Bu
#define FALCON_HASH_SHAKE256 0x0Cu
#define FALCON_HASH_EXTERNAL_MU 0xFEu

/* Status codes. */
#define FALCON_OK 0
#define FALCON_ERROR_INVALID_ARGUMENT (-1)      /* NULL pointer, unsupported logn or hash id */
#define FALCON_ERROR_BUFFER_LENGTH (-2)         /* output buffer or storage of the wrong size */
#define FALCON_ERROR_ALIGNMENT (-3)             /* storage or scratch not aligned */
#define FALCON_ERROR_NOT_DECODED (-4)           /* storage holds no decoded key */
#define FALCON_ERROR_INVALID_SIGNING_KEY (-5)
#define FALCON_ERROR_INVALID_VERIFYING_KEY (-6)
#define FALCON_ERROR_INVALID_SIGNATURE (-7)     /* the signature does not verify */
#define FALCON_ERROR_CONTEXT_TOO_LONG (-8)
#define FALCON_ERROR_INVALID_MESSAGE (-9)       /* external mu not 64 bytes */
#define FALCON_ERROR_SIGNING_FAILED (-10)
#define FALCON_ERROR_FAULT_DETECTED (-11)       /* signature withheld and zeroed */

/* Encoded sizes for a logn, or 0 when logn is not FALCON_LOGN_512 or FALCON_LOGN_1024. */
size_t falcon_signing_key_size(uint32_t logn);
size_t falcon_verifying_key_size(uint32_t logn);
size_t falcon_signature_size(uint32_t logn);

/* Deterministic key pair from a 32-byte seed. The scratch is wiped on return. */
int falcon_keygen(uint32_t logn, const uint8_t *seed, uint8_t *signing_key, size_t signing_key_len,
                  uint8_t *verifying_key, size_t verifying_key_len, void *scratch,
                  size_t scratch_len);

/* Decode a signing key into caller storage (wiped on failure). One thread at a time per storage. */
int falcon_signing_key_decode(void *storage, size_t storage_len, const uint8_t *signing_key,
                              size_t signing_key_len);
/* Wipe decoded signing key storage. */
int falcon_signing_key_clear(void *storage, size_t storage_len);
int falcon_signing_key_to_verifying_key(const void *storage, uint8_t *verifying_key,
                                        size_t verifying_key_len);

/* Sign with 40 fresh random bytes. On any error, a signature buffer of the right length is zeroed. */
int falcon_sign(void *storage, const uint8_t *randomness, const uint8_t *context,
                size_t context_len, uint32_t hash_id, const uint8_t *message, size_t message_len,
                uint8_t *signature, size_t signature_len);

/* FALCON_OK when the signature verifies, FALCON_ERROR_INVALID_SIGNATURE when it does not. */
int falcon_verify(const uint8_t *verifying_key, size_t verifying_key_len,
                  const uint8_t *signature, size_t signature_len, const uint8_t *context,
                  size_t context_len, uint32_t hash_id, const uint8_t *message,
                  size_t message_len);

/* Decode a verifying key once for repeated verification. */
int falcon_verifying_key_decode(void *storage, size_t storage_len, const uint8_t *verifying_key,
                                size_t verifying_key_len);
int falcon_verify_decoded(const void *storage, const uint8_t *signature, size_t signature_len,
                          const uint8_t *context, size_t context_len, uint32_t hash_id,
                          const uint8_t *message, size_t message_len);

/* One signature of a batch. The key is decoded_verifying_key when not NULL (storage filled by
 * falcon_verifying_key_decode), else the encoded verifying_key. Pointers follow the rules of
 * falcon_verify; the item and everything it points to must stay valid until the call returns. */
typedef struct falcon_batch_item {
    const uint8_t *verifying_key;
    size_t verifying_key_len;
    const void *decoded_verifying_key;
    const uint8_t *signature;
    size_t signature_len;
    const uint8_t *context;
    size_t context_len;
    const uint8_t *message;
    size_t message_len;
    uint32_t hash_id;
} falcon_batch_item;

/* Verify count items on up to `workers` threads (0: one per CPU, capped at 64), the calling
 * thread included, and block until done. results[i] is 1 when falcon_verify (or
 * falcon_verify_decoded) of item i would return FALCON_OK, else 0. FALCON_ERROR_INVALID_ARGUMENT
 * only for a NULL items or results with count > 0. */
int falcon_verify_batch(const falcon_batch_item *items, size_t count, uint8_t *results, unsigned workers);

#ifdef __cplusplus
}
#endif

#endif /* FALCON_H */
