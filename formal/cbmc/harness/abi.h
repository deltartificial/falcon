/* The C ABI harnesses: nondeterministic pointers (NULL or a buffer) and lengths. */
#ifndef CBMC_ABI_H
#define CBMC_ABI_H

#include <string.h>

#include "fn_dsa.h"
#include "keccak.h"

/* std.crypto.secureZero, a byte loop over up to 122880 bytes, as one memset (scripts/cbmc,
 * --replace-calls): the same effect, without unwinding the loop. It records the last range wiped:
 * the harnesses check that range is the whole object (reading the object back at a free index
 * takes CBMC gigabytes on objects this large). */
static const volatile uint8_t *wiped_pointer;
static size_t wiped_length;

void cbmc_secure_zero(cbmc_volatile_bytes bytes) {
    memset((void *)bytes.ptr, 0, bytes.len);
    wiped_pointer = bytes.ptr;
    wiped_length = bytes.len;
}

/* The verifying keys a run covers (scripts/cbmc runs each): KEY 512 or 1024, the key of that
 * degree with its header, zeros, and any value in one group of 4 coefficients (7 bytes) at any
 * position, so valid keys and keys with a coefficient of q or more (harness modq.c covers the
 * decoder on every body at smaller degrees); KEY 0, every key (any length, any content), with
 * the body decoder (codec.modqDecode) left to the solver: a key with the right header at the
 * right length is accepted or rejected, any other is rejected before the body is read. */
/* A misaligned pointer, into an object of its own: a pointer into the real storage at a symbolic
 * offset would make every write through the storage a byte-level update at that offset, which CBMC
 * cannot convert in reasonable memory. The C ABI rejects it before any access. */
static uint8_t *misaligned(void) {
    static uint64_t buffer[2];
    return (uint8_t *)buffer + 1 + nondet_u8() % 7;
}

#ifndef KEY
#define KEY 0
#endif

/* A key of `length` bytes with its header, zeros, and 7 free bytes; static, so zero to begin
 * with (filling a large local array byte by byte is slow for CBMC). */
static const uint8_t *key_with_one_group(size_t length, uint8_t header) {
    static uint8_t key[FALCON1024_VERIFYING_KEY_SIZE];
    key[0] = header;
#ifdef GROUP
    size_t group = GROUP == -1 ? (length - 1) / 7 - 1 : GROUP;
#else
    size_t group = nondet_size();
    __CPROVER_assume(group < (length - 1) / 7);
#endif
    for (size_t i = 0; i < 7; i++) key[1 + 7 * group + i] = nondet_u8();
    return key;
}

static void choose_verifying_key(const uint8_t **key, size_t *length, uint8_t *buffer, size_t capacity) {
#if KEY == 512
    (void)buffer;
    (void)capacity;
    *length = FALCON512_VERIFYING_KEY_SIZE;
    *key = key_with_one_group(*length, FALCON_LOGN_512);
#elif KEY == 1024
    (void)buffer;
    (void)capacity;
    *length = FALCON1024_VERIFYING_KEY_SIZE;
    *key = key_with_one_group(*length, FALCON_LOGN_1024);
#else
    *key = nondet_bool() ? NULL : buffer;
    *length = nondet_size();
    __CPROVER_assume(*key == NULL || *length <= capacity);
#endif
}

/* NULL, or `buffer` with a length that fits it; with NULL any length. */
#define CHOOSE(pointer, length, buffer)                                    \
    do {                                                                   \
        pointer = nondet_bool() ? NULL : (buffer);                         \
        length = nondet_size();                                            \
        __CPROVER_assume(pointer == NULL || length <= sizeof(buffer));     \
    } while (0)

#define NULL_WITH_LENGTH(pointer, length) ((pointer) == NULL && (length) > 0)

static bool known_hash(uint32_t id) {
    switch (id) {
    case FALCON_HASH_RAW: case FALCON_HASH_SHA256: case FALCON_HASH_SHA384:
    case FALCON_HASH_SHA512: case FALCON_HASH_SHA512_256: case FALCON_HASH_SHA3_256:
    case FALCON_HASH_SHA3_384: case FALCON_HASH_SHA3_512: case FALCON_HASH_SHAKE128:
    case FALCON_HASH_SHAKE256: case FALCON_HASH_EXTERNAL_MU:
        return true;
    default:
        return false;
    }
}

/* An encoded verifying key: header 0x09 at 897 bytes or 0x0A at 1793, then 14-bit fields
 * (least significant bit first) all below q. */
static bool valid_verifying_key(const uint8_t *key, size_t length) {
    if (key == NULL) return false;
    unsigned n;
    if (length == FALCON512_VERIFYING_KEY_SIZE && key[0] == FALCON_LOGN_512) n = 512;
    else if (length == FALCON1024_VERIFYING_KEY_SIZE && key[0] == FALCON_LOGN_1024) n = 1024;
    else return false;
    for (unsigned i = 0; i < n; i++) {
        unsigned value = 0;
        for (unsigned bit = 0; bit < 14; bit++) {
            size_t position = 8 + 14 * i + bit;
            value |= ((key[position / 8] >> (position % 8)) & 1u) << bit;
        }
        if (value >= 12289) return false;
    }
    return true;
}

/* The header of a verifying key at its length: 0x09 at 897 bytes or 0x0A at 1793. */
static bool verifying_key_header(const uint8_t *key, size_t length) {
    if (key == NULL) return false;
    return (length == FALCON512_VERIFYING_KEY_SIZE && key[0] == FALCON_LOGN_512) ||
           (length == FALCON1024_VERIFYING_KEY_SIZE && key[0] == FALCON_LOGN_1024);
}

/* Whether the C ABI may accept the key, and whether it must: with KEY 0 the body decoder is left
 * to the solver, so a key with the right header may be either; otherwise the reference decides. */
static bool verifying_key_may_decode(const uint8_t *key, size_t length) {
#if KEY == 0
    return verifying_key_header(key, length);
#else
    return valid_verifying_key(key, length);
#endif
}

static bool verifying_key_must_decode(const uint8_t *key, size_t length) {
#if KEY == 0
    (void)key;
    (void)length;
    return false;
#else
    return valid_verifying_key(key, length);
#endif
}

/* The checks shared by falcon_verify and falcon_verify_decoded once the key is accepted. */
static void assert_verify_status(int status, const uint8_t *signature, size_t signature_len,
                                 const uint8_t *context, size_t context_len, uint32_t hash_id,
                                 const uint8_t *message, size_t message_len) {
    if (NULL_WITH_LENGTH(signature, signature_len) || NULL_WITH_LENGTH(context, context_len) ||
        NULL_WITH_LENGTH(message, message_len) || !known_hash(hash_id)) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "NULL buffer or unknown hash: invalid argument");
    } else if (context_len > FALCON_CONTEXT_SIZE_MAX) {
        __CPROVER_assert(status == FALCON_ERROR_CONTEXT_TOO_LONG, "context over 255 bytes: context too long");
    } else if (hash_id == FALCON_HASH_EXTERNAL_MU && message_len != FALCON_EXTERNAL_MU_SIZE) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_MESSAGE, "external mu not 64 bytes: invalid message");
    } else {
        REACHABLE("verify: a verdict");
        __CPROVER_assert(status == FALCON_OK || status == FALCON_ERROR_INVALID_SIGNATURE,
                         "otherwise a verdict");
    }
}

#endif
