/* The signing side of the C ABI for every argument: falcon_signing_key_decode,
 * falcon_signing_key_to_verifying_key, falcon_sign, falcon_signing_key_clear, then falcon_sign
 * again, on storage that holds no decoded key (any magic word but the decoded one).
 * SigningKey.init runs its header and length checks; the decoding and the recomputation behind
 * them, the signing attempts and the final verification are left to the solver (scripts/cbmc),
 * so a key with the right header at the right length decodes or is rejected, and each attempt or
 * check may succeed or fail. The statuses are the documented ones for the degree of the decoded
 * key, a rejected key and a clear wipe the storage, and a failed signature leaves a zeroed
 * buffer. */
#include "abi.h"

/* What the storage holds. */
enum state { DECODED, EMPTY };

/* Typed storage holding no key (formal/cbmc/entry.zig). */
void *cbmc_signing_key_storage(void);
bool cbmc_signing_key_storage_magic(uint64_t magic);
uint64_t nondet_u64(void);
size_t cbmc_signing_key_storage_size(void);

/* The high nibble of the first byte of a signing key (FIPS 206), the low one its logn. */
#define SIGNING_KEY_HEADER 0x50

static uint8_t *storage;

static void *choose_storage(size_t *length) {
    void *pointer;
    switch (nondet_u8() % 3) {
    case 0: pointer = NULL; break;
    case 1: pointer = misaligned(); break;
    default: pointer = storage; break;
    }
    *length = nondet_size();
    __CPROVER_assume(pointer == NULL || *length <= FALCON_DECODED_SIGNING_KEY_SIZE);
    return pointer;
}

/* The logn of a signing key length, 0 for any other length. */
static uint32_t signing_key_logn(size_t length) {
    if (length == FALCON512_SIGNING_KEY_SIZE) return FALCON_LOGN_512;
    if (length == FALCON1024_SIGNING_KEY_SIZE) return FALCON_LOGN_1024;
    return 0;
}

static bool status_documented(int status) {
    return status <= FALCON_OK && status >= FALCON_ERROR_FAULT_DETECTED;
}

/* falcon_sign with every argument, on storage holding a key of degree logn or none. */
static void sign(enum state state, uint32_t logn) {
    uint8_t randomness_buffer[FALCON_RANDOMNESS_SIZE];
    uint8_t context_buffer[FALCON_CONTEXT_SIZE_MAX + 2], message_buffer[FALCON_EXTERNAL_MU_SIZE + 2];
    uint8_t signature_buffer[FALCON1024_SIGNATURE_SIZE + 1]; /* any content */
    const uint8_t *context, *message;
    uint8_t *signature;
    size_t context_len, message_len, signature_len, storage_len;
    void *pointer = choose_storage(&storage_len);
    const uint8_t *randomness = nondet_bool() ? NULL : randomness_buffer;
    CHOOSE(context, context_len, context_buffer);
    CHOOSE(message, message_len, message_buffer);
    CHOOSE(signature, signature_len, signature_buffer);
    uint32_t hash_id = nondet_u32();
    int status = falcon_sign(pointer, randomness, context, context_len, hash_id, message, message_len,
                             signature, signature_len);
    __CPROVER_assert(status_documented(status), "sign: a documented status");
    if (pointer == NULL) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "sign: NULL storage, invalid argument");
        return;
    }
    if (pointer != storage) {
        __CPROVER_assert(status == FALCON_ERROR_ALIGNMENT, "sign: misaligned storage, alignment");
        return;
    }
    if (state == EMPTY) {
        __CPROVER_assert(status == FALCON_ERROR_NOT_DECODED, "sign: storage without a key, not decoded");
        return;
    }
    if (NULL_WITH_LENGTH(signature, signature_len)) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "sign: NULL signature, invalid argument");
        return;
    }
    if (signature_len != falcon_signature_size(logn)) {
        __CPROVER_assert(status == FALCON_ERROR_BUFFER_LENGTH, "sign: not the key's signature size, buffer length");
        return;
    }
    if (randomness == NULL || NULL_WITH_LENGTH(context, context_len) ||
        NULL_WITH_LENGTH(message, message_len) || !known_hash(hash_id)) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "sign: NULL buffer or unknown hash, invalid argument");
    } else if (context_len > FALCON_CONTEXT_SIZE_MAX) {
        __CPROVER_assert(status == FALCON_ERROR_CONTEXT_TOO_LONG, "sign: context over 255 bytes, context too long");
    } else if (hash_id == FALCON_HASH_EXTERNAL_MU && message_len != FALCON_EXTERNAL_MU_SIZE) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_MESSAGE, "sign: external mu not 64 bytes, invalid message");
    } else {
        REACHABLE("sign: a decoded key signs");
        __CPROVER_assert(status == FALCON_OK || status == FALCON_ERROR_SIGNING_FAILED ||
                             status == FALCON_ERROR_FAULT_DETECTED,
                         "sign: otherwise a signature, a failure or a detected fault");
    }
    if (status != FALCON_OK) {
        REACHABLE("sign: an error once the key is found");
        size_t i = nondet_size();
        __CPROVER_assume(i < signature_len);
        __CPROVER_assert(signature[i] == 0, "sign: on any error the signature buffer is zeroed");
    }
}

void harness(void) {
    storage = cbmc_signing_key_storage();
    __CPROVER_assume(cbmc_signing_key_storage_magic(nondet_u64()));
    wiped_pointer = NULL;
    uint8_t key_buffer[FALCON1024_SIGNING_KEY_SIZE + 1];
    const uint8_t *key;
    size_t key_len, storage_len;
    CHOOSE(key, key_len, key_buffer);
    void *pointer = choose_storage(&storage_len);
    int status = falcon_signing_key_decode(pointer, storage_len, key, key_len);
    uint32_t logn = signing_key_logn(key_len);
    enum state state = EMPTY;
    if (pointer == NULL || NULL_WITH_LENGTH(key, key_len)) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "decode: NULL storage or key, invalid argument");
    } else if (pointer != storage) {
        __CPROVER_assert(status == FALCON_ERROR_ALIGNMENT, "decode: misaligned storage, alignment");
    } else if (storage_len < FALCON_DECODED_SIGNING_KEY_SIZE) {
        __CPROVER_assert(status == FALCON_ERROR_BUFFER_LENGTH, "decode: short storage, buffer length");
    } else if (logn == 0 || key[0] != SIGNING_KEY_HEADER + logn) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_SIGNING_KEY, "decode: no key header and size, invalid signing key");
    } else {
        __CPROVER_assert(status == FALCON_OK || status == FALCON_ERROR_INVALID_SIGNING_KEY,
                         "decode: a key or invalid signing key");
    }
    if (status == FALCON_ERROR_INVALID_SIGNING_KEY) {
        __CPROVER_assert(wiped_pointer == storage && wiped_length == cbmc_signing_key_storage_size(),
                         "decode: a rejected key leaves the storage wiped");
    }
    if (status == FALCON_OK) {
        REACHABLE("decode: a key decodes");
        state = DECODED;
    }

    uint8_t verifying_key_buffer[FALCON1024_VERIFYING_KEY_SIZE + 1];
    uint8_t *verifying_key;
    size_t verifying_key_len;
    CHOOSE(verifying_key, verifying_key_len, verifying_key_buffer);
    void *source = choose_storage(&storage_len);
    status = falcon_signing_key_to_verifying_key(source, verifying_key, verifying_key_len);
    __CPROVER_assert(status_documented(status), "public key: a documented status");
    if (source == NULL) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "public key: NULL storage, invalid argument");
    } else if (source != storage) {
        __CPROVER_assert(status == FALCON_ERROR_ALIGNMENT, "public key: misaligned storage, alignment");
    } else if (state == EMPTY) {
        __CPROVER_assert(status == FALCON_ERROR_NOT_DECODED, "public key: storage without a key, not decoded");
    } else if (NULL_WITH_LENGTH(verifying_key, verifying_key_len)) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "public key: NULL buffer, invalid argument");
    } else if (verifying_key_len != falcon_verifying_key_size(logn)) {
        __CPROVER_assert(status == FALCON_ERROR_BUFFER_LENGTH, "public key: not the key's size, buffer length");
    } else {
        REACHABLE("public key: written");
        __CPROVER_assert(status == FALCON_OK, "public key: written");
    }

    sign(state, logn);

    void *cleared = choose_storage(&storage_len);
    wiped_pointer = NULL;
    wiped_length = 0;
    status = falcon_signing_key_clear(cleared, storage_len);
    if (cleared == NULL) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "clear: NULL storage, invalid argument");
    } else if (cleared != storage) {
        __CPROVER_assert(status == FALCON_ERROR_ALIGNMENT, "clear: misaligned storage, alignment");
    } else if (storage_len < FALCON_DECODED_SIGNING_KEY_SIZE) {
        __CPROVER_assert(status == FALCON_ERROR_BUFFER_LENGTH, "clear: short storage, buffer length");
    } else {
        REACHABLE("clear: cleared");
        __CPROVER_assert(status == FALCON_OK, "clear: cleared");
        __CPROVER_assert(wiped_pointer == storage && wiped_length == cbmc_signing_key_storage_size(),
                         "clear: the storage is wiped");
        state = EMPTY;
    }
    sign(state, logn);
}
