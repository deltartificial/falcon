/* falcon_verifying_key_decode then falcon_verify_decoded, for every argument (as in
 * abi_verify.c, with the same keys) and storage NULL, misaligned, short, never decoded or
 * decoded. */
#include "abi.h"

/* Typed storage holding no key (formal/cbmc/entry.zig). */
void *cbmc_verifying_key_storage(void);
bool cbmc_verifying_key_storage_magic(uint64_t magic);
uint64_t nondet_u64(void);
static uint8_t *storage;

static void *choose_storage(void) {
    switch (nondet_u8() % 3) {
    case 0: return NULL;
    case 1: return misaligned();
    default: return storage;
    }
}

void harness(void) {
    storage = cbmc_verifying_key_storage();
    __CPROVER_assume(cbmc_verifying_key_storage_magic(nondet_u64()));
    /* Uninitialized: any content. */
    uint8_t key_buffer[FALCON1024_VERIFYING_KEY_SIZE + 1], signature_buffer[8];
    uint8_t context_buffer[FALCON_CONTEXT_SIZE_MAX + 2], message_buffer[FALCON_EXTERNAL_MU_SIZE + 2];
    const uint8_t *key, *signature, *context, *message;
    size_t key_len, signature_len, context_len, message_len;
    choose_verifying_key(&key, &key_len, key_buffer, sizeof(key_buffer));

    void *decode_storage = choose_storage();
    size_t storage_len = nondet_size();
    __CPROVER_assume(decode_storage == NULL || storage_len <= FALCON_DECODED_VERIFYING_KEY_SIZE);
    int decoded = falcon_verifying_key_decode(decode_storage, storage_len, key, key_len);
    if (decode_storage == NULL || NULL_WITH_LENGTH(key, key_len)) {
        __CPROVER_assert(decoded == FALCON_ERROR_INVALID_ARGUMENT, "decode: NULL storage or key, invalid argument");
    } else if (decode_storage != storage) {
        __CPROVER_assert(decoded == FALCON_ERROR_ALIGNMENT, "decode: misaligned storage, alignment");
    } else if (storage_len < FALCON_DECODED_VERIFYING_KEY_SIZE) {
        __CPROVER_assert(decoded == FALCON_ERROR_BUFFER_LENGTH, "decode: short storage, buffer length");
    } else if (!verifying_key_may_decode(key, key_len)) {
        __CPROVER_assert(decoded == FALCON_ERROR_INVALID_VERIFYING_KEY, "decode: bad key, invalid verifying key");
    } else if (verifying_key_must_decode(key, key_len)) {
        __CPROVER_assert(decoded == FALCON_OK, "decode: a valid key decodes");
    } else {
        __CPROVER_assert(decoded == FALCON_OK || decoded == FALCON_ERROR_INVALID_VERIFYING_KEY,
                         "decode: a key with the right header decodes or is invalid");
    }
    if (decoded == FALCON_OK) REACHABLE("decode: a key decodes");

    CHOOSE(signature, signature_len, signature_buffer);
    CHOOSE(context, context_len, context_buffer);
    CHOOSE(message, message_len, message_buffer);
    uint32_t hash_id = nondet_u32();
    void *verify_storage = choose_storage();
    int status = falcon_verify_decoded(verify_storage, signature, signature_len, context, context_len,
                                       hash_id, message, message_len);
    if (verify_storage == NULL) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "NULL storage: invalid argument");
    } else if (verify_storage != storage) {
        __CPROVER_assert(status == FALCON_ERROR_ALIGNMENT, "misaligned storage: alignment");
    } else if (decoded != FALCON_OK) {
        __CPROVER_assert(status == FALCON_ERROR_NOT_DECODED, "storage without a key: not decoded");
    } else {
        REACHABLE("verify decoded: a decoded key");
        assert_verify_status(status, signature, signature_len, context, context_len, hash_id, message, message_len);
    }
}
