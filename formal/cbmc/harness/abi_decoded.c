/* falcon_verifying_key_decode then falcon_verify_decoded, for every argument (as in
 * abi_verify.c) and storage NULL, misaligned, short, never decoded or decoded. */
#include "abi.h"

static uint64_t storage[FALCON_DECODED_VERIFYING_KEY_SIZE / 8 + 1];

static void *choose_storage(void) {
    switch (nondet_u8() % 3) {
    case 0: return NULL;
    case 1: return (uint8_t *)storage + 1 + nondet_u8() % 7;
    default: return storage;
    }
}

void harness(void) {
    /* Uninitialized: any content. */
    uint8_t key_buffer[FALCON1024_VERIFYING_KEY_SIZE + 1], signature_buffer[8];
    uint8_t context_buffer[FALCON_CONTEXT_SIZE_MAX + 2], message_buffer[FALCON_EXTERNAL_MU_SIZE + 2];
    const uint8_t *key, *signature, *context, *message;
    size_t key_len, signature_len, context_len, message_len;
    choose_verifying_key(&key, &key_len, key_buffer, sizeof(key_buffer));

    void *decode_storage = choose_storage();
    size_t storage_len = nondet_size();
    __CPROVER_assume(decode_storage != storage || storage_len <= sizeof(storage));
    __CPROVER_assume(decode_storage == storage || decode_storage == NULL || storage_len <= sizeof(storage) - 8);
    int decoded = falcon_verifying_key_decode(decode_storage, storage_len, key, key_len);
    if (decode_storage == NULL || NULL_WITH_LENGTH(key, key_len)) {
        __CPROVER_assert(decoded == FALCON_ERROR_INVALID_ARGUMENT, "decode: NULL storage or key, invalid argument");
    } else if (decode_storage != storage) {
        __CPROVER_assert(decoded == FALCON_ERROR_ALIGNMENT, "decode: misaligned storage, alignment");
    } else if (storage_len < FALCON_DECODED_VERIFYING_KEY_SIZE) {
        __CPROVER_assert(decoded == FALCON_ERROR_BUFFER_LENGTH, "decode: short storage, buffer length");
    } else if (!valid_verifying_key(key, key_len)) {
        __CPROVER_assert(decoded == FALCON_ERROR_INVALID_VERIFYING_KEY, "decode: bad key, invalid verifying key");
    } else {
        __CPROVER_assert(decoded == FALCON_OK, "decode: a valid key decodes");
    }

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
        assert_verify_status(status, signature, signature_len, context, context_len, hash_id, message, message_len);
    }
}
