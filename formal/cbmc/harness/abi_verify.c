/* falcon_verify for every argument: each buffer NULL (with any length) or a buffer (with a
 * length that fits it), the keys of abi.h, any hash identifier code. The status is the
 * documented one; the signature check itself (verifyMu) is left to the solver, any verdict. */
#include "abi.h"

void harness(void) {
    /* Uninitialized: any content. */
    uint8_t key_buffer[FALCON1024_VERIFYING_KEY_SIZE + 1], signature_buffer[8];
    uint8_t context_buffer[FALCON_CONTEXT_SIZE_MAX + 2], message_buffer[FALCON_EXTERNAL_MU_SIZE + 2];
    const uint8_t *key, *signature, *context, *message;
    size_t key_len, signature_len, context_len, message_len;
    choose_verifying_key(&key, &key_len, key_buffer, sizeof(key_buffer));
    CHOOSE(signature, signature_len, signature_buffer);
    CHOOSE(context, context_len, context_buffer);
    CHOOSE(message, message_len, message_buffer);
    uint32_t hash_id = nondet_u32();
    int status = falcon_verify(key, key_len, signature, signature_len, context, context_len, hash_id,
                               message, message_len);
    if (NULL_WITH_LENGTH(key, key_len)) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "NULL key: invalid argument");
    } else if (!verifying_key_may_decode(key, key_len)) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_VERIFYING_KEY, "bad key: invalid verifying key");
    } else if (!verifying_key_must_decode(key, key_len) && status == FALCON_ERROR_INVALID_VERIFYING_KEY) {
        /* KEY 0: a body the decoder left to the solver rejects. */
    } else {
        REACHABLE("verify: a decoded key");
        assert_verify_status(status, signature, signature_len, context, context_len, hash_id, message, message_len);
    }
}
