/* falcon_keygen for every argument: logn any, each buffer NULL or a buffer of any length that
 * fits it, scratch NULL, misaligned or aligned. Key generation itself is left
 * out (scripts/cbmc); the status is the documented one, and on success the scratch is wiped. */
#include "abi.h"

/* Typed scratch (formal/cbmc/entry.zig). */
void *cbmc_keygen_scratch(void);

void harness(void) {
    uint8_t *scratch_buffer = cbmc_keygen_scratch();
    /* Zero: no result depends on what the scratch holds before. */
    wiped_pointer = NULL;
    uint8_t seed_buffer[FALCON_SEED_SIZE];
    uint8_t signing_key_buffer[FALCON1024_SIGNING_KEY_SIZE + 1];
    uint8_t verifying_key_buffer[FALCON1024_VERIFYING_KEY_SIZE + 1];
    uint8_t *signing_key, *verifying_key;
    size_t signing_key_len, verifying_key_len;
    uint32_t logn = nondet_u32();
    const uint8_t *seed = nondet_bool() ? NULL : seed_buffer;
    CHOOSE(signing_key, signing_key_len, signing_key_buffer);
    CHOOSE(verifying_key, verifying_key_len, verifying_key_buffer);
    uint8_t *scratch;
    switch (nondet_u8() % 3) {
    case 0: scratch = NULL; break;
    case 1: scratch = misaligned(); break;
    default: scratch = scratch_buffer; break;
    }
    size_t scratch_len = nondet_size();
    __CPROVER_assume(scratch == NULL || scratch_len <= FALCON_KEYGEN_SCRATCH_SIZE);

    int status = falcon_keygen(logn, seed, signing_key, signing_key_len, verifying_key, verifying_key_len,
                               scratch, scratch_len);
    if (logn != FALCON_LOGN_512 && logn != FALCON_LOGN_1024) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "unsupported logn: invalid argument");
    } else if (seed == NULL || NULL_WITH_LENGTH(signing_key, signing_key_len) ||
               NULL_WITH_LENGTH(verifying_key, verifying_key_len) || scratch == NULL) {
        __CPROVER_assert(status == FALCON_ERROR_INVALID_ARGUMENT, "NULL buffer: invalid argument");
    } else if (scratch != scratch_buffer) {
        __CPROVER_assert(status == FALCON_ERROR_ALIGNMENT, "misaligned scratch: alignment");
    } else if (scratch_len < FALCON_KEYGEN_SCRATCH_SIZE ||
               signing_key_len != falcon_signing_key_size(logn) ||
               verifying_key_len != falcon_verifying_key_size(logn)) {
        __CPROVER_assert(status == FALCON_ERROR_BUFFER_LENGTH, "wrong length: buffer length");
    } else {
        REACHABLE("valid arguments");
        __CPROVER_assert(status == FALCON_OK, "valid arguments: a key pair");
        __CPROVER_assert(wiped_pointer == scratch && wiped_length == FALCON_KEYGEN_SCRATCH_SIZE,
                         "the whole scratch is wiped");
    }
}
