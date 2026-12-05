/* falcon_*_size for every logn: the sizes of FN-DSA-512 and FN-DSA-1024, 0 for anything else. */
#include "abi.h"

void harness(void) {
    uint32_t logn = nondet_u32();
    size_t signing_key = falcon_signing_key_size(logn);
    size_t verifying_key = falcon_verifying_key_size(logn);
    size_t signature = falcon_signature_size(logn);
    if (logn == FALCON_LOGN_512) {
        __CPROVER_assert(signing_key == FALCON512_SIGNING_KEY_SIZE && verifying_key == FALCON512_VERIFYING_KEY_SIZE &&
                             signature == FALCON512_SIGNATURE_SIZE, "FN-DSA-512 sizes");
    } else if (logn == FALCON_LOGN_1024) {
        __CPROVER_assert(signing_key == FALCON1024_SIGNING_KEY_SIZE && verifying_key == FALCON1024_VERIFYING_KEY_SIZE &&
                             signature == FALCON1024_SIGNATURE_SIZE, "FN-DSA-1024 sizes");
    } else {
        __CPROVER_assert(signing_key == 0 && verifying_key == 0 && signature == 0, "0 for any other logn");
    }
}
