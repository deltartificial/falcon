/* The compressed signature decoder at the standard degrees: for N coefficients (512 or 1024)
 * and every input of at most LEN bytes (the body of a signature: 625 or 1239), no read or
 * write out of bounds, no Zig safety check, and every accepted coefficient in [-840, 840]. */
#include "common.h"

void harness(void) {
    uint8_t in[LEN];
    size_t len = nondet_size();
    __CPROVER_assume(len <= LEN);
    int16_t decoded[N];
    if (!cbmc_compressed_decode(in, len, decoded, N)) return;
    for (size_t i = 0; i < N; i++) {
        __CPROVER_assert(decoded[i] >= -840 && decoded[i] <= 840, "coefficients within 840");
    }
}
