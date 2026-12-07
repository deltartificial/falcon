/* The compressed signature decoder without a reference, at more coefficients than compressed.c:
 * for N coefficients and every input of at most LEN bytes (scripts/cbmc runs N = 16 and 32,
 * LEN = 2N + 8; the standard degrees do not finish in reasonable time), no read or write out of
 * bounds, no Zig safety check, and every accepted coefficient in [-840, 840]. */
#include "common.h"

void harness(void) {
    uint8_t in[LEN];
    size_t len = nondet_size();
    __CPROVER_assume(len <= LEN);
    int16_t decoded[N];
    if (!cbmc_compressed_decode(in, len, decoded, N)) return;
    REACHABLE("an input is accepted");
    for (size_t i = 0; i < N; i++) {
        __CPROVER_assert(decoded[i] >= -840 && decoded[i] <= 840, "coefficients within 840");
    }
}
