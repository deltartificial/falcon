/* A Keccak-f[1600] permutation whose output is any state: what the harnesses that do not look
 * at hash values put in place of the real one (scripts/cbmc, --replace-calls). */
#ifndef CBMC_KECCAK_H
#define CBMC_KECCAK_H

#include "common.h"
#include "names.h" /* written by scripts/cbmc from the emitted C */

uint64_t nondet_u64(void);

void cbmc_keccak_havoc(cbmc_keccak_state *state) {
    for (int lane = 0; lane < 25; lane++) state->st[lane] = nondet_u64();
}

#endif
