/* Shared by the harnesses: the exported entry points of formal/cbmc/entry.zig, the Zig panic
 * hook, and nondeterministic inputs. */
#ifndef CBMC_COMMON_H
#define CBMC_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Every Zig safety check that fires (bounds, overflow, unreachable, failed assertion) lands
 * here: a failed property. The message names the check (see the trace). */
void cbmc_zig_panic(const char *message) {
    (void)message;
    __CPROVER_assert(0, "no Zig safety check fires");
    __CPROVER_assume(0);
}

/* A point some input must reach: a property that fails by design. scripts/cbmc requires every
 * one to fail and every other property to hold, so a branch that the assumptions or the
 * replaced functions make dead fails the run instead of passing vacuously. */
#define REACHABLE(what) __CPROVER_assert(0, "reachable: " what)

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
size_t nondet_size(void);
bool nondet_bool(void);

bool cbmc_compressed_decode(const uint8_t *in, size_t in_len, int16_t *v, size_t n);
bool cbmc_compressed_encode(const int16_t *s, size_t n, uint8_t *out, size_t out_len);

#endif
