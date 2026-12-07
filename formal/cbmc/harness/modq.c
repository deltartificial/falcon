/* The public key decoder (codec.modqDecode) against a reference, for N coefficients and every
 * input of at most 7N/4 + 1 bytes: it accepts exactly 7N/4 bytes whose 14-bit fields, read
 * least significant bit first, are all below q = 12289, returns those fields, and what it
 * accepts re-encodes to the same bytes. */
#include "common.h"

#define Q 12289
#define SIZE (7 * N / 4)
#define REJECTED ((size_t)-1)

size_t cbmc_modq_decode(const uint8_t *in, size_t in_len, uint16_t *h, size_t n);
size_t cbmc_modq_encode(const uint16_t *h, size_t n, uint8_t *out, size_t out_len);

static unsigned field(const uint8_t *in, size_t index) {
    unsigned value = 0;
    for (unsigned bit = 0; bit < 14; bit++) {
        size_t position = 14 * index + bit;
        value |= ((in[position / 8] >> (position % 8)) & 1u) << bit;
    }
    return value;
}

void harness(void) {
    uint8_t in[SIZE + 1];
    size_t len = nondet_size();
    __CPROVER_assume(len <= SIZE + 1);
    uint16_t decoded[N];
    size_t read = cbmc_modq_decode(in, len, decoded, N);
    bool expected = len == SIZE;
    for (size_t i = 0; i < N; i++) {
        if (expected && field(in, i) >= Q) expected = false;
    }
    __CPROVER_assert((read != REJECTED) == expected, "accepts exactly what the reference accepts");
    if (read == REJECTED) return;
    REACHABLE("a key is accepted");
    __CPROVER_assert(read == SIZE, "reads the whole key");
    for (size_t i = 0; i < N; i++) {
        __CPROVER_assert(decoded[i] == field(in, i), "same coefficients as the reference");
    }
    uint8_t encoded[SIZE];
    __CPROVER_assert(cbmc_modq_encode(decoded, N, encoded, SIZE) == SIZE, "re-encodes");
    for (size_t i = 0; i < SIZE; i++) __CPROVER_assert(encoded[i] == in[i], "re-encodes to the same bytes");
}
