/* The compressed signature decoder (codec.compressedDecode) against a bit-by-bit reference, for
 * N coefficients and every input of at most LEN bytes. */
#include "common.h"

#ifndef N
#define N 4
#endif
#ifndef LEN
#define LEN 8
#endif

#define BOUND 840

/* Bits are read least significant first. */
static bool read_bit(const uint8_t *in, size_t len, size_t *position, unsigned *bit) {
    if (*position / 8 >= len) return false;
    *bit = (in[*position / 8] >> (*position % 8)) & 1u;
    *position += 1;
    return true;
}

/* Each coefficient: a sign bit, the 7 low bits of the magnitude, then the high part
 * (magnitude >> 7) in unary as that many 0s and a 1. The magnitude is at most 840, -0 is not
 * an encoding, and every bit after the last coefficient is 0. */
static bool reference_decode(const uint8_t *in, size_t len, int16_t *v, size_t n) {
    size_t position = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned sign, bit = 0, low = 0, high = 0;
        if (!read_bit(in, len, &position, &sign)) return false;
        for (unsigned j = 0; j < 7; j++) {
            if (!read_bit(in, len, &position, &bit)) return false;
            low |= bit << j;
        }
        for (;;) {
            if (!read_bit(in, len, &position, &bit)) return false;
            if (bit) break;
            high++;
            if (high > BOUND / 128) return false;
        }
        unsigned magnitude = low + 128 * high;
        if (magnitude > BOUND) return false;
        if (sign && magnitude == 0) return false;
        v[i] = sign ? -(int16_t)magnitude : (int16_t)magnitude;
    }
    while (position < 8 * len) {
        unsigned bit;
        read_bit(in, len, &position, &bit);
        if (bit) return false;
    }
    return true;
}

void harness(void) {
    uint8_t in[LEN];
    size_t len = nondet_size();
    __CPROVER_assume(len <= LEN);
    int16_t decoded[N], expected[N];
    bool accepted = cbmc_compressed_decode(in, len, decoded, N);
    bool expected_accepted = reference_decode(in, len, expected, N);
    __CPROVER_assert(accepted == expected_accepted, "accepts exactly what the reference accepts");
    if (!accepted) return;
    REACHABLE("an input is accepted");
    for (size_t i = 0; i < N; i++) {
        __CPROVER_assert(decoded[i] == expected[i], "same coefficients as the reference");
        __CPROVER_assert(decoded[i] >= -BOUND && decoded[i] <= BOUND, "coefficients within 840");
    }
    /* Canonical: what is accepted is exactly the encoding of what it decodes to. */
    uint8_t encoded[LEN];
    __CPROVER_assert(cbmc_compressed_encode(decoded, N, encoded, len), "re-encodes");
    for (size_t i = 0; i < len; i++) {
        __CPROVER_assert(encoded[i] == in[i], "re-encodes to the same bytes");
    }
}
