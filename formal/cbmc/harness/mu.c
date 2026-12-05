/* hash.computeMu against a reference written from the FIPS 206 draft:
 *
 *   mu = SHAKE256(SHAKE256(vk, 64) || M', 64)
 *   M' = 0x00 || len(ctx) || ctx || M                  (raw message)
 *   M' = 0x01 || len(ctx) || ctx || OID(PH) || PH(M)   (pre-hashed, OID in DER)
 *
 * for every hashed key, context and message: of exactly CONTEXT and MESSAGE bytes with EXACT
 * (scripts/cbmc runs a set of lengths), else of at most these lengths; for the hash identifier
 * code HASH_ID, else for every code. The Keccak-f[1600] permutation is replaced, in the
 * library and in the reference, by the same recorder: it logs the state it is given and leaves
 * it unchanged. Equal logs mean both sponges absorbed the same padded blocks, so with the real
 * permutation they compute the same mu. The permutation itself is checked by the known-answer
 * tests, not here. */
#include "common.h"
#include "names.h"

#ifndef CONTEXT
#define CONTEXT 8
#endif
#ifndef MESSAGE
#define MESSAGE 8
#endif

#define HASHED_KEY_SIZE 64
#define MU_SIZE 64
#define RATE 136
#define OID_SIZE 11
#define BUFFER_MAX (HASHED_KEY_SIZE + 2 + CONTEXT + OID_SIZE + MESSAGE)
#define PERMUTATIONS_MAX (BUFFER_MAX / RATE + 1)

bool cbmc_compute_mu(const uint8_t *hashed_key, const uint8_t *context, size_t context_length,
                     uint32_t hash_id, const uint8_t *message, size_t message_length, uint8_t *mu);

/* Hash function OIDs (2.16.840.1.101.3.4.2.x), DER encoded, by C ABI identifier code. */
static const uint8_t *oid(uint32_t hash_id) {
    static const uint8_t sha256[OID_SIZE] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
    static const uint8_t sha384[OID_SIZE] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02};
    static const uint8_t sha512[OID_SIZE] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03};
    static const uint8_t sha512_256[OID_SIZE] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06};
    static const uint8_t sha3_256[OID_SIZE] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08};
    static const uint8_t sha3_384[OID_SIZE] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09};
    static const uint8_t sha3_512[OID_SIZE] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A};
    static const uint8_t shake128[OID_SIZE] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0B};
    static const uint8_t shake256[OID_SIZE] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0C};
    switch (hash_id) {
    case 0x01: return sha256;
    case 0x02: return sha384;
    case 0x03: return sha512;
    case 0x06: return sha512_256;
    case 0x08: return sha3_256;
    case 0x09: return sha3_384;
    case 0x0A: return sha3_512;
    case 0x0B: return shake128;
    case 0x0C: return shake256;
    default: return NULL;
    }
}

/* The recorder standing in for Keccak-f[1600]: one log per sponge. */
static uint64_t logged[2][PERMUTATIONS_MAX][25];
static size_t permutations[2];
static int sponge;

void cbmc_keccak_record(cbmc_keccak_state *state) {
    __CPROVER_assert(permutations[sponge] < PERMUTATIONS_MAX, "permutation log large enough");
    for (int lane = 0; lane < 25; lane++) logged[sponge][permutations[sponge]][lane] = state->st[lane];
    permutations[sponge]++;
}

/* SHAKE256 (FIPS 202): rate 136 bytes, domain suffix 0x1F, final bit 0x80; bytes enter the
 * lanes little-endian. */
static void reference_shake256(const uint8_t *in, size_t length, uint8_t *out, size_t out_length) {
    cbmc_keccak_state state;
    for (int lane = 0; lane < 25; lane++) state.st[lane] = 0;
    for (size_t i = 0; i < length; i++) {
        state.st[(i % RATE) / 8] ^= (uint64_t)in[i] << (8 * (i % 8));
        if (i % RATE == RATE - 1) cbmc_keccak_record(&state);
    }
    state.st[(length % RATE) / 8] ^= (uint64_t)0x1F << (8 * (length % 8));
    state.st[(RATE - 1) / 8] ^= (uint64_t)0x80 << (8 * ((RATE - 1) % 8));
    cbmc_keccak_record(&state);
    for (size_t i = 0; i < out_length; i++) out[i] = (uint8_t)(state.st[i / 8] >> (8 * (i % 8)));
}

static bool reference_mu(const uint8_t *hashed_key, const uint8_t *context, size_t context_length,
                         uint32_t hash_id, const uint8_t *message, size_t message_length, uint8_t *mu) {
    const uint8_t *identifier = oid(hash_id);
    if (hash_id != 0x00 && identifier == NULL) return false;
    if (context_length > 255) return false;
    uint8_t buffer[BUFFER_MAX];
    size_t length = 0;
    for (size_t i = 0; i < HASHED_KEY_SIZE; i++) buffer[length++] = hashed_key[i];
    buffer[length++] = identifier == NULL ? 0x00 : 0x01;
    buffer[length++] = (uint8_t)context_length;
    for (size_t i = 0; i < context_length; i++) buffer[length++] = context[i];
    if (identifier != NULL) {
        for (size_t i = 0; i < OID_SIZE; i++) buffer[length++] = identifier[i];
    }
    for (size_t i = 0; i < message_length; i++) buffer[length++] = message[i];
    reference_shake256(buffer, length, mu, MU_SIZE);
    return true;
}

void harness(void) {
    uint8_t hashed_key[HASHED_KEY_SIZE], context[CONTEXT + 1], message[MESSAGE + 1];
    uint8_t mu[MU_SIZE], expected[MU_SIZE];
    size_t context_length = nondet_size(), message_length = nondet_size();
#ifdef HASH_ID
    uint32_t hash_id = HASH_ID;
#else
    uint32_t hash_id = nondet_u32();
#endif
#ifdef EXACT
    __CPROVER_assume(context_length == CONTEXT && message_length == MESSAGE);
#else
    __CPROVER_assume(context_length <= CONTEXT && message_length <= MESSAGE);
#endif
    sponge = 0;
    bool hashed = cbmc_compute_mu(hashed_key, context, context_length, hash_id, message, message_length, mu);
    sponge = 1;
    bool expected_hashed = reference_mu(hashed_key, context, context_length, hash_id, message, message_length, expected);
    __CPROVER_assert(hashed == expected_hashed, "hashes exactly the identifiers of the reference");
    if (!hashed) return;
    __CPROVER_assert(permutations[0] == permutations[1], "same number of permutations");
    for (size_t k = 0; k < PERMUTATIONS_MAX; k++) {
        if (k >= permutations[0]) break;
        for (int lane = 0; lane < 25; lane++) {
            __CPROVER_assert(logged[0][k][lane] == logged[1][k][lane], "same absorbed blocks");
        }
    }
    for (size_t i = 0; i < MU_SIZE; i++) __CPROVER_assert(mu[i] == expected[i], "same mu");
}
