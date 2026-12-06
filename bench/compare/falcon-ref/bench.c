/* Driver of docs/COMPARE.md for the Falcon reference implementation (Falcon-impl-20211101, the
 * round-3 code): falcon_keygen_make, falcon_sign_dyn (or, with -DTREE, falcon_expand_privkey once and
 * falcon_sign_tree) and falcon_verify, padded signatures. Seeds go through
 * shake256_init_prng_from_seed, so every operation is deterministic. */
#include "../common.h"

#include "fn_dsa.h"

#ifdef TREE
#define NAME "falcon-ref-tree"
#else
#define NAME "falcon-ref"
#endif

#define TMP_SIZE FALCON_TMPSIZE_SIGNDYN(10) /* the largest of them */

static uint64_t tmp[TMP_SIZE / 8 + 1];
#ifdef TREE
static uint64_t expanded_key[FALCON_EXPANDEDKEY_SIZE(10) / 8 + 1];
#endif
static uint8_t private_key[FALCON_PRIVKEY_SIZE(10)], public_key[FALCON_PUBKEY_SIZE(10)];

static void keypair(uint32_t logn, const uint8_t *seed, size_t seed_len) {
    shake256_context rng;
    shake256_init_prng_from_seed(&rng, seed, seed_len);
    if (falcon_keygen_make(&rng, logn, private_key, FALCON_PRIVKEY_SIZE(logn), public_key, FALCON_PUBKEY_SIZE(logn),
                           tmp, sizeof tmp) != 0) {
        fail("keygen");
    }
}

static void keygen(uint32_t logn, uint64_t counter) {
    uint8_t seed[32];
    counter_bytes(seed, sizeof seed, counter);
    keypair(logn, seed, sizeof seed);
}

static void setup(uint32_t logn, const uint8_t seed[32]) {
    keypair(logn, seed, 32);
#ifdef TREE
    if (falcon_expand_privkey(expanded_key, sizeof expanded_key, private_key, FALCON_PRIVKEY_SIZE(logn), tmp,
                              sizeof tmp) != 0) {
        fail("expand");
    }
#endif
}

static void sign(uint32_t logn, uint64_t counter, uint8_t *signature, size_t *signature_len) {
    uint8_t randomness[40];
    counter_bytes(randomness, sizeof randomness, counter);
    shake256_context rng;
    shake256_init_prng_from_seed(&rng, randomness, sizeof randomness);
    *signature_len = FALCON_SIG_PADDED_SIZE(logn);
#ifdef TREE
    int status = falcon_sign_tree(&rng, signature, signature_len, FALCON_SIG_PADDED, expanded_key, message,
                                  MESSAGE_LEN, tmp, sizeof tmp);
#else
    int status = falcon_sign_dyn(&rng, signature, signature_len, FALCON_SIG_PADDED, private_key,
                                 FALCON_PRIVKEY_SIZE(logn), message, MESSAGE_LEN, tmp, sizeof tmp);
#endif
    if (status != 0) fail("sign");
}

static int verify(uint32_t logn, const uint8_t *signature, size_t signature_len) {
    return falcon_verify(signature, signature_len, FALCON_SIG_PADDED, public_key, FALCON_PUBKEY_SIZE(logn), message,
                         MESSAGE_LEN, tmp, sizeof tmp) == 0;
}

int main(int argc, char **argv) {
    static const struct driver driver = {NAME, keygen, setup, sign, verify};
    return compare_main(&driver, argc, argv);
}
