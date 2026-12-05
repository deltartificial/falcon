/* liboqs driver of docs/COMPARE.md: OQS_SIG_keypair, OQS_SIG_sign and OQS_SIG_verify of
 * Falcon-512 and Falcon-1024 (Falcon-padded-* with -DPADDED). The randomness of liboqs is the fixed
 * stream of common.h, installed with OQS_randombytes_custom_algorithm. */
#include "../common.h"

#include <oqs/oqs.h>

#ifdef PADDED
#define NAME "liboqs-padded"
#define ALG_512 OQS_SIG_alg_falcon_padded_512
#define ALG_1024 OQS_SIG_alg_falcon_padded_1024
#else
#define NAME "liboqs"
#define ALG_512 OQS_SIG_alg_falcon_512
#define ALG_1024 OQS_SIG_alg_falcon_1024
#endif

static OQS_SIG *schemes[2];
static uint8_t public_key[1793], secret_key[2305];

static OQS_SIG *scheme(uint32_t logn) {
    return schemes[logn - 9];
}

static void fixed_randombytes(uint8_t *output, size_t length) {
    stream_fill(output, length);
}

static void keypair(uint32_t logn) {
    if (OQS_SIG_keypair(scheme(logn), public_key, secret_key) != OQS_SUCCESS) fail("keypair");
}

static void keygen(uint32_t logn, uint64_t counter) {
    uint8_t seed[32];
    counter_bytes(seed, sizeof seed, counter);
    stream_seed(seed, sizeof seed);
    keypair(logn);
}

static void setup(uint32_t logn, const uint8_t seed[32]) {
    stream_seed(seed, 32);
    keypair(logn);
}

static void sign(uint32_t logn, uint64_t counter, uint8_t *signature, size_t *signature_len) {
    uint8_t randomness[40];
    counter_bytes(randomness, sizeof randomness, counter);
    stream_seed(randomness, sizeof randomness);
    if (OQS_SIG_sign(scheme(logn), signature, signature_len, message, MESSAGE_LEN, secret_key) != OQS_SUCCESS) {
        fail("sign");
    }
}

static int verify(uint32_t logn, const uint8_t *signature, size_t signature_len) {
    return OQS_SIG_verify(scheme(logn), message, MESSAGE_LEN, signature, signature_len, public_key) == OQS_SUCCESS;
}

int main(int argc, char **argv) {
    static const struct driver driver = {NAME, keygen, setup, sign, verify};
    OQS_init();
    OQS_randombytes_custom_algorithm(fixed_randombytes);
    schemes[0] = OQS_SIG_new(ALG_512);
    schemes[1] = OQS_SIG_new(ALG_1024);
    if (schemes[0] == NULL || schemes[1] == NULL) fail("liboqs was built without Falcon");
    if (scheme(10)->length_signature > SIGNATURE_SIZE_MAX || scheme(10)->length_secret_key > sizeof secret_key ||
        scheme(10)->length_public_key > sizeof public_key) {
        fail("unexpected sizes");
    }
    int status = compare_main(&driver, argc, argv);
    OQS_SIG_free(schemes[0]);
    OQS_SIG_free(schemes[1]);
    OQS_destroy();
    return status;
}
