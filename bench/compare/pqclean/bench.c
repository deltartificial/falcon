/* PQClean driver of docs/COMPARE.md. Built once per variant by bench/compare/run with
 *   -DNAME="pqclean-..." -DPQ512=PQCLEAN_FALCON512_CLEAN -DPQ1024=PQCLEAN_FALCON1024_CLEAN
 * and linked with the two PQClean directories and common/fips202.c. PQClean draws its randomness
 * from randombytes(), defined here as the fixed stream of common.h. */
#include "../common.h"

#define JOIN(prefix, name) prefix##_##name
#define CALL(prefix, name) JOIN(prefix, name)

int CALL(PQ512, crypto_sign_keypair)(uint8_t *pk, uint8_t *sk);
int CALL(PQ512, crypto_sign_signature)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int CALL(PQ512, crypto_sign_verify)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
int CALL(PQ1024, crypto_sign_keypair)(uint8_t *pk, uint8_t *sk);
int CALL(PQ1024, crypto_sign_signature)(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int CALL(PQ1024, crypto_sign_verify)(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);

int PQCLEAN_randombytes(uint8_t *output, size_t n);
int PQCLEAN_randombytes(uint8_t *output, size_t n) {
    stream_fill(output, n);
    return 0;
}

static uint8_t public_key[1793], secret_key[2305];

static void keypair(uint32_t logn) {
    int status = logn == 9 ? CALL(PQ512, crypto_sign_keypair)(public_key, secret_key)
                           : CALL(PQ1024, crypto_sign_keypair)(public_key, secret_key);
    if (status != 0) fail("keypair");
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
    int status = logn == 9
                     ? CALL(PQ512, crypto_sign_signature)(signature, signature_len, message, MESSAGE_LEN, secret_key)
                     : CALL(PQ1024, crypto_sign_signature)(signature, signature_len, message, MESSAGE_LEN, secret_key);
    if (status != 0) fail("sign");
}

static int verify(uint32_t logn, const uint8_t *signature, size_t signature_len) {
    return (logn == 9 ? CALL(PQ512, crypto_sign_verify)(signature, signature_len, message, MESSAGE_LEN, public_key)
                      : CALL(PQ1024, crypto_sign_verify)(signature, signature_len, message, MESSAGE_LEN, public_key)) == 0;
}

int main(int argc, char **argv) {
    static const struct driver driver = {NAME, keygen, setup, sign, verify};
    return compare_main(&driver, argc, argv);
}
