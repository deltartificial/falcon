/* The C ABI baseline of the binding benchmarks: sign and verify (decoded keys, "message", empty
 * context, raw), best of 5 rounds, in microseconds per call. Every binding times the same calls.
 *
 *   zig build -Doptimize=ReleaseFast
 *   zig cc -O2 -Izig-out/include bindings/bench.c zig-out/lib/libfalcon.a -o bench-c && ./bench-c
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "falcon.h"

#define ROUNDS 5
#define SIGN_ITERATIONS 2000
#define VERIFY_ITERATIONS 10000

static double now(void) {
    struct timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    return (double)time.tv_sec * 1e6 + (double)time.tv_nsec / 1e3;
}

static void require(int status) {
    if (status != FALCON_OK) {
        fprintf(stderr, "status %d\n", status);
        exit(1);
    }
}

static void run(uint32_t logn) {
    static uint8_t signing_key[FALCON1024_SIGNING_KEY_SIZE];
    static uint8_t verifying_key[FALCON1024_VERIFYING_KEY_SIZE];
    static uint8_t signature[FALCON1024_SIGNATURE_SIZE];
    static uint64_t scratch[FALCON_KEYGEN_SCRATCH_SIZE / 8];
    static uint64_t signing_storage[FALCON_DECODED_SIGNING_KEY_SIZE / 8];
    static uint64_t verifying_storage[FALCON_DECODED_VERIFYING_KEY_SIZE / 8];
    const uint8_t seed[FALCON_SEED_SIZE] = {0};
    uint8_t randomness[FALCON_RANDOMNESS_SIZE] = {0};
    const uint8_t message[] = "message";
    size_t signing_key_len = falcon_signing_key_size(logn);
    size_t verifying_key_len = falcon_verifying_key_size(logn);
    size_t signature_len = falcon_signature_size(logn);
    require(falcon_keygen(logn, seed, signing_key, signing_key_len, verifying_key, verifying_key_len,
                          scratch, sizeof scratch));
    require(falcon_signing_key_decode(signing_storage, sizeof signing_storage, signing_key, signing_key_len));
    require(falcon_verifying_key_decode(verifying_storage, sizeof verifying_storage, verifying_key,
                                        verifying_key_len));
    double sign_best = 1e18, verify_best = 1e18;
    for (int round = 0; round < ROUNDS; round += 1) {
        double start = now();
        for (int index = 0; index < SIGN_ITERATIONS; index += 1) {
            randomness[0] = (uint8_t)index;
            randomness[1] = (uint8_t)(index >> 8);
            require(falcon_sign(signing_storage, randomness, NULL, 0, FALCON_HASH_RAW, message, 7, signature,
                                signature_len));
        }
        double sign = (now() - start) / SIGN_ITERATIONS;
        start = now();
        for (int index = 0; index < VERIFY_ITERATIONS; index += 1) {
            require(falcon_verify_decoded(verifying_storage, signature, signature_len, NULL, 0, FALCON_HASH_RAW,
                                          message, 7));
        }
        double verify = (now() - start) / VERIFY_ITERATIONS;
        sign_best = sign < sign_best ? sign : sign_best;
        verify_best = verify < verify_best ? verify : verify_best;
    }
    printf("Falcon-%-5u sign %7.2f us   verify %6.2f us\n", 1u << logn, sign_best, verify_best);
}

int main(void) {
    run(FALCON_LOGN_512);
    run(FALCON_LOGN_1024);
    return 0;
}
