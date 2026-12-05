/* Shared part of the C drivers of docs/COMPARE.md: arguments, clock, samples and JSON lines.
 *
 * A driver fills a struct driver and calls compare_main. Each operation is one call of the
 * library under test; the driver keeps whatever state the library's API lets an application
 * keep between calls (decoded or expanded keys), and nothing else. */
#ifndef COMPARE_COMMON_H
#define COMPARE_COMMON_H

#define _POSIX_C_SOURCE 200809L
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__APPLE__)
#include <mach/mach_time.h>
#endif

#define KEYGEN_BATCH 1
#define SIGN_BATCH 16
#define VERIFY_BATCH 128
#define ITERATIONS_MAX 100000
#define SIGNATURE_SIZE_MAX 2048
#define MESSAGE_LEN 7

static const uint8_t message[] = "message";

struct driver {
    const char *name;
    /* Key pair from the seed `LE64(counter)` padded to 32 bytes; the key pair of every other
     * operation comes from seed_bytes 00 01 ... 1f (setup). */
    void (*keygen)(uint32_t logn, uint64_t counter);
    void (*setup)(uint32_t logn, const uint8_t seed_bytes[32]);
    /* Signs `message` with the randomness `LE64(counter)` padded to 40 bytes. */
    void (*sign)(uint32_t logn, uint64_t counter, uint8_t *signature, size_t *signature_len);
    /* 1 when the signature verifies. */
    int (*verify)(uint32_t logn, const uint8_t *signature, size_t signature_len);
};

static int iterations = 30, warmup = 3;
static uint64_t samples[ITERATIONS_MAX];

static void fail(const char *what) {
    fprintf(stderr, "compare: %s\n", what);
    exit(1);
}

static uint64_t now(void) {
#if defined(__APPLE__)
    static mach_timebase_info_data_t timebase;
    if (timebase.denom == 0) mach_timebase_info(&timebase);
    return mach_absolute_time() * timebase.numer / timebase.denom;
#else
    struct timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    return (uint64_t)time.tv_sec * 1000000000u + (uint64_t)time.tv_nsec;
#endif
}

static void counter_bytes(uint8_t *bytes, size_t size, uint64_t counter) {
    memset(bytes, 0, size);
    for (int index = 0; index < 8; index += 1) bytes[index] = (uint8_t)(counter >> (8 * index));
}

/* A fixed byte stream for libraries that draw their randomness from a callback: splitmix64 from
 * a seed. Cheap on purpose, so that it adds next to nothing to the time of the library. */
static uint64_t stream_state;

static inline void stream_seed(const uint8_t *seed, size_t seed_len) {
    stream_state = 0x6a09e667f3bcc909u;
    for (size_t index = 0; index < seed_len; index += 1) stream_state = (stream_state ^ seed[index]) * 0x100000001b3u;
}

static inline void stream_fill(uint8_t *output, size_t length) {
    for (size_t index = 0; index < length; index += 1) {
        if (index % 8 == 0) stream_state += 0x9e3779b97f4a7c15u;
        uint64_t mixed = stream_state;
        mixed = (mixed ^ (mixed >> 30)) * 0xbf58476d1ce4e5b9u;
        mixed = (mixed ^ (mixed >> 27)) * 0x94d049bb133111ebu;
        mixed ^= mixed >> 31;
        output[index] = (uint8_t)(mixed >> (8 * (index % 8)));
    }
}

static uint32_t fnv1a(const uint8_t *bytes, size_t length) {
    uint32_t state = 0x811c9dc5u;
    for (size_t index = 0; index < length; index += 1) state = (state ^ bytes[index]) * 0x01000193u;
    return state;
}

static int compare_samples(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return a < b ? -1 : a > b;
}

static void emit(const char *name, const char *op, uint32_t logn, int batch, const char *check) {
    qsort(samples, (size_t)iterations, sizeof samples[0], compare_samples);
    double middle = iterations % 2 ? (double)samples[iterations / 2]
                                   : ((double)samples[iterations / 2 - 1] + (double)samples[iterations / 2]) / 2.0;
    double median = middle / batch, minimum = (double)samples[0] / batch;
    printf("{\"lang\":\"%s\",\"op\":\"%s\",\"logn\":%u,\"iterations\":%d,\"batch\":%d,\"threads\":1,"
           "\"median_ns\":%.1f,\"min_ns\":%.1f,\"ops_per_s\":%.1f",
           name, op, logn, iterations, batch, median, minimum, 1e9 / median);
    if (check) printf(",\"check\":\"%s\"", check);
    printf("}\n");
    fflush(stdout);
}

static void run(const struct driver *driver, uint32_t logn) {
    static uint8_t signature[SIGNATURE_SIZE_MAX], reference[SIGNATURE_SIZE_MAX];
    size_t signature_len = 0, reference_len = 0;
    uint8_t seed[32];
    for (int index = 0; index < 32; index += 1) seed[index] = (uint8_t)index;
    driver->setup(logn, seed);
    driver->sign(logn, 0, reference, &reference_len);
    if (!driver->verify(logn, reference, reference_len)) fail("the reference signature does not verify");
    char check[9];
    snprintf(check, sizeof check, "%08x", fnv1a(reference, reference_len));

    uint64_t counter = 0;
    for (int sample = 0; sample < warmup + iterations; sample += 1) {
        uint64_t start = now();
        for (int op = 0; op < KEYGEN_BATCH; op += 1) driver->keygen(logn, counter++);
        uint64_t elapsed = now() - start;
        if (sample >= warmup) samples[sample - warmup] = elapsed;
    }
    emit(driver->name, "keygen", logn, KEYGEN_BATCH, NULL);
    driver->setup(logn, seed);

    counter = 0;
    for (int sample = 0; sample < warmup + iterations; sample += 1) {
        uint64_t start = now();
        for (int op = 0; op < SIGN_BATCH; op += 1) driver->sign(logn, counter++, signature, &signature_len);
        uint64_t elapsed = now() - start;
        if (!driver->verify(logn, signature, signature_len)) fail("a signature does not verify");
        if (sample >= warmup) samples[sample - warmup] = elapsed;
    }
    emit(driver->name, "sign", logn, SIGN_BATCH, check);

    for (int sample = 0; sample < warmup + iterations; sample += 1) {
        int valid = 1;
        uint64_t start = now();
        for (int op = 0; op < VERIFY_BATCH; op += 1) valid &= driver->verify(logn, reference, reference_len);
        uint64_t elapsed = now() - start;
        if (!valid) fail("a verification failed");
        if (sample >= warmup) samples[sample - warmup] = elapsed;
    }
    emit(driver->name, "verify", logn, VERIFY_BATCH, NULL);
}

static int compare_main(const struct driver *driver, int argc, char **argv) {
    uint32_t logns[2] = {9, 10};
    int logn_count = 2;
    for (int index = 1; index < argc; index += 2) {
        if (index + 1 >= argc) fail("missing argument value");
        const char *name = argv[index], *value = argv[index + 1];
        if (strcmp(name, "--params") == 0) {
            if (strcmp(value, "512") == 0) {
                logn_count = 1;
            } else if (strcmp(value, "1024") == 0) {
                logns[0] = 10;
                logn_count = 1;
            } else if (strcmp(value, "all") != 0) {
                fail("--params is 512, 1024 or all");
            }
        } else if (strcmp(name, "--iterations") == 0) {
            iterations = atoi(value);
        } else if (strcmp(name, "--warmup") == 0) {
            warmup = atoi(value);
        } else if (strcmp(name, "--threads") != 0) {
            fail("unknown argument");
        }
    }
    if (iterations < 1 || iterations > ITERATIONS_MAX || warmup < 0) fail("bad --iterations or --warmup");
    for (int index = 0; index < logn_count; index += 1) run(driver, logns[index]);
    return 0;
}

#endif
