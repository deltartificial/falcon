/* The C harness of docs/BENCH.md: the C ABI of zig-out/lib/libfalcon.a. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__APPLE__)
#include <mach/mach_time.h>
#elif defined(_WIN32)
#include <windows.h>
#endif

#include "falcon.h"

#define KEYGEN_BATCH 1
#define SIGN_BATCH 16
#define VERIFY_BATCH 128
#define BATCH_ITEMS 512
#define ITERATIONS_MAX 100000

static const uint8_t message[] = "message";
#define MESSAGE_LEN 7

static int iterations = 30, warmup = 3;
static unsigned threads = 0;
static uint64_t samples[ITERATIONS_MAX];
static uint64_t scratch[FALCON_KEYGEN_SCRATCH_SIZE / 8];
static uint64_t signing_storage[FALCON_DECODED_SIGNING_KEY_SIZE / 8];
static uint64_t verifying_storage[FALCON_DECODED_VERIFYING_KEY_SIZE / 8];
static uint8_t batch_signatures[BATCH_ITEMS][FALCON1024_SIGNATURE_SIZE];
static uint8_t batch_messages[BATCH_ITEMS][8];
static falcon_batch_item batch_list[BATCH_ITEMS];
static uint8_t batch_results[BATCH_ITEMS];

static void fail(const char *what) {
    fprintf(stderr, "bench-c: %s\n", what);
    exit(1);
}

static void require(int status) {
    if (status != FALCON_OK) {
        fprintf(stderr, "bench-c: status %d\n", status);
        exit(1);
    }
}

/* CLOCK_MONOTONIC counts microseconds on macOS; mach_absolute_time counts nanoseconds there. */
static uint64_t now(void) {
#if defined(__APPLE__)
    static mach_timebase_info_data_t timebase;
    if (timebase.denom == 0) mach_timebase_info(&timebase);
    return mach_absolute_time() * timebase.numer / timebase.denom;
#elif defined(_WIN32)
    LARGE_INTEGER counter, frequency;
    QueryPerformanceCounter(&counter);
    QueryPerformanceFrequency(&frequency);
    return (uint64_t)((double)counter.QuadPart * 1e9 / (double)frequency.QuadPart);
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

static uint32_t fnv1a(const uint8_t *bytes, size_t length) {
    uint32_t state = 0x811c9dc5u;
    for (size_t index = 0; index < length; index += 1) state = (state ^ bytes[index]) * 0x01000193u;
    return state;
}

static int compare(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return a < b ? -1 : a > b;
}

static void emit(const char *op, uint32_t logn, int batch, unsigned op_threads, const char *check) {
    qsort(samples, (size_t)iterations, sizeof samples[0], compare);
    double middle = iterations % 2 ? (double)samples[iterations / 2]
                                   : ((double)samples[iterations / 2 - 1] + (double)samples[iterations / 2]) / 2.0;
    double median = middle / batch, minimum = (double)samples[0] / batch;
    printf("{\"lang\":\"c\",\"op\":\"%s\",\"logn\":%u,\"iterations\":%d,\"batch\":%d,\"threads\":%u,"
           "\"median_ns\":%.1f,\"min_ns\":%.1f,\"ops_per_s\":%.1f",
           op, logn, iterations, batch, op_threads, median, minimum, 1e9 / median);
    if (check) printf(",\"check\":\"%s\"", check);
    printf("}\n");
    fflush(stdout);
}

static void run(uint32_t logn) {
    static uint8_t signing_key[FALCON1024_SIGNING_KEY_SIZE], verifying_key[FALCON1024_VERIFYING_KEY_SIZE];
    static uint8_t signature[FALCON1024_SIGNATURE_SIZE], reference[FALCON1024_SIGNATURE_SIZE];
    size_t sk_len = falcon_signing_key_size(logn), vk_len = falcon_verifying_key_size(logn);
    size_t sig_len = falcon_signature_size(logn);
    uint8_t seed[FALCON_SEED_SIZE], randomness[FALCON_RANDOMNESS_SIZE];
    for (int index = 0; index < FALCON_SEED_SIZE; index += 1) seed[index] = (uint8_t)index;
    require(falcon_keygen(logn, seed, signing_key, sk_len, verifying_key, vk_len, scratch, sizeof scratch));
    require(falcon_signing_key_decode(signing_storage, sizeof signing_storage, signing_key, sk_len));
    require(falcon_verifying_key_decode(verifying_storage, sizeof verifying_storage, verifying_key, vk_len));
    counter_bytes(randomness, sizeof randomness, 0);
    require(falcon_sign(signing_storage, randomness, NULL, 0, FALCON_HASH_RAW, message, MESSAGE_LEN, reference, sig_len));
    require(falcon_verify_decoded(verifying_storage, reference, sig_len, NULL, 0, FALCON_HASH_RAW, message, MESSAGE_LEN));
    char check[9];
    snprintf(check, sizeof check, "%08x", fnv1a(reference, sig_len));

    uint64_t counter = 0;
    for (int sample = 0; sample < warmup + iterations; sample += 1) {
        uint64_t start = now();
        for (int op = 0; op < KEYGEN_BATCH; op += 1) {
            counter_bytes(seed, sizeof seed, counter++);
            require(falcon_keygen(logn, seed, signing_key, sk_len, verifying_key, vk_len, scratch, sizeof scratch));
        }
        uint64_t elapsed = now() - start;
        if (sample >= warmup) samples[sample - warmup] = elapsed;
    }
    emit("keygen", logn, KEYGEN_BATCH, 1, NULL);

    counter = 0;
    for (int sample = 0; sample < warmup + iterations; sample += 1) {
        uint64_t start = now();
        for (int op = 0; op < SIGN_BATCH; op += 1) {
            counter_bytes(randomness, sizeof randomness, counter++);
            require(falcon_sign(signing_storage, randomness, NULL, 0, FALCON_HASH_RAW, message, MESSAGE_LEN, signature,
                                sig_len));
        }
        uint64_t elapsed = now() - start;
        require(falcon_verify_decoded(verifying_storage, signature, sig_len, NULL, 0, FALCON_HASH_RAW, message,
                                      MESSAGE_LEN));
        if (sample >= warmup) samples[sample - warmup] = elapsed;
    }
    emit("sign", logn, SIGN_BATCH, 1, check);

    for (int sample = 0; sample < warmup + iterations; sample += 1) {
        uint64_t start = now();
        for (int op = 0; op < VERIFY_BATCH; op += 1) {
            require(falcon_verify_decoded(verifying_storage, reference, sig_len, NULL, 0, FALCON_HASH_RAW, message,
                                          MESSAGE_LEN));
        }
        uint64_t elapsed = now() - start;
        if (sample >= warmup) samples[sample - warmup] = elapsed;
    }
    emit("verify", logn, VERIFY_BATCH, 1, NULL);

    for (int index = 0; index < BATCH_ITEMS; index += 1) {
        counter_bytes(batch_messages[index], 8, (uint64_t)index);
        counter_bytes(randomness, sizeof randomness, (uint64_t)index);
        require(falcon_sign(signing_storage, randomness, NULL, 0, FALCON_HASH_RAW, batch_messages[index], 8,
                            batch_signatures[index], sig_len));
        falcon_batch_item item = {0};
        item.decoded_verifying_key = verifying_storage;
        item.signature = batch_signatures[index];
        item.signature_len = sig_len;
        item.message = batch_messages[index];
        item.message_len = 8;
        item.hash_id = FALCON_HASH_RAW;
        batch_list[index] = item;
    }
    for (int sample = 0; sample < warmup + iterations; sample += 1) {
        memset(batch_results, 0, sizeof batch_results);
        uint64_t start = now();
        require(falcon_verify_batch(batch_list, BATCH_ITEMS, batch_results, threads));
        uint64_t elapsed = now() - start;
        for (int index = 0; index < BATCH_ITEMS; index += 1) {
            if (batch_results[index] != 1) fail("a batch item failed");
        }
        if (sample >= warmup) samples[sample - warmup] = elapsed;
    }
    emit("batch-verify", logn, BATCH_ITEMS, threads, NULL);
}

int main(int argc, char **argv) {
    uint32_t logns[2] = {FALCON_LOGN_512, FALCON_LOGN_1024};
    int logn_count = 2;
    for (int index = 1; index < argc; index += 2) {
        if (index + 1 >= argc) fail("missing argument value");
        const char *name = argv[index], *value = argv[index + 1];
        if (strcmp(name, "--params") == 0) {
            if (strcmp(value, "512") == 0) {
                logn_count = 1;
            } else if (strcmp(value, "1024") == 0) {
                logns[0] = FALCON_LOGN_1024;
                logn_count = 1;
            } else if (strcmp(value, "all") != 0) {
                fail("--params is 512, 1024 or all");
            }
        } else if (strcmp(name, "--iterations") == 0) {
            iterations = atoi(value);
        } else if (strcmp(name, "--warmup") == 0) {
            warmup = atoi(value);
        } else if (strcmp(name, "--threads") == 0) {
            threads = (unsigned)atoi(value);
        } else {
            fail("unknown argument");
        }
    }
    if (iterations < 1 || iterations > ITERATIONS_MAX || warmup < 0) fail("bad --iterations or --warmup");
    for (int index = 0; index < logn_count; index += 1) run(logns[index]);
    return 0;
}
