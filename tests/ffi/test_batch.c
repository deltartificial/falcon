/* C tests of falcon_verify_batch: results equal one-by-one verification for any worker count. */
#include <stdio.h>
#include <string.h>

#include "fn_dsa.h"

#define KEYS_PER_DEGREE 2
#define SIGNATURES_PER_KEY 3
#define SIGNED_COUNT (2 * KEYS_PER_DEGREE * SIGNATURES_PER_KEY)
#define ITEM_COUNT 600
#define KIND_COUNT 14

typedef union {
    uint64_t alignment;
    uint8_t bytes[FALCON_DECODED_SIGNING_KEY_SIZE];
} signing_storage;

typedef union {
    uint64_t alignment;
    uint8_t bytes[FALCON_DECODED_VERIFYING_KEY_SIZE + FALCON_STORAGE_ALIGNMENT];
} verifying_storage;

typedef union {
    uint64_t alignment;
    uint8_t bytes[FALCON_KEYGEN_SCRATCH_SIZE];
} keygen_scratch;

struct signed_message {
    uint32_t logn;
    uint8_t verifying_key[FALCON1024_VERIFYING_KEY_SIZE];
    size_t verifying_key_len;
    verifying_storage decoded;
    uint8_t signature[FALCON1024_SIGNATURE_SIZE];
    uint8_t altered[FALCON1024_SIGNATURE_SIZE];
    size_t signature_len;
    uint8_t context[8];
    size_t context_len;
    uint8_t message[FALCON_EXTERNAL_MU_SIZE];
    size_t message_len;
    uint32_t hash_id;
};

static const uint32_t hash_ids[SIGNATURES_PER_KEY] = {FALCON_HASH_RAW, FALCON_HASH_SHA3_256,
                                                      FALCON_HASH_EXTERNAL_MU};

static signing_storage signing_key_storage;
static keygen_scratch scratch;
static verifying_storage blank_storage;
static struct signed_message signed_messages[SIGNED_COUNT];
static falcon_batch_item items[ITEM_COUNT];
static uint8_t expected[ITEM_COUNT];
static uint8_t results[ITEM_COUNT];
static uint8_t long_context[FALCON_CONTEXT_SIZE_MAX + 1];
static uint8_t bad_key[FALCON512_VERIFYING_KEY_SIZE];
static int failures = 0;

#define CHECK(condition) check((condition), #condition, __LINE__)

static void check(int condition, const char *text, int line) {
    if (!condition) {
        fprintf(stderr, "line %d: failed: %s\n", line, text);
        failures += 1;
    }
}

static void sign_messages(uint32_t logn, unsigned key_index, struct signed_message *out) {
    uint8_t seed[FALCON_SEED_SIZE];
    uint8_t randomness[FALCON_RANDOMNESS_SIZE];
    uint8_t signing_key[FALCON1024_SIGNING_KEY_SIZE];
    uint8_t verifying_key[FALCON1024_VERIFYING_KEY_SIZE];
    size_t signing_key_len = falcon_signing_key_size(logn);
    size_t verifying_key_len = falcon_verifying_key_size(logn);
    unsigned index;
    memset(seed, (int)(logn * 16 + key_index), sizeof seed);
    CHECK(falcon_keygen(logn, seed, signing_key, signing_key_len, verifying_key, verifying_key_len, scratch.bytes,
                        sizeof scratch.bytes) == FALCON_OK);
    CHECK(falcon_signing_key_decode(signing_key_storage.bytes, sizeof signing_key_storage.bytes, signing_key,
                                    signing_key_len) == FALCON_OK);
    for (index = 0; index < SIGNATURES_PER_KEY; index += 1) {
        struct signed_message *signed_message = &out[index];
        signed_message->logn = logn;
        memcpy(signed_message->verifying_key, verifying_key, verifying_key_len);
        signed_message->verifying_key_len = verifying_key_len;
        CHECK(falcon_verifying_key_decode(signed_message->decoded.bytes, FALCON_DECODED_VERIFYING_KEY_SIZE,
                                          verifying_key, verifying_key_len) == FALCON_OK);
        signed_message->hash_id = hash_ids[index];
        signed_message->context_len = index;
        memset(signed_message->context, 'c', sizeof signed_message->context);
        signed_message->message_len = hash_ids[index] == FALCON_HASH_RAW ? 5 + index : 32;
        if (hash_ids[index] == FALCON_HASH_EXTERNAL_MU) signed_message->message_len = FALCON_EXTERNAL_MU_SIZE;
        memset(signed_message->message, (int)(key_index * 8 + index), sizeof signed_message->message);
        signed_message->signature_len = falcon_signature_size(logn);
        memset(randomness, (int)index, sizeof randomness);
        CHECK(falcon_sign(signing_key_storage.bytes, randomness, signed_message->context,
                          signed_message->context_len, signed_message->hash_id, signed_message->message,
                          signed_message->message_len, signed_message->signature,
                          signed_message->signature_len) == FALCON_OK);
        memcpy(signed_message->altered, signed_message->signature, signed_message->signature_len);
        signed_message->altered[signed_message->signature_len / 2] ^= 0x08;
    }
    CHECK(falcon_signing_key_clear(signing_key_storage.bytes, sizeof signing_key_storage.bytes) == FALCON_OK);
}

static void setup(void) {
    unsigned key_index;
    for (key_index = 0; key_index < KEYS_PER_DEGREE; key_index += 1) {
        sign_messages(FALCON_LOGN_512, key_index, &signed_messages[key_index * SIGNATURES_PER_KEY]);
        sign_messages(FALCON_LOGN_1024, key_index,
                      &signed_messages[(KEYS_PER_DEGREE + key_index) * SIGNATURES_PER_KEY]);
    }
    memset(long_context, 'l', sizeof long_context);
    memset(bad_key, 0xFF, sizeof bad_key);
    bad_key[0] = FALCON_LOGN_512;
}

static void make_item(unsigned index, falcon_batch_item *item) {
    const struct signed_message *signed_message = &signed_messages[index % SIGNED_COUNT];
    const struct signed_message *other = &signed_messages[(index * 7 + 3) % SIGNED_COUNT];
    item->verifying_key = signed_message->verifying_key;
    item->verifying_key_len = signed_message->verifying_key_len;
    item->decoded_verifying_key = NULL;
    item->signature = signed_message->signature;
    item->signature_len = signed_message->signature_len;
    item->context = signed_message->context;
    item->context_len = signed_message->context_len;
    item->message = signed_message->message;
    item->message_len = signed_message->message_len;
    item->hash_id = signed_message->hash_id;
    switch ((index / SIGNED_COUNT + index) % KIND_COUNT) {
    case 0: break;
    case 1: item->decoded_verifying_key = signed_message->decoded.bytes; break;
    case 2: item->signature = signed_message->altered; break;
    case 3: item->decoded_verifying_key = other->decoded.bytes; break;
    case 4:
        item->verifying_key = other->verifying_key;
        item->verifying_key_len = other->verifying_key_len;
        break;
    case 5: item->context_len += 1; break;
    case 6: item->signature_len -= 1; break;
    case 7: item->verifying_key_len -= 1; break;
    case 8: item->signature = NULL; break;
    case 9: item->hash_id = 0x07; break;
    case 10: item->decoded_verifying_key = blank_storage.bytes; break;
    case 11: item->decoded_verifying_key = signed_message->decoded.bytes + 1; break;
    case 12:
        item->context = long_context;
        item->context_len = sizeof long_context;
        break;
    default:
        item->verifying_key = bad_key;
        item->verifying_key_len = sizeof bad_key;
        break;
    }
}

static int verify_one(const falcon_batch_item *item) {
    if (item->decoded_verifying_key != NULL) {
        return falcon_verify_decoded(item->decoded_verifying_key, item->signature, item->signature_len,
                                     item->context, item->context_len, item->hash_id, item->message,
                                     item->message_len);
    }
    return falcon_verify(item->verifying_key, item->verifying_key_len, item->signature, item->signature_len,
                         item->context, item->context_len, item->hash_id, item->message, item->message_len);
}

static void test_batch(void) {
    static const unsigned workers[] = {0, 1, 2, 3, 7, 12, 64, 1000};
    static const size_t counts[] = {1, 2, 9, 100, ITEM_COUNT};
    size_t accepted = 0;
    size_t worker_index;
    size_t count_index;
    unsigned index;
    for (index = 0; index < ITEM_COUNT; index += 1) {
        make_item(index, &items[index]);
        expected[index] = verify_one(&items[index]) == FALCON_OK;
        accepted += expected[index];
    }
    CHECK(accepted > ITEM_COUNT / 10 && accepted < ITEM_COUNT / 2);
    for (worker_index = 0; worker_index < sizeof workers / sizeof workers[0]; worker_index += 1) {
        for (count_index = 0; count_index < sizeof counts / sizeof counts[0]; count_index += 1) {
            size_t count = counts[count_index];
            memset(results, 0xAA, sizeof results);
            CHECK(falcon_verify_batch(items, count, results, workers[worker_index]) == FALCON_OK);
            CHECK(memcmp(results, expected, count) == 0);
            CHECK(count == ITEM_COUNT || results[count] == 0xAA);
        }
    }
}

static void test_arguments(void) {
    uint8_t result = 0xAA;
    CHECK(falcon_verify_batch(NULL, 0, NULL, 0) == FALCON_OK);
    CHECK(falcon_verify_batch(items, 0, NULL, 4) == FALCON_OK);
    CHECK(falcon_verify_batch(NULL, 1, &result, 0) == FALCON_ERROR_INVALID_ARGUMENT);
    CHECK(falcon_verify_batch(items, 1, NULL, 0) == FALCON_ERROR_INVALID_ARGUMENT);
    CHECK(result == 0xAA);
    CHECK(falcon_verify_batch(items, 1, &result, 1) == FALCON_OK);
    CHECK(result == 1);
}

int main(void) {
    setup();
    test_batch();
    test_arguments();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    return 0;
}
