/* C tests of the falcon ABI: known answers from vectors/, round trips, rejected inputs. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "falcon.h"

#define SIGNING_KEY_MAX FALCON1024_SIGNING_KEY_SIZE
#define VERIFYING_KEY_MAX FALCON1024_VERIFYING_KEY_SIZE
#define SIGNATURE_MAX FALCON1024_SIGNATURE_SIZE
#define VECTOR_FILE_MAX 131072

typedef union {
    uint64_t alignment;
    uint8_t bytes[FALCON_DECODED_SIGNING_KEY_SIZE + FALCON_STORAGE_ALIGNMENT];
} signing_storage;

typedef union {
    uint64_t alignment;
    uint8_t bytes[FALCON_DECODED_VERIFYING_KEY_SIZE + FALCON_STORAGE_ALIGNMENT];
} verifying_storage;

typedef union {
    uint64_t alignment;
    uint8_t bytes[FALCON_KEYGEN_SCRATCH_SIZE + FALCON_STORAGE_ALIGNMENT];
} keygen_scratch;

static signing_storage signing_key_storage;
static verifying_storage verifying_key_storage;
static keygen_scratch scratch;
static char keygen_vectors[VECTOR_FILE_MAX];
static char verify_vectors[VECTOR_FILE_MAX];
static int failures = 0;

#define CHECK(condition) check((condition), #condition, __LINE__)
#define CHECK_STATUS(expected, call) check_status((expected), (call), #call, __LINE__)

static void check(int condition, const char *text, int line) {
    if (!condition) {
        fprintf(stderr, "line %d: failed: %s\n", line, text);
        failures += 1;
    }
}

static void check_status(int expected, int actual, const char *text, int line) {
    if (expected != actual) {
        fprintf(stderr, "line %d: expected %d, got %d: %s\n", line, expected, actual, text);
        failures += 1;
    }
}

/* SHAKE256(logn || index as u32 little-endian): 32 bytes of seed, then 40 of randomness. */
struct known_answer {
    uint32_t logn;
    uint32_t index;
    const char *seed;
    const char *randomness;
};

static const struct known_answer known_answers[] = {
    {9, 0, "ba6629737ffef577ecf257c874316e1a07677f35994cf0918c1a827247ac5ecd",
     "39d5f58db10116ec91d36b2860321b9b29b1aba12520e92e2ff09e20475986ab2dc63918bff4f749"},
    {9, 1, "cb9f8434389b4ad778b56e85eb9b9547027eaa2bb22db777a6a91593ab68ff67",
     "c4d17b19b96443024d258070ee3d2d7a29cd4a73cc7841f7adbee9fd75b803e6140c77d166216b57"},
    {10, 0, "8a713d8f2af954193f65a5624843ae205a2911b8ffd372e3f600480496532b25",
     "660af134d7dc79dfb26947be77268e8918f18ae9ef4ae2c0693a5da31f41cdb676e57b99dfcb99b4"},
    {10, 1, "4cabe58dd35951a308220ee9fb38b23515ed491fdcedb5249548802b32ac0848",
     "c24bb157a341f9350898a3c22597358f31303024970ac2ec64cd0166653874efe074b366fe0007d2"},
};

/* SHA3-256("message"). */
static const char message_sha3_256[] =
    "7f4a23d90de90d100754f82d6c14073b7fb466f76fd1f61b187b9f39c3ffd895";

static int hex_value(char digit) {
    if (digit >= '0' && digit <= '9') return digit - '0';
    if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
    return -1;
}

/* Decode exactly `length` bytes from `text`; returns 0 unless the field has exactly that length. */
static int hex_decode(const char *text, size_t text_len, uint8_t *out, size_t length) {
    size_t index;
    if (text_len != 2 * length) return 0;
    for (index = 0; index < length; index += 1) {
        int high = hex_value(text[2 * index]);
        int low = hex_value(text[2 * index + 1]);
        if (high < 0 || low < 0) return 0;
        out[index] = (uint8_t)(high * 16 + low);
    }
    return 1;
}

static void read_file(const char *path, char *out) {
    FILE *file = fopen(path, "rb");
    size_t length;
    if (file == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        exit(1);
    }
    length = fread(out, 1, VECTOR_FILE_MAX - 1, file);
    out[length] = '\0';
    fclose(file);
    if (length == VECTOR_FILE_MAX - 1) {
        fprintf(stderr, "%s is too large\n", path);
        exit(1);
    }
}

/* The line `logn index first second` of a vector file, with the two hex fields located. */
struct vector_line {
    const char *first;
    size_t first_len;
    const char *second;
    size_t second_len;
};

static int find_line(const char *text, uint32_t logn, uint32_t index, struct vector_line *line) {
    const char *cursor = text;
    while (*cursor != '\0') {
        unsigned long line_logn;
        unsigned long line_index;
        char *end;
        line_logn = strtoul(cursor, &end, 10);
        line_index = strtoul(end, &end, 10);
        line->first = end + 1;
        line->first_len = strcspn(line->first, " ");
        line->second = line->first + line->first_len + 1;
        line->second_len = strcspn(line->second, "\n");
        if (line_logn == logn && line_index == index) return 1;
        cursor = line->second + line->second_len;
        if (*cursor == '\n') cursor += 1;
    }
    return 0;
}

static void test_sizes(void) {
    CHECK(falcon_signing_key_size(FALCON_LOGN_512) == FALCON512_SIGNING_KEY_SIZE);
    CHECK(falcon_verifying_key_size(FALCON_LOGN_512) == FALCON512_VERIFYING_KEY_SIZE);
    CHECK(falcon_signature_size(FALCON_LOGN_512) == FALCON512_SIGNATURE_SIZE);
    CHECK(falcon_signing_key_size(FALCON_LOGN_1024) == FALCON1024_SIGNING_KEY_SIZE);
    CHECK(falcon_verifying_key_size(FALCON_LOGN_1024) == FALCON1024_VERIFYING_KEY_SIZE);
    CHECK(falcon_signature_size(FALCON_LOGN_1024) == FALCON1024_SIGNATURE_SIZE);
    CHECK(falcon_signing_key_size(8) == 0);
    CHECK(falcon_verifying_key_size(11) == 0);
    CHECK(falcon_signature_size(0) == 0);
}

static void test_known_answer(const struct known_answer *answer) {
    uint8_t seed[FALCON_SEED_SIZE];
    uint8_t randomness[FALCON_RANDOMNESS_SIZE];
    uint8_t digest[32];
    uint8_t expected_signing_key[SIGNING_KEY_MAX];
    uint8_t expected_verifying_key[VERIFYING_KEY_MAX];
    uint8_t expected_signature[SIGNATURE_MAX];
    uint8_t signing_key[SIGNING_KEY_MAX];
    uint8_t verifying_key[VERIFYING_KEY_MAX];
    uint8_t signature[SIGNATURE_MAX];
    struct vector_line keygen_line;
    struct vector_line verify_line;
    size_t signing_key_len = falcon_signing_key_size(answer->logn);
    size_t verifying_key_len = falcon_verifying_key_size(answer->logn);
    size_t signature_len = falcon_signature_size(answer->logn);
    uint32_t hash_id = answer->index % 2 == 0 ? FALCON_HASH_RAW : FALCON_HASH_SHA3_256;
    const uint8_t *message = answer->index % 2 == 0 ? (const uint8_t *)"message" : digest;
    size_t message_len = answer->index % 2 == 0 ? 7 : sizeof digest;

    CHECK(hex_decode(answer->seed, strlen(answer->seed), seed, sizeof seed));
    CHECK(hex_decode(answer->randomness, strlen(answer->randomness), randomness, sizeof randomness));
    CHECK(hex_decode(message_sha3_256, strlen(message_sha3_256), digest, sizeof digest));
    CHECK(find_line(keygen_vectors, answer->logn, answer->index, &keygen_line));
    CHECK(find_line(verify_vectors, answer->logn, answer->index, &verify_line));
    CHECK(hex_decode(keygen_line.first, keygen_line.first_len, expected_signing_key, signing_key_len));
    CHECK(hex_decode(keygen_line.second, keygen_line.second_len, expected_verifying_key, verifying_key_len));
    CHECK(hex_decode(verify_line.second, verify_line.second_len, expected_signature, signature_len));

    CHECK_STATUS(FALCON_OK, falcon_keygen(answer->logn, seed, signing_key, signing_key_len, verifying_key,
                                          verifying_key_len, scratch.bytes, FALCON_KEYGEN_SCRATCH_SIZE));
    CHECK(memcmp(signing_key, expected_signing_key, signing_key_len) == 0);
    CHECK(memcmp(verifying_key, expected_verifying_key, verifying_key_len) == 0);
    CHECK_STATUS(FALCON_OK, falcon_signing_key_decode(signing_key_storage.bytes, FALCON_DECODED_SIGNING_KEY_SIZE,
                                                      signing_key, signing_key_len));
    CHECK_STATUS(FALCON_OK, falcon_sign(signing_key_storage.bytes, randomness, (const uint8_t *)"domain", 6, hash_id,
                                        message, message_len, signature, signature_len));
    CHECK(memcmp(signature, expected_signature, signature_len) == 0);
    CHECK_STATUS(FALCON_OK, falcon_verify(verifying_key, verifying_key_len, expected_signature, signature_len,
                                          (const uint8_t *)"domain", 6, hash_id, message, message_len));
    CHECK_STATUS(FALCON_ERROR_INVALID_SIGNATURE,
                 falcon_verify(verifying_key, verifying_key_len, expected_signature, signature_len,
                               (const uint8_t *)"domains", 7, hash_id, message, message_len));
}

static const uint32_t hash_ids[] = {
    FALCON_HASH_RAW,        FALCON_HASH_SHA256,     FALCON_HASH_SHA384,   FALCON_HASH_SHA512,
    FALCON_HASH_SHA512_256, FALCON_HASH_SHA3_256,   FALCON_HASH_SHA3_384, FALCON_HASH_SHA3_512,
    FALCON_HASH_SHAKE128,   FALCON_HASH_SHAKE256,   FALCON_HASH_EXTERNAL_MU,
};

static void test_round_trip(uint32_t logn) {
    uint8_t seed[FALCON_SEED_SIZE];
    uint8_t randomness[FALCON_RANDOMNESS_SIZE];
    uint8_t message[FALCON_EXTERNAL_MU_SIZE];
    uint8_t signing_key[SIGNING_KEY_MAX];
    uint8_t verifying_key[VERIFYING_KEY_MAX];
    uint8_t derived_verifying_key[VERIFYING_KEY_MAX];
    uint8_t signature[SIGNATURE_MAX];
    size_t signing_key_len = falcon_signing_key_size(logn);
    size_t verifying_key_len = falcon_verifying_key_size(logn);
    size_t signature_len = falcon_signature_size(logn);
    size_t index;

    memset(seed, (int)logn, sizeof seed);
    memset(randomness, 0x5A, sizeof randomness);
    memset(message, 0x33, sizeof message);
    CHECK_STATUS(FALCON_OK, falcon_keygen(logn, seed, signing_key, signing_key_len, verifying_key,
                                          verifying_key_len, scratch.bytes, sizeof scratch.bytes));
    CHECK_STATUS(FALCON_OK, falcon_signing_key_decode(signing_key_storage.bytes, sizeof signing_key_storage.bytes,
                                                      signing_key, signing_key_len));
    CHECK_STATUS(FALCON_OK, falcon_signing_key_to_verifying_key(signing_key_storage.bytes, derived_verifying_key,
                                                                verifying_key_len));
    CHECK(memcmp(verifying_key, derived_verifying_key, verifying_key_len) == 0);
    CHECK_STATUS(FALCON_OK, falcon_verifying_key_decode(verifying_key_storage.bytes,
                                                        sizeof verifying_key_storage.bytes, verifying_key,
                                                        verifying_key_len));
    for (index = 0; index < sizeof hash_ids / sizeof hash_ids[0]; index += 1) {
        uint32_t hash_id = hash_ids[index];
        CHECK_STATUS(FALCON_OK, falcon_sign(signing_key_storage.bytes, randomness, NULL, 0, hash_id, message,
                                            sizeof message, signature, signature_len));
        CHECK_STATUS(FALCON_OK, falcon_verify(verifying_key, verifying_key_len, signature, signature_len, NULL, 0,
                                              hash_id, message, sizeof message));
        CHECK_STATUS(FALCON_OK, falcon_verify_decoded(verifying_key_storage.bytes, signature, signature_len, NULL,
                                                      0, hash_id, message, sizeof message));
    }
    CHECK_STATUS(FALCON_OK, falcon_sign(signing_key_storage.bytes, randomness, NULL, 0, FALCON_HASH_RAW, NULL, 0,
                                        signature, signature_len));
    CHECK_STATUS(FALCON_OK, falcon_verify_decoded(verifying_key_storage.bytes, signature, signature_len, NULL, 0,
                                                  FALCON_HASH_RAW, NULL, 0));
    CHECK_STATUS(FALCON_OK, falcon_signing_key_clear(signing_key_storage.bytes, sizeof signing_key_storage.bytes));
    CHECK_STATUS(FALCON_ERROR_NOT_DECODED, falcon_sign(signing_key_storage.bytes, randomness, NULL, 0,
                                                       FALCON_HASH_RAW, NULL, 0, signature, signature_len));
}

/* Rejected inputs, with a Falcon-512 key pair. */
struct fixture {
    uint8_t seed[FALCON_SEED_SIZE];
    uint8_t randomness[FALCON_RANDOMNESS_SIZE];
    uint8_t context[FALCON_CONTEXT_SIZE_MAX + 1];
    uint8_t signing_key[FALCON512_SIGNING_KEY_SIZE];
    uint8_t verifying_key[FALCON512_VERIFYING_KEY_SIZE];
    uint8_t signature[FALCON512_SIGNATURE_SIZE];
};

static struct fixture fixture;

static void setup_fixture(void) {
    memset(&fixture, 0x11, sizeof fixture);
    CHECK_STATUS(FALCON_OK, falcon_keygen(FALCON_LOGN_512, fixture.seed, fixture.signing_key,
                                          sizeof fixture.signing_key, fixture.verifying_key,
                                          sizeof fixture.verifying_key, scratch.bytes, sizeof scratch.bytes));
    CHECK_STATUS(FALCON_OK, falcon_signing_key_decode(signing_key_storage.bytes, sizeof signing_key_storage.bytes,
                                                      fixture.signing_key, sizeof fixture.signing_key));
    CHECK_STATUS(FALCON_OK, falcon_verifying_key_decode(verifying_key_storage.bytes,
                                                        sizeof verifying_key_storage.bytes, fixture.verifying_key,
                                                        sizeof fixture.verifying_key));
    CHECK_STATUS(FALCON_OK, falcon_sign(signing_key_storage.bytes, fixture.randomness, fixture.context, 4,
                                        FALCON_HASH_RAW, (const uint8_t *)"message", 7, fixture.signature,
                                        sizeof fixture.signature));
}

static int verify_fixture(const uint8_t *signature, size_t signature_len, size_t context_len, const char *message) {
    return falcon_verify(fixture.verifying_key, sizeof fixture.verifying_key, signature, signature_len,
                         fixture.context, context_len, FALCON_HASH_RAW, (const uint8_t *)message, strlen(message));
}

static void test_rejected_keygen(void) {
    uint8_t *sk = fixture.signing_key;
    uint8_t *vk = fixture.verifying_key;
    size_t sk_len = sizeof fixture.signing_key;
    size_t vk_len = sizeof fixture.verifying_key;
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_keygen(8, fixture.seed, sk, sk_len, vk, vk_len, scratch.bytes, sizeof scratch.bytes));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_keygen(FALCON_LOGN_512, NULL, sk, sk_len, vk, vk_len, scratch.bytes, sizeof scratch.bytes));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT, falcon_keygen(FALCON_LOGN_512, fixture.seed, NULL, sk_len, vk, vk_len,
                                                              scratch.bytes, sizeof scratch.bytes));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_keygen(FALCON_LOGN_512, fixture.seed, sk, sk_len, vk, vk_len, NULL, sizeof scratch.bytes));
    CHECK_STATUS(FALCON_ERROR_BUFFER_LENGTH, falcon_keygen(FALCON_LOGN_512, fixture.seed, sk, sk_len - 1, vk, vk_len,
                                                           scratch.bytes, sizeof scratch.bytes));
    CHECK_STATUS(FALCON_ERROR_BUFFER_LENGTH, falcon_keygen(FALCON_LOGN_512, fixture.seed, sk, sk_len, vk, vk_len + 1,
                                                           scratch.bytes, sizeof scratch.bytes));
    CHECK_STATUS(FALCON_ERROR_BUFFER_LENGTH, falcon_keygen(FALCON_LOGN_512, fixture.seed, sk, sk_len, vk, vk_len,
                                                           scratch.bytes, FALCON_KEYGEN_SCRATCH_SIZE - 1));
    CHECK_STATUS(FALCON_ERROR_ALIGNMENT, falcon_keygen(FALCON_LOGN_512, fixture.seed, sk, sk_len, vk, vk_len,
                                                       scratch.bytes + 1, FALCON_KEYGEN_SCRATCH_SIZE));
}

static void test_rejected_signing_key(void) {
    static uint8_t blank[FALCON_DECODED_SIGNING_KEY_SIZE + FALCON_STORAGE_ALIGNMENT];
    uint8_t *storage = signing_key_storage.bytes;
    uint8_t corrupted[FALCON512_SIGNING_KEY_SIZE];
    uint8_t verifying_key[FALCON512_VERIFYING_KEY_SIZE];
    size_t sk_len = sizeof fixture.signing_key;
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_signing_key_decode(NULL, FALCON_DECODED_SIGNING_KEY_SIZE, fixture.signing_key, sk_len));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_signing_key_decode(storage, FALCON_DECODED_SIGNING_KEY_SIZE, NULL, sk_len));
    CHECK_STATUS(FALCON_ERROR_BUFFER_LENGTH,
                 falcon_signing_key_decode(storage, FALCON_DECODED_SIGNING_KEY_SIZE - 1, fixture.signing_key, sk_len));
    CHECK_STATUS(FALCON_ERROR_ALIGNMENT,
                 falcon_signing_key_decode(storage + 4, FALCON_DECODED_SIGNING_KEY_SIZE, fixture.signing_key, sk_len));
    CHECK_STATUS(FALCON_ERROR_INVALID_SIGNING_KEY,
                 falcon_signing_key_decode(storage, FALCON_DECODED_SIGNING_KEY_SIZE, fixture.signing_key, sk_len - 1));
    memcpy(corrupted, fixture.signing_key, sk_len);
    corrupted[sk_len - 1] ^= 1;
    CHECK_STATUS(FALCON_ERROR_INVALID_SIGNING_KEY,
                 falcon_signing_key_decode(storage, FALCON_DECODED_SIGNING_KEY_SIZE, corrupted, sk_len));
    CHECK(memcmp(storage, blank, FALCON_DECODED_SIGNING_KEY_SIZE) == 0);
    CHECK_STATUS(FALCON_ERROR_NOT_DECODED,
                 falcon_signing_key_to_verifying_key(storage, verifying_key, sizeof verifying_key));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT, falcon_signing_key_clear(NULL, FALCON_DECODED_SIGNING_KEY_SIZE));
    CHECK_STATUS(FALCON_ERROR_ALIGNMENT, falcon_signing_key_clear(storage + 1, FALCON_DECODED_SIGNING_KEY_SIZE));
    CHECK_STATUS(FALCON_ERROR_BUFFER_LENGTH, falcon_signing_key_clear(storage, 8));
}

static void test_rejected_sign(void) {
    uint8_t *storage = signing_key_storage.bytes;
    uint8_t signature[FALCON512_SIGNATURE_SIZE];
    uint8_t verifying_key[FALCON512_VERIFYING_KEY_SIZE];
    const uint8_t *message = (const uint8_t *)"message";
    size_t length = sizeof signature;
    CHECK_STATUS(FALCON_OK, falcon_signing_key_decode(storage, FALCON_DECODED_SIGNING_KEY_SIZE, fixture.signing_key,
                                                      sizeof fixture.signing_key));
    CHECK_STATUS(FALCON_ERROR_BUFFER_LENGTH,
                 falcon_signing_key_to_verifying_key(storage, verifying_key, sizeof verifying_key - 1));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT, falcon_signing_key_to_verifying_key(storage, NULL, 1));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_sign(NULL, fixture.randomness, NULL, 0, FALCON_HASH_RAW, message, 7, signature, length));
    CHECK_STATUS(FALCON_ERROR_ALIGNMENT,
                 falcon_sign(storage + 2, fixture.randomness, NULL, 0, FALCON_HASH_RAW, message, 7, signature, length));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_sign(storage, fixture.randomness, NULL, 0, FALCON_HASH_RAW, message, 7, NULL, length));
    CHECK_STATUS(FALCON_ERROR_BUFFER_LENGTH,
                 falcon_sign(storage, fixture.randomness, NULL, 0, FALCON_HASH_RAW, message, 7, signature, length + 1));
    memset(signature, 0xAA, length);
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_sign(storage, NULL, NULL, 0, FALCON_HASH_RAW, message, 7, signature, length));
    CHECK(signature[0] == 0 && signature[length - 1] == 0);
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_sign(storage, fixture.randomness, NULL, 1, FALCON_HASH_RAW, message, 7, signature, length));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_sign(storage, fixture.randomness, NULL, 0, FALCON_HASH_RAW, NULL, 7, signature, length));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_sign(storage, fixture.randomness, NULL, 0, 0x07, message, 7, signature, length));
    memset(signature, 0xAA, length);
    CHECK_STATUS(FALCON_ERROR_CONTEXT_TOO_LONG,
                 falcon_sign(storage, fixture.randomness, fixture.context, FALCON_CONTEXT_SIZE_MAX + 1,
                             FALCON_HASH_RAW, message, 7, signature, length));
    CHECK(signature[0] == 0 && signature[length / 2] == 0 && signature[length - 1] == 0);
    CHECK_STATUS(FALCON_ERROR_INVALID_MESSAGE, falcon_sign(storage, fixture.randomness, NULL, 0,
                                                           FALCON_HASH_EXTERNAL_MU, message, 7, signature, length));
    CHECK_STATUS(FALCON_OK, falcon_sign(storage, fixture.randomness, fixture.context, FALCON_CONTEXT_SIZE_MAX,
                                        FALCON_HASH_RAW, message, 7, signature, length));
    CHECK_STATUS(FALCON_OK, verify_fixture(signature, length, FALCON_CONTEXT_SIZE_MAX, "message"));
}

static void test_rejected_verify(void) {
    uint8_t altered[FALCON512_SIGNATURE_SIZE];
    uint8_t key[FALCON512_VERIFYING_KEY_SIZE];
    static verifying_storage blank;
    const uint8_t *signature = fixture.signature;
    size_t length = sizeof fixture.signature;
    size_t key_len = sizeof fixture.verifying_key;
    const uint8_t *message = (const uint8_t *)"message";
    CHECK_STATUS(FALCON_OK, verify_fixture(signature, length, 4, "message"));
    CHECK_STATUS(FALCON_ERROR_INVALID_SIGNATURE, verify_fixture(signature, length, 3, "message"));
    CHECK_STATUS(FALCON_ERROR_INVALID_SIGNATURE, verify_fixture(signature, length, 4, "massage"));
    CHECK_STATUS(FALCON_ERROR_INVALID_SIGNATURE, verify_fixture(signature, length - 1, 4, "message"));
    CHECK_STATUS(FALCON_ERROR_INVALID_SIGNATURE, verify_fixture(signature, 0, 4, "message"));
    CHECK_STATUS(FALCON_ERROR_CONTEXT_TOO_LONG, verify_fixture(signature, length, FALCON_CONTEXT_SIZE_MAX + 1, "m"));
    memcpy(altered, signature, length);
    altered[length / 2] ^= 0x40;
    CHECK_STATUS(FALCON_ERROR_INVALID_SIGNATURE, verify_fixture(altered, length, 4, "message"));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_verify(NULL, key_len, signature, length, NULL, 0, FALCON_HASH_RAW, message, 7));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT, falcon_verify(fixture.verifying_key, key_len, NULL, length, NULL, 0,
                                                              FALCON_HASH_RAW, message, 7));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT, falcon_verify(fixture.verifying_key, key_len, signature, length,
                                                              NULL, 0, 0xFF, message, 7));
    CHECK_STATUS(FALCON_ERROR_INVALID_MESSAGE, falcon_verify(fixture.verifying_key, key_len, signature, length, NULL,
                                                             0, FALCON_HASH_EXTERNAL_MU, message, 7));
    CHECK_STATUS(FALCON_ERROR_INVALID_VERIFYING_KEY, falcon_verify(fixture.verifying_key, key_len - 1, signature,
                                                                   length, NULL, 0, FALCON_HASH_RAW, message, 7));
    memcpy(key, fixture.verifying_key, key_len);
    key[0] = 0x08;
    CHECK_STATUS(FALCON_ERROR_INVALID_VERIFYING_KEY,
                 falcon_verify(key, key_len, signature, length, NULL, 0, FALCON_HASH_RAW, message, 7));
    memset(key + 1, 0xFF, key_len - 1);
    key[0] = FALCON_LOGN_512;
    CHECK_STATUS(FALCON_ERROR_INVALID_VERIFYING_KEY,
                 falcon_verify(key, key_len, signature, length, NULL, 0, FALCON_HASH_RAW, message, 7));
    CHECK_STATUS(FALCON_ERROR_INVALID_VERIFYING_KEY,
                 falcon_verifying_key_decode(verifying_key_storage.bytes, FALCON_DECODED_VERIFYING_KEY_SIZE, key,
                                             key_len));
    CHECK_STATUS(FALCON_ERROR_NOT_DECODED, falcon_verify_decoded(verifying_key_storage.bytes, signature, length,
                                                                 NULL, 0, FALCON_HASH_RAW, message, 7));
    CHECK_STATUS(FALCON_ERROR_NOT_DECODED,
                 falcon_verify_decoded(blank.bytes, signature, length, NULL, 0, FALCON_HASH_RAW, message, 7));
    CHECK_STATUS(FALCON_ERROR_BUFFER_LENGTH,
                 falcon_verifying_key_decode(verifying_key_storage.bytes, FALCON_DECODED_VERIFYING_KEY_SIZE - 1,
                                             fixture.verifying_key, key_len));
    CHECK_STATUS(FALCON_ERROR_ALIGNMENT,
                 falcon_verifying_key_decode(verifying_key_storage.bytes + 1, FALCON_DECODED_VERIFYING_KEY_SIZE,
                                             fixture.verifying_key, key_len));
    CHECK_STATUS(FALCON_ERROR_ALIGNMENT, falcon_verify_decoded(verifying_key_storage.bytes + 1, signature, length,
                                                               NULL, 0, FALCON_HASH_RAW, message, 7));
    CHECK_STATUS(FALCON_ERROR_INVALID_ARGUMENT,
                 falcon_verify_decoded(NULL, signature, length, NULL, 0, FALCON_HASH_RAW, message, 7));
}

int main(int argc, char **argv) {
    size_t index;
    if (argc != 3) {
        fprintf(stderr, "usage: %s vectors/keygen.txt vectors/verify.txt\n", argv[0]);
        return 2;
    }
    read_file(argv[1], keygen_vectors);
    read_file(argv[2], verify_vectors);
    test_sizes();
    for (index = 0; index < sizeof known_answers / sizeof known_answers[0]; index += 1) {
        test_known_answer(&known_answers[index]);
    }
    test_round_trip(FALCON_LOGN_512);
    test_round_trip(FALCON_LOGN_1024);
    setup_fixture();
    test_rejected_keygen();
    test_rejected_signing_key();
    test_rejected_sign();
    test_rejected_verify();
    if (failures != 0) {
        fprintf(stderr, "%d checks failed\n", failures);
        return 1;
    }
    return 0;
}
