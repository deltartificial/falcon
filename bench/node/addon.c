/* An N-API addon over the C ABI, for the native Node harness of docs/BENCH.md (native.mjs). The
 * repository has no native Node binding: this is the thinnest one, to time N-API calls into
 * zig-out/lib/libfn_dsa.a next to the WebAssembly package.
 *
 *   keygen(logn, seed) -> [signingKey, verifyingKey]       encoded keys
 *   signingKey(encoded) -> external                        decoded storage
 *   sign(external, randomness, message) -> Uint8Array
 *   verifyingKey(encoded) -> external
 *   verify(external, signature, message) -> boolean
 *   verifyBatch(external, signatures, messages, threads) -> boolean[]
 */
#define _POSIX_C_SOURCE 200809L
#include <node_api.h>
#include <stdlib.h>
#include <string.h>

#include "fn_dsa.h"

#define NAPI_CHECK(call)                                                   \
    do {                                                                   \
        if ((call) != napi_ok) {                                           \
            napi_throw_error(env, NULL, "falcon bench addon: napi call"); \
            return NULL;                                                   \
        }                                                                  \
    } while (0)

#define FALCON_CHECK(status)                                                  \
    do {                                                                      \
        if ((status) != FALCON_OK) {                                          \
            napi_throw_error(env, NULL, "falcon bench addon: falcon status"); \
            return NULL;                                                      \
        }                                                                     \
    } while (0)

typedef struct {
    uint32_t logn;
    void *storage;
} decoded_key;

static void *aligned_storage(size_t size) {
    void *pointer = NULL;
    return posix_memalign(&pointer, 64, size) == 0 ? pointer : NULL;
}

static void release(napi_env env, void *data, void *hint) {
    (void)env;
    (void)hint;
    decoded_key *key = data;
    free(key->storage);
    free(key);
}

static napi_status bytes(napi_env env, napi_value value, uint8_t **data, size_t *length) {
    void *pointer;
    napi_status status = napi_get_typedarray_info(env, value, NULL, length, &pointer, NULL, NULL);
    *data = pointer;
    return status;
}

static napi_value new_bytes(napi_env env, size_t length, uint8_t **data) {
    napi_value buffer, array;
    void *pointer;
    if (napi_create_arraybuffer(env, length, &pointer, &buffer) != napi_ok) return NULL;
    if (napi_create_typedarray(env, napi_uint8_array, length, buffer, 0, &array) != napi_ok) return NULL;
    *data = pointer;
    return array;
}

static napi_value keygen(napi_env env, napi_callback_info info) {
    static uint64_t scratch[FALCON_KEYGEN_SCRATCH_SIZE / 8];
    size_t argc = 2;
    napi_value argv[2];
    NAPI_CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
    uint32_t logn;
    uint8_t *seed, *signing_key, *verifying_key;
    size_t seed_length;
    NAPI_CHECK(napi_get_value_uint32(env, argv[0], &logn));
    NAPI_CHECK(bytes(env, argv[1], &seed, &seed_length));
    if (seed_length != FALCON_SEED_SIZE) FALCON_CHECK(FALCON_ERROR_BUFFER_LENGTH);
    size_t sk_length = falcon_signing_key_size(logn), vk_length = falcon_verifying_key_size(logn);
    napi_value sk = new_bytes(env, sk_length, &signing_key);
    napi_value vk = new_bytes(env, vk_length, &verifying_key);
    if (sk == NULL || vk == NULL) NAPI_CHECK(napi_generic_failure);
    FALCON_CHECK(falcon_keygen(logn, seed, signing_key, sk_length, verifying_key, vk_length, scratch, sizeof scratch));
    napi_value pair;
    NAPI_CHECK(napi_create_array_with_length(env, 2, &pair));
    NAPI_CHECK(napi_set_element(env, pair, 0, sk));
    NAPI_CHECK(napi_set_element(env, pair, 1, vk));
    return pair;
}

static napi_value decode(napi_env env, napi_callback_info info, int signing) {
    size_t argc = 1;
    napi_value argv[1];
    NAPI_CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
    uint8_t *encoded;
    size_t length;
    NAPI_CHECK(bytes(env, argv[0], &encoded, &length));
    size_t size = signing ? FALCON_DECODED_SIGNING_KEY_SIZE : FALCON_DECODED_VERIFYING_KEY_SIZE;
    decoded_key *key = malloc(sizeof *key);
    if (key == NULL) NAPI_CHECK(napi_generic_failure);
    key->storage = aligned_storage(size);
    key->logn = length == FALCON512_SIGNING_KEY_SIZE || length == FALCON512_VERIFYING_KEY_SIZE ? FALCON_LOGN_512
                                                                                                : FALCON_LOGN_1024;
    int status = key->storage == NULL ? FALCON_ERROR_INVALID_ARGUMENT
                 : signing            ? falcon_signing_key_decode(key->storage, size, encoded, length)
                                      : falcon_verifying_key_decode(key->storage, size, encoded, length);
    if (status != FALCON_OK) {
        release(env, key, NULL);
        FALCON_CHECK(status);
    }
    napi_value external;
    NAPI_CHECK(napi_create_external(env, key, release, NULL, &external));
    return external;
}

static napi_value signing_key(napi_env env, napi_callback_info info) { return decode(env, info, 1); }

static napi_value verifying_key(napi_env env, napi_callback_info info) { return decode(env, info, 0); }

static napi_value sign(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    NAPI_CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
    decoded_key *key;
    uint8_t *randomness, *message, *signature;
    size_t randomness_length, message_length;
    NAPI_CHECK(napi_get_value_external(env, argv[0], (void **)&key));
    NAPI_CHECK(bytes(env, argv[1], &randomness, &randomness_length));
    NAPI_CHECK(bytes(env, argv[2], &message, &message_length));
    if (randomness_length != FALCON_RANDOMNESS_SIZE) FALCON_CHECK(FALCON_ERROR_BUFFER_LENGTH);
    size_t length = falcon_signature_size(key->logn);
    napi_value result = new_bytes(env, length, &signature);
    if (result == NULL) NAPI_CHECK(napi_generic_failure);
    FALCON_CHECK(falcon_sign(key->storage, randomness, NULL, 0, FALCON_HASH_RAW, message, message_length, signature,
                             length));
    return result;
}

static napi_value verify(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    NAPI_CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
    decoded_key *key;
    uint8_t *signature, *message;
    size_t signature_length, message_length;
    NAPI_CHECK(napi_get_value_external(env, argv[0], (void **)&key));
    NAPI_CHECK(bytes(env, argv[1], &signature, &signature_length));
    NAPI_CHECK(bytes(env, argv[2], &message, &message_length));
    int status = falcon_verify_decoded(key->storage, signature, signature_length, NULL, 0, FALCON_HASH_RAW, message,
                                       message_length);
    napi_value result;
    NAPI_CHECK(napi_get_boolean(env, status == FALCON_OK, &result));
    return result;
}

static napi_value verify_batch(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value argv[4];
    NAPI_CHECK(napi_get_cb_info(env, info, &argc, argv, NULL, NULL));
    decoded_key *key;
    uint32_t count, threads;
    NAPI_CHECK(napi_get_value_external(env, argv[0], (void **)&key));
    NAPI_CHECK(napi_get_array_length(env, argv[1], &count));
    NAPI_CHECK(napi_get_value_uint32(env, argv[3], &threads));
    falcon_batch_item *items = calloc(count ? count : 1, sizeof *items);
    uint8_t *results = calloc(count ? count : 1, 1);
    if (items == NULL || results == NULL) {
        free(items);
        free(results);
        NAPI_CHECK(napi_generic_failure);
    }
    napi_status failed = napi_ok;
    for (uint32_t index = 0; index < count && failed == napi_ok; index += 1) {
        napi_value signature, message;
        uint8_t *data = NULL;
        size_t length = 0;
        failed = napi_get_element(env, argv[1], index, &signature);
        if (failed == napi_ok) failed = napi_get_element(env, argv[2], index, &message);
        if (failed == napi_ok) failed = bytes(env, signature, &data, &length);
        items[index].signature = data;
        items[index].signature_len = length;
        if (failed == napi_ok) failed = bytes(env, message, &data, &length);
        items[index].message = data;
        items[index].message_len = length;
        items[index].decoded_verifying_key = key->storage;
        items[index].hash_id = FALCON_HASH_RAW;
    }
    int status = failed == napi_ok ? falcon_verify_batch(items, count, results, threads) : FALCON_ERROR_INVALID_ARGUMENT;
    napi_value array = NULL;
    if (status == FALCON_OK && napi_create_array_with_length(env, count, &array) == napi_ok) {
        for (uint32_t index = 0; index < count; index += 1) {
            napi_value valid;
            napi_get_boolean(env, results[index] == 1, &valid);
            napi_set_element(env, array, index, valid);
        }
    }
    free(items);
    free(results);
    FALCON_CHECK(status);
    return array;
}

static napi_value init(napi_env env, napi_value exports) {
    napi_property_descriptor properties[] = {
        {"keygen", NULL, keygen, NULL, NULL, NULL, napi_default, NULL},
        {"signingKey", NULL, signing_key, NULL, NULL, NULL, napi_default, NULL},
        {"sign", NULL, sign, NULL, NULL, NULL, napi_default, NULL},
        {"verifyingKey", NULL, verifying_key, NULL, NULL, NULL, napi_default, NULL},
        {"verify", NULL, verify, NULL, NULL, NULL, napi_default, NULL},
        {"verifyBatch", NULL, verify_batch, NULL, NULL, NULL, napi_default, NULL},
    };
    NAPI_CHECK(napi_define_properties(env, exports, sizeof properties / sizeof properties[0], properties));
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
