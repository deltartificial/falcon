/* JNI shim of falcon.Native over the C ABI: every function returns a FALCON_ status. Storage is a
 * direct ByteBuffer. Key generation, signing and key decoding copy their arrays into native
 * buffers, wiping the secret ones, so that no array is pinned across a long native call;
 * verification reads its arrays in place between Get and ReleasePrimitiveArrayCritical, with no
 * other JNI call in between. */
#include <jni.h>
#include <stdlib.h>
#include <string.h>

#include "fn_dsa.h"

#define LENGTH(array) ((size_t)(*env)->GetArrayLength(env, (array)))
#define READ(array, length, bytes) (*env)->GetByteArrayRegion(env, (array), 0, (jsize)(length), (jbyte *)(bytes))
#define WRITE(array, length, bytes) \
    (*env)->SetByteArrayRegion(env, (array), 0, (jsize)(length), (const jbyte *)(bytes))
#define PIN(array) ((uint8_t *)(*env)->GetPrimitiveArrayCritical(env, (array), NULL))
#define UNPIN(array, pointer) \
    if ((pointer) != NULL) (*env)->ReleasePrimitiveArrayCritical(env, (array), (pointer), JNI_ABORT)

static void *(*const volatile wipe_bytes)(void *, int, size_t) = memset;

static void wipe(void *bytes, size_t length) {
    wipe_bytes(bytes, 0, length);
}

static void *storage(JNIEnv *env, jobject buffer) {
    return buffer == NULL ? NULL : (*env)->GetDirectBufferAddress(env, buffer);
}

static size_t storage_length(JNIEnv *env, jobject buffer) {
    jlong capacity = buffer == NULL ? -1 : (*env)->GetDirectBufferCapacity(env, buffer);
    return capacity < 0 ? 0 : (size_t)capacity;
}

JNIEXPORT jint JNICALL Java_falcon_Native_keygen(JNIEnv *env, jclass class, jint logn, jbyteArray seed,
                                                 jbyteArray signing_key, jbyteArray verifying_key,
                                                 jobject scratch) {
    (void)class;
    size_t signing_key_len = LENGTH(signing_key), verifying_key_len = LENGTH(verifying_key);
    if (LENGTH(seed) != FALCON_SEED_SIZE) return FALCON_ERROR_INVALID_ARGUMENT;
    if (signing_key_len > FALCON1024_SIGNING_KEY_SIZE || verifying_key_len > FALCON1024_VERIFYING_KEY_SIZE) {
        return FALCON_ERROR_BUFFER_LENGTH;
    }
    uint8_t seed_bytes[FALCON_SEED_SIZE];
    uint8_t signing_key_bytes[FALCON1024_SIGNING_KEY_SIZE];
    uint8_t verifying_key_bytes[FALCON1024_VERIFYING_KEY_SIZE];
    READ(seed, FALCON_SEED_SIZE, seed_bytes);
    int status = falcon_keygen((uint32_t)logn, seed_bytes, signing_key_bytes, signing_key_len, verifying_key_bytes,
                               verifying_key_len, storage(env, scratch), storage_length(env, scratch));
    if (status == FALCON_OK) {
        WRITE(signing_key, signing_key_len, signing_key_bytes);
        WRITE(verifying_key, verifying_key_len, verifying_key_bytes);
    }
    wipe(seed_bytes, sizeof seed_bytes);
    wipe(signing_key_bytes, sizeof signing_key_bytes);
    return status;
}

JNIEXPORT jint JNICALL Java_falcon_Native_signingKeyDecode(JNIEnv *env, jclass class, jobject storage_buffer,
                                                           jbyteArray encoded) {
    (void)class;
    size_t encoded_len = LENGTH(encoded);
    if (encoded_len > FALCON1024_SIGNING_KEY_SIZE) return FALCON_ERROR_INVALID_SIGNING_KEY;
    uint8_t encoded_bytes[FALCON1024_SIGNING_KEY_SIZE];
    READ(encoded, encoded_len, encoded_bytes);
    int status = falcon_signing_key_decode(storage(env, storage_buffer), storage_length(env, storage_buffer),
                                           encoded_bytes, encoded_len);
    wipe(encoded_bytes, sizeof encoded_bytes);
    return status;
}

JNIEXPORT jint JNICALL Java_falcon_Native_signingKeyClear(JNIEnv *env, jclass class, jobject storage_buffer) {
    (void)class;
    return falcon_signing_key_clear(storage(env, storage_buffer), storage_length(env, storage_buffer));
}

JNIEXPORT jint JNICALL Java_falcon_Native_signingKeyToVerifyingKey(JNIEnv *env, jclass class,
                                                                   jobject storage_buffer,
                                                                   jbyteArray verifying_key) {
    (void)class;
    size_t verifying_key_len = LENGTH(verifying_key);
    if (verifying_key_len > FALCON1024_VERIFYING_KEY_SIZE) return FALCON_ERROR_BUFFER_LENGTH;
    uint8_t verifying_key_bytes[FALCON1024_VERIFYING_KEY_SIZE];
    int status =
        falcon_signing_key_to_verifying_key(storage(env, storage_buffer), verifying_key_bytes, verifying_key_len);
    if (status == FALCON_OK) WRITE(verifying_key, verifying_key_len, verifying_key_bytes);
    return status;
}

JNIEXPORT jint JNICALL Java_falcon_Native_sign(JNIEnv *env, jclass class, jobject storage_buffer,
                                               jbyteArray randomness, jbyteArray context, jint hash_id,
                                               jbyteArray message, jbyteArray signature) {
    (void)class;
    size_t context_len = LENGTH(context), message_len = LENGTH(message), signature_len = LENGTH(signature);
    if (LENGTH(randomness) != FALCON_RANDOMNESS_SIZE) return FALCON_ERROR_INVALID_ARGUMENT;
    if (signature_len > FALCON1024_SIGNATURE_SIZE) return FALCON_ERROR_BUFFER_LENGTH;
    uint8_t *input = malloc(context_len + message_len + 1);
    if (input == NULL) return FALCON_ERROR_INVALID_ARGUMENT;
    uint8_t randomness_bytes[FALCON_RANDOMNESS_SIZE];
    uint8_t signature_bytes[FALCON1024_SIGNATURE_SIZE];
    READ(randomness, FALCON_RANDOMNESS_SIZE, randomness_bytes);
    READ(context, context_len, input);
    READ(message, message_len, input + context_len);
    int status = falcon_sign(storage(env, storage_buffer), randomness_bytes, input, context_len, (uint32_t)hash_id,
                             input + context_len, message_len, signature_bytes, signature_len);
    if (status == FALCON_OK) WRITE(signature, signature_len, signature_bytes);
    wipe(randomness_bytes, sizeof randomness_bytes);
    free(input);
    return status;
}

JNIEXPORT jint JNICALL Java_falcon_Native_verifyingKeyDecode(JNIEnv *env, jclass class, jobject storage_buffer,
                                                             jbyteArray encoded) {
    (void)class;
    size_t encoded_len = LENGTH(encoded);
    if (encoded_len > FALCON1024_VERIFYING_KEY_SIZE) return FALCON_ERROR_INVALID_VERIFYING_KEY;
    uint8_t encoded_bytes[FALCON1024_VERIFYING_KEY_SIZE];
    READ(encoded, encoded_len, encoded_bytes);
    return falcon_verifying_key_decode(storage(env, storage_buffer), storage_length(env, storage_buffer),
                                       encoded_bytes, encoded_len);
}

JNIEXPORT jint JNICALL Java_falcon_Native_verifyDecoded(JNIEnv *env, jclass class, jobject storage_buffer,
                                                        jbyteArray signature, jbyteArray context, jint hash_id,
                                                        jbyteArray message) {
    (void)class;
    const void *storage_pointer = storage(env, storage_buffer);
    size_t signature_len = LENGTH(signature), context_len = LENGTH(context), message_len = LENGTH(message);
    uint8_t *signature_bytes = PIN(signature);
    uint8_t *context_bytes = signature_bytes == NULL ? NULL : PIN(context);
    uint8_t *message_bytes = context_bytes == NULL ? NULL : PIN(message);
    int status = FALCON_ERROR_INVALID_ARGUMENT;
    if (message_bytes != NULL) {
        status = falcon_verify_decoded(storage_pointer, signature_bytes, signature_len, context_bytes, context_len,
                                       (uint32_t)hash_id, message_bytes, message_len);
    }
    UNPIN(message, message_bytes);
    UNPIN(context, context_bytes);
    UNPIN(signature, signature_bytes);
    return status;
}

JNIEXPORT jint JNICALL Java_falcon_Native_batchItemSize(JNIEnv *env, jclass class) {
    (void)env;
    (void)class;
    return (jint)sizeof(falcon_batch_item);
}

/* Fills table, a direct ByteBuffer of count items, with item i: keys[i], hash_ids[i], and its
 * signature, context and message in data at the offsets and lengths layout[6 i .. 6 i + 5]. keys,
 * data and table are direct ByteBuffers, which the caller keeps alive as long as the table. */
JNIEXPORT jint JNICALL Java_falcon_Native_batchTable(JNIEnv *env, jclass class, jobjectArray keys, jobject data,
                                                     jintArray layout, jintArray hash_ids, jobject table) {
    (void)class;
    size_t count = LENGTH(keys);
    if (count == 0) return FALCON_OK;
    falcon_batch_item *items = storage(env, table);
    if (items == NULL || storage_length(env, table) / sizeof *items < count) return FALCON_ERROR_BUFFER_LENGTH;
    jint *offsets = malloc(count * 6 * sizeof *offsets);
    jint *hashes = malloc(count * sizeof *hashes);
    if (offsets == NULL || hashes == NULL) {
        free(offsets);
        free(hashes);
        return FALCON_ERROR_INVALID_ARGUMENT;
    }
    (*env)->GetIntArrayRegion(env, layout, 0, (jsize)(count * 6), offsets);
    (*env)->GetIntArrayRegion(env, hash_ids, 0, (jsize)count, hashes);
    const uint8_t *bytes = storage(env, data);
    for (size_t i = 0; i < count; i += 1) {
        jobject key = (*env)->GetObjectArrayElement(env, keys, (jsize)i);
        const jint *item = offsets + 6 * i;
        falcon_batch_item entry = {0};
        entry.decoded_verifying_key = storage(env, key);
        (*env)->DeleteLocalRef(env, key);
        entry.signature = bytes + item[0];
        entry.signature_len = (size_t)item[1];
        entry.context = bytes + item[2];
        entry.context_len = (size_t)item[3];
        entry.message = bytes + item[4];
        entry.message_len = (size_t)item[5];
        entry.hash_id = (uint32_t)hashes[i];
        items[i] = entry;
    }
    free(offsets);
    free(hashes);
    return FALCON_OK;
}

/* Verifies the count items of table (filled by batchTable) into results, with no copy of the items. */
JNIEXPORT jint JNICALL Java_falcon_Native_verifyBatchTable(JNIEnv *env, jclass class, jobject table, jint count,
                                                           jbyteArray results, jint workers) {
    (void)class;
    if (count <= 0) return FALCON_OK;
    const falcon_batch_item *items = storage(env, table);
    if (items == NULL || storage_length(env, table) / sizeof *items < (size_t)count ||
        LENGTH(results) < (size_t)count) {
        return FALCON_ERROR_BUFFER_LENGTH;
    }
    /* Not a critical region: the call blocks for the whole batch. */
    uint8_t *flags = malloc((size_t)count);
    if (flags == NULL) return FALCON_ERROR_INVALID_ARGUMENT;
    int status = falcon_verify_batch(items, (size_t)count, flags, (unsigned)workers);
    if (status == FALCON_OK) WRITE(results, count, flags);
    free(flags);
    return status;
}
