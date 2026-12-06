/* JNI shim of falcon.Native over the C ABI: every function returns a FALCON_ status. Storage is a
 * direct ByteBuffer; byte arrays are read in place between Get and ReleasePrimitiveArrayCritical,
 * with no other JNI call in between. */
#include <jni.h>
#include <stdlib.h>

#include "fn_dsa.h"

#define STORAGE(buffer) (*env)->GetDirectBufferAddress(env, (buffer))
#define STORAGE_LEN(buffer) ((size_t)(*env)->GetDirectBufferCapacity(env, (buffer)))
#define LENGTH(array) ((size_t)(*env)->GetArrayLength(env, (array)))
#define PIN(array) ((uint8_t *)(*env)->GetPrimitiveArrayCritical(env, (array), NULL))
#define UNPIN(array, pointer, mode) (*env)->ReleasePrimitiveArrayCritical(env, (array), (pointer), (mode))

JNIEXPORT jint JNICALL Java_falcon_Native_keygen(JNIEnv *env, jclass class, jint logn, jbyteArray seed,
                                                 jbyteArray signing_key, jbyteArray verifying_key,
                                                 jobject scratch) {
    (void)class;
    size_t signing_key_len = LENGTH(signing_key), verifying_key_len = LENGTH(verifying_key);
    void *scratch_pointer = STORAGE(scratch);
    size_t scratch_len = STORAGE_LEN(scratch);
    uint8_t *seed_bytes = PIN(seed);
    uint8_t *signing_key_bytes = PIN(signing_key);
    uint8_t *verifying_key_bytes = PIN(verifying_key);
    int status = falcon_keygen((uint32_t)logn, seed_bytes, signing_key_bytes, signing_key_len,
                               verifying_key_bytes, verifying_key_len, scratch_pointer, scratch_len);
    UNPIN(verifying_key, verifying_key_bytes, 0);
    UNPIN(signing_key, signing_key_bytes, 0);
    UNPIN(seed, seed_bytes, JNI_ABORT);
    return status;
}

JNIEXPORT jint JNICALL Java_falcon_Native_signingKeyDecode(JNIEnv *env, jclass class, jobject storage,
                                                           jbyteArray encoded) {
    (void)class;
    void *storage_pointer = STORAGE(storage);
    size_t storage_len = STORAGE_LEN(storage), encoded_len = LENGTH(encoded);
    uint8_t *encoded_bytes = PIN(encoded);
    int status = falcon_signing_key_decode(storage_pointer, storage_len, encoded_bytes, encoded_len);
    UNPIN(encoded, encoded_bytes, JNI_ABORT);
    return status;
}

JNIEXPORT jint JNICALL Java_falcon_Native_signingKeyClear(JNIEnv *env, jclass class, jobject storage) {
    (void)class;
    return falcon_signing_key_clear(STORAGE(storage), STORAGE_LEN(storage));
}

JNIEXPORT jint JNICALL Java_falcon_Native_signingKeyToVerifyingKey(JNIEnv *env, jclass class, jobject storage,
                                                                   jbyteArray verifying_key) {
    (void)class;
    void *storage_pointer = STORAGE(storage);
    size_t verifying_key_len = LENGTH(verifying_key);
    uint8_t *verifying_key_bytes = PIN(verifying_key);
    int status = falcon_signing_key_to_verifying_key(storage_pointer, verifying_key_bytes, verifying_key_len);
    UNPIN(verifying_key, verifying_key_bytes, 0);
    return status;
}

JNIEXPORT jint JNICALL Java_falcon_Native_sign(JNIEnv *env, jclass class, jobject storage, jbyteArray randomness,
                                               jbyteArray context, jint hash_id, jbyteArray message,
                                               jbyteArray signature) {
    (void)class;
    void *storage_pointer = STORAGE(storage);
    size_t context_len = LENGTH(context), message_len = LENGTH(message), signature_len = LENGTH(signature);
    uint8_t *randomness_bytes = PIN(randomness);
    uint8_t *context_bytes = PIN(context);
    uint8_t *message_bytes = PIN(message);
    uint8_t *signature_bytes = PIN(signature);
    int status = falcon_sign(storage_pointer, randomness_bytes, context_bytes, context_len, (uint32_t)hash_id,
                             message_bytes, message_len, signature_bytes, signature_len);
    UNPIN(signature, signature_bytes, 0);
    UNPIN(message, message_bytes, JNI_ABORT);
    UNPIN(context, context_bytes, JNI_ABORT);
    UNPIN(randomness, randomness_bytes, JNI_ABORT);
    return status;
}

JNIEXPORT jint JNICALL Java_falcon_Native_verifyingKeyDecode(JNIEnv *env, jclass class, jobject storage,
                                                             jbyteArray encoded) {
    (void)class;
    void *storage_pointer = STORAGE(storage);
    size_t storage_len = STORAGE_LEN(storage), encoded_len = LENGTH(encoded);
    uint8_t *encoded_bytes = PIN(encoded);
    int status = falcon_verifying_key_decode(storage_pointer, storage_len, encoded_bytes, encoded_len);
    UNPIN(encoded, encoded_bytes, JNI_ABORT);
    return status;
}

JNIEXPORT jint JNICALL Java_falcon_Native_verifyDecoded(JNIEnv *env, jclass class, jobject storage,
                                                        jbyteArray signature, jbyteArray context, jint hash_id,
                                                        jbyteArray message) {
    (void)class;
    const void *storage_pointer = STORAGE(storage);
    size_t signature_len = LENGTH(signature), context_len = LENGTH(context), message_len = LENGTH(message);
    uint8_t *signature_bytes = PIN(signature);
    uint8_t *context_bytes = PIN(context);
    uint8_t *message_bytes = PIN(message);
    int status = falcon_verify_decoded(storage_pointer, signature_bytes, signature_len, context_bytes, context_len,
                                       (uint32_t)hash_id, message_bytes, message_len);
    UNPIN(message, message_bytes, JNI_ABORT);
    UNPIN(context, context_bytes, JNI_ABORT);
    UNPIN(signature, signature_bytes, JNI_ABORT);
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
    falcon_batch_item *items = STORAGE(table);
    if (items == NULL || STORAGE_LEN(table) < count * sizeof *items) return FALCON_ERROR_BUFFER_LENGTH;
    jint *offsets = malloc(count * 6 * sizeof *offsets);
    jint *hashes = malloc(count * sizeof *hashes);
    if (offsets == NULL || hashes == NULL) {
        free(offsets);
        free(hashes);
        return FALCON_ERROR_INVALID_ARGUMENT;
    }
    (*env)->GetIntArrayRegion(env, layout, 0, (jsize)(count * 6), offsets);
    (*env)->GetIntArrayRegion(env, hash_ids, 0, (jsize)count, hashes);
    const uint8_t *bytes = STORAGE(data);
    for (size_t i = 0; i < count; i += 1) {
        jobject key = (*env)->GetObjectArrayElement(env, keys, (jsize)i);
        const jint *item = offsets + 6 * i;
        falcon_batch_item entry = {0};
        entry.decoded_verifying_key = STORAGE(key);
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
    const falcon_batch_item *items = STORAGE(table);
    if (items == NULL || STORAGE_LEN(table) < (size_t)count * sizeof *items || LENGTH(results) < (size_t)count) {
        return FALCON_ERROR_BUFFER_LENGTH;
    }
    /* Not a critical region: the call blocks for the whole batch. */
    uint8_t *flags = malloc((size_t)count);
    if (flags == NULL) return FALCON_ERROR_INVALID_ARGUMENT;
    int status = falcon_verify_batch(items, (size_t)count, flags, (unsigned)workers);
    (*env)->SetByteArrayRegion(env, results, 0, count, (const jbyte *)flags);
    free(flags);
    return status;
}
