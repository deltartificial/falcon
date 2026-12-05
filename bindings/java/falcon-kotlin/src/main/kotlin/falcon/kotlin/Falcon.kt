package falcon.kotlin

import falcon.Batch
import falcon.BatchItem
import falcon.Degree
import falcon.Falcon
import falcon.HashId
import falcon.KeyPair
import falcon.Signature
import falcon.SigningKey
import falcon.VerifyingKey

private val EMPTY = ByteArray(0)

/** A key pair from [seed], or from a fresh seed of `SecureRandom` when null. */
fun keyPair(degree: Degree = Degree.FALCON_512, seed: ByteArray? = null): KeyPair =
    if (seed == null) KeyPair.generate(degree) else KeyPair.generate(degree, seed)

operator fun KeyPair.component1(): SigningKey = signingKey()

operator fun KeyPair.component2(): VerifyingKey = verifyingKey()

/** The encoded keys of [keyPair], not decoded; the caller wipes the signing key when done with it. */
fun encodedKeyPair(degree: Degree = Degree.FALCON_512, seed: ByteArray): KeyPair.Encoded =
    KeyPair.generateEncoded(degree, seed)

operator fun KeyPair.Encoded.component1(): ByteArray = signingKey()

operator fun KeyPair.Encoded.component2(): ByteArray = verifyingKey()

/** Signs [message] under [context]; [randomness] (40 bytes) is fresh from `SecureRandom` when null. */
fun SigningKey.sign(
    message: ByteArray,
    context: ByteArray = EMPTY,
    hashId: HashId = HashId.RAW,
    randomness: ByteArray? = null,
): Signature = if (randomness == null) sign(message, context, hashId) else sign(message, context, hashId, randomness)

fun VerifyingKey.verify(
    signature: Signature,
    message: ByteArray,
    context: ByteArray = EMPTY,
    hashId: HashId = HashId.RAW,
): Boolean = verify(signature, message, context, hashId)

fun batchItem(
    key: VerifyingKey,
    signature: Signature,
    message: ByteArray,
    context: ByteArray = EMPTY,
    hashId: HashId = HashId.RAW,
): BatchItem = BatchItem(key, signature, message, context, hashId)

/** For each item, whether it verifies, on up to [workers] threads (0: one per CPU). */
fun List<BatchItem>.verifyAll(workers: Int = 0): List<Boolean> = Falcon.verifyBatch(this, workers).toList()

/** The items prepared once, for verifying them again with [Batch.verifyAll]. */
fun List<BatchItem>.toBatch(): Batch = Batch(this)

/** For each item, whether it verifies, on up to [workers] threads (0: one per CPU). */
fun Batch.verifyAll(workers: Int = 0): List<Boolean> = verify(workers).toList()
