package falcon.kotlin

import falcon.Degree
import falcon.FalconException
import falcon.HashId
import falcon.SigningKey
import falcon.Status
import falcon.VerifyingKey
import java.io.File
import java.security.MessageDigest
import kotlin.test.Test
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue

class FalconTest {
    private val message = "message".toByteArray()

    @Test
    fun roundTrip() {
        for (degree in Degree.entries) {
            val (signingKey, verifyingKey) = keyPair(degree)
            val signature = signingKey.sign(message, context = "context".toByteArray())
            assertEquals(degree.signatureSize(), signature.length())
            assertTrue(verifyingKey.verify(signature, message, context = "context".toByteArray()))
            assertFalse(verifyingKey.verify(signature, message))
            val mu = ByteArray(64)
            assertTrue(verifyingKey.verify(signingKey.sign(mu, hashId = HashId.EXTERNAL_MU), mu, hashId = HashId.EXTERNAL_MU))
        }
    }

    @Test
    fun deterministicAndClosed() {
        val seed = ByteArray(32) { it.toByte() }
        val randomness = ByteArray(40) { it.toByte() }
        val (first, _) = keyPair(seed = seed)
        val (encodedSigningKey, encodedVerifyingKey) = encodedKeyPair(seed = seed)
        assertTrue(encodedSigningKey.contentEquals(first.toBytes()))
        assertTrue(encodedVerifyingKey.contentEquals(first.verifyingKey().toBytes()))
        val second = SigningKey(first.toBytes())
        assertEquals(first.sign(message, randomness = randomness), second.sign(message, randomness = randomness))
        second.use { it.sign(message) }
        val error = assertThrows(FalconException::class.java) { second.sign(message) }
        assertEquals(Status.NOT_DECODED, error.status())
    }

    @Test
    fun verifyVectors() {
        val vectors = File(System.getProperty("falcon.vectors"))
        val digest = MessageDigest.getInstance("SHA3-256").digest(message)
        for (line in vectors.resolve("verify.txt").readLines().filter { it.startsWith("9 ") || it.startsWith("10 ") }) {
            val (_, index, key, signature) = line.split(" ")
            val hashId = if (index.toInt() % 2 == 0) HashId.RAW else HashId.SHA3_256
            val signed = if (hashId == HashId.RAW) message else digest
            val verifyingKey = VerifyingKey(key.hexToByteArray())
            assertTrue(verifyingKey.verify(signature.hexToByteArray(), signed, "domain".toByteArray(), hashId))
        }
    }

    @Test
    fun batch() {
        val (signingKey, verifyingKey) = keyPair()
        val (_, other) = keyPair()
        val items = (0 until 40).map { index ->
            val signature = signingKey.sign(message, context = ByteArray(index % 3))
            when (index % 4) {
                0 -> batchItem(verifyingKey, signature, message, ByteArray(index % 3))
                1 -> batchItem(other, signature, message, ByteArray(index % 3))
                2 -> batchItem(verifyingKey, signature, message, ByteArray(256))
                else -> batchItem(verifyingKey, signature, "other".toByteArray(), ByteArray(index % 3))
            }
        }
        assertEquals(List(40) { it % 4 == 0 }, items.verifyAll())
        assertEquals(List(40) { it % 4 == 0 }, items.verifyAll(workers = 3))
        val batch = items.toBatch()
        assertEquals(List(40) { it % 4 == 0 }, batch.verifyAll())
        assertEquals(List(40) { it % 4 == 0 }, batch.verifyAll(workers = 3))
    }
}
