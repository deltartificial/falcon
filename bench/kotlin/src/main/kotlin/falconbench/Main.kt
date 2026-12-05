// The Kotlin harness of docs/BENCH.md: the Kotlin extensions of bindings/java/falcon-kotlin. Key
// generation returns the encoded keys (encodedKeyPair); batch verification verifies a Batch prepared once.
package falconbench

import falcon.Degree
import falcon.Signature
import falcon.kotlin.batchItem
import falcon.kotlin.component1
import falcon.kotlin.component2
import falcon.kotlin.encodedKeyPair
import falcon.kotlin.keyPair
import falcon.kotlin.sign
import falcon.kotlin.toBatch
import falcon.kotlin.verify
import falcon.kotlin.verifyAll
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import kotlin.system.exitProcess

private const val KEYGEN_BATCH = 1
private const val SIGN_BATCH = 16
private const val VERIFY_BATCH = 128
private const val BATCH_ITEMS = 512
private val MESSAGE = "message".toByteArray(Charsets.US_ASCII)

private class Config(var logns: List<Int> = listOf(9, 10), var iterations: Int = 30, var warmup: Int = 3, var threads: Int = 0)

private fun fail(what: String): Nothing {
    System.err.println("bench-kotlin: $what")
    exitProcess(1)
}

private fun parse(arguments: Array<String>): Config {
    val config = Config()
    if (arguments.size % 2 != 0) fail("missing argument value")
    for ((name, value) in arguments.toList().chunked(2).map { it[0] to it[1] }) {
        when (name) {
            "--params" -> config.logns = when (value) {
                "512" -> listOf(9)
                "1024" -> listOf(10)
                "all" -> listOf(9, 10)
                else -> fail("--params is 512, 1024 or all")
            }
            "--iterations" -> config.iterations = value.toInt()
            "--warmup" -> config.warmup = value.toInt()
            "--threads" -> config.threads = value.toInt()
            else -> fail("unknown argument $name")
        }
    }
    if (config.iterations < 1) fail("--iterations is at least 1")
    return config
}

private fun counterBytes(size: Int, counter: Long): ByteArray =
    ByteArray(size).also { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).putLong(counter) }

private fun fnv1a(bytes: ByteArray): Int = bytes.fold(0x811c9dc5.toInt()) { state, byte -> (state xor (byte.toInt() and 0xff)) * 0x01000193 }

private fun Config.emit(op: String, logn: Int, batch: Int, threads: Int, samples: LongArray, check: String? = null) {
    samples.sort()
    val n = samples.size
    val middle = if (n % 2 == 1) samples[n / 2].toDouble() else (samples[n / 2 - 1] + samples[n / 2]) / 2.0
    val median = middle / batch
    val extra = if (check != null) ",\"check\":\"$check\"" else ""
    println(
        String.format(
            Locale.ROOT,
            "{\"lang\":\"kotlin\",\"op\":\"%s\",\"logn\":%d,\"iterations\":%d,\"batch\":%d,\"threads\":%d," +
                "\"median_ns\":%.1f,\"min_ns\":%.1f,\"ops_per_s\":%.1f%s}",
            op, logn, iterations, batch, threads, median, samples[0].toDouble() / batch, 1e9 / median, extra,
        ),
    )
}

private inline fun Config.sample(body: () -> Long): LongArray {
    val samples = LongArray(iterations)
    for (index in 0 until warmup + iterations) {
        val elapsed = body()
        if (index >= warmup) samples[index - warmup] = elapsed
    }
    return samples
}

private fun Config.run(logn: Int) {
    val degree = if (logn == 9) Degree.FALCON_512 else Degree.FALCON_1024
    val (signingKey, verifyingKey) = keyPair(degree, ByteArray(32) { it.toByte() })
    val reference = signingKey.sign(MESSAGE, randomness = counterBytes(40, 0))
    if (!verifyingKey.verify(reference, MESSAGE)) fail("reference signature")

    var counter = 0L
    emit("keygen", logn, KEYGEN_BATCH, 1, sample {
        val start = System.nanoTime()
        repeat(KEYGEN_BATCH) { encodedKeyPair(degree, counterBytes(32, counter++)) }
        System.nanoTime() - start
    })

    counter = 0L
    emit("sign", logn, SIGN_BATCH, 1, sample {
        var last: Signature? = null
        val start = System.nanoTime()
        repeat(SIGN_BATCH) { last = signingKey.sign(MESSAGE, randomness = counterBytes(40, counter++)) }
        val elapsed = System.nanoTime() - start
        if (!verifyingKey.verify(last!!, MESSAGE)) fail("sign")
        elapsed
    }, "%08x".format(fnv1a(reference.toBytes())))

    emit("verify", logn, VERIFY_BATCH, 1, sample {
        val start = System.nanoTime()
        repeat(VERIFY_BATCH) { if (!verifyingKey.verify(reference, MESSAGE)) fail("verify") }
        System.nanoTime() - start
    })

    val items = (0 until BATCH_ITEMS).map { index ->
        val message = counterBytes(8, index.toLong())
        batchItem(verifyingKey, signingKey.sign(message, randomness = counterBytes(40, index.toLong())), message)
    }
    val batch = items.toBatch()
    emit("batch-verify", logn, BATCH_ITEMS, threads, sample {
        val start = System.nanoTime()
        val results = batch.verifyAll(threads)
        val elapsed = System.nanoTime() - start
        if (!results.all { it }) fail("batch-verify")
        elapsed
    })
}

fun main(arguments: Array<String>) {
    val config = parse(arguments)
    for (logn in config.logns) config.run(logn)
}
