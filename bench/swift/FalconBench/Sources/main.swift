// The Swift harness of docs/BENCH.md: the package of bindings/swift. Key generation returns the
// encoded keys (generateEncoded); batch verification verifies a Batch prepared once.
import Falcon
#if canImport(Glibc)
import Glibc
#else
import Darwin
#endif

let keygenBatch = 1
let signBatch = 16
let verifyBatch = 128
let batchItems = 512
let message = Array("message".utf8)

var logns = [9, 10]
var iterations = 30
var warmup = 3
var threads = 0

func fail(_ what: String) -> Never {
    fputs("bench-swift: \(what)\n", stderr)
    exit(1)
}

func number(_ value: String) -> Int {
    guard let parsed = Int(value), parsed >= 0 else { fail("bad number \(value)") }
    return parsed
}

let arguments = Array(CommandLine.arguments.dropFirst())
if arguments.count % 2 != 0 { fail("missing argument value") }
for index in stride(from: 0, to: arguments.count, by: 2) {
    let value = arguments[index + 1]
    switch arguments[index] {
    case "--params":
        switch value {
        case "512": logns = [9]
        case "1024": logns = [10]
        case "all": logns = [9, 10]
        default: fail("--params is 512, 1024 or all")
        }
    case "--iterations": iterations = number(value)
    case "--warmup": warmup = number(value)
    case "--threads": threads = number(value)
    default: fail("unknown argument \(arguments[index])")
    }
}
if iterations < 1 { fail("--iterations is at least 1") }

let clock = ContinuousClock()

func nanoseconds(since start: ContinuousClock.Instant) -> Int64 {
    let (seconds, attoseconds) = (clock.now - start).components
    return seconds * 1_000_000_000 + attoseconds / 1_000_000_000
}

func counterBytes(_ size: Int, _ counter: UInt64) -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: size)
    for index in 0..<8 { bytes[index] = UInt8(truncatingIfNeeded: counter >> (8 * UInt64(index))) }
    return bytes
}

func fnv1a(_ bytes: [UInt8]) -> UInt32 {
    bytes.reduce(UInt32(0x811c_9dc5)) { state, byte in (state ^ UInt32(byte)) &* 0x0100_0193 }
}

func emit(_ op: String, _ logn: Int, _ batch: Int, _ opThreads: Int, _ samples: [Int64], _ check: UInt32? = nil) {
    let sorted = samples.sorted()
    let count = sorted.count
    let middle = count % 2 == 1 ? Double(sorted[count / 2]) : (Double(sorted[count / 2 - 1]) + Double(sorted[count / 2])) / 2
    let median = middle / Double(batch)
    var line = "{\"lang\":\"swift\",\"op\":\"\(op)\",\"logn\":\(logn),\"iterations\":\(iterations),\"batch\":\(batch)," +
        "\"threads\":\(opThreads),\"median_ns\":\(fixed(median)),\"min_ns\":\(fixed(Double(sorted[0]) / Double(batch)))," +
        "\"ops_per_s\":\(fixed(1e9 / median))"
    if let check {
        let hex = String(check, radix: 16)
        line += ",\"check\":\"\(String(repeating: "0", count: 8 - hex.count) + hex)\""
    }
    print(line + "}")
    fflush(stdout)
}

func fixed(_ value: Double) -> String {
    let tenths = Int64((value * 10).rounded())
    return "\(tenths / 10).\(tenths % 10)"
}

func sample(_ body: () throws -> Int64) rethrows -> [Int64] {
    var samples: [Int64] = []
    for index in 0..<(warmup + iterations) {
        let elapsed = try body()
        if index >= warmup { samples.append(elapsed) }
    }
    return samples
}

func run(_ logn: Int) throws {
    let degree: Degree = logn == 9 ? .falcon512 : .falcon1024
    let (signingKey, verifyingKey) = try SigningKey.generate(degree: degree, seed: (0..<32).map { UInt8($0) })
    let reference = try signingKey.sign(message, randomness: counterBytes(40, 0))
    guard try verifyingKey.verify(reference, message: message) else { fail("reference signature") }

    var counter: UInt64 = 0
    emit("keygen", logn, keygenBatch, 1, try sample {
        let start = clock.now
        for _ in 0..<keygenBatch {
            _ = try SigningKey.generateEncoded(degree: degree, seed: counterBytes(32, counter))
            counter += 1
        }
        return nanoseconds(since: start)
    })

    counter = 0
    emit("sign", logn, signBatch, 1, try sample {
        var last = reference
        let start = clock.now
        for _ in 0..<signBatch {
            last = try signingKey.sign(message, randomness: counterBytes(40, counter))
            counter += 1
        }
        let elapsed = nanoseconds(since: start)
        guard try verifyingKey.verify(last, message: message) else { fail("sign") }
        return elapsed
    }, fnv1a(reference.bytes))

    emit("verify", logn, verifyBatch, 1, try sample {
        let start = clock.now
        for _ in 0..<verifyBatch {
            guard try verifyingKey.verify(reference, message: message) else { fail("verify") }
        }
        return nanoseconds(since: start)
    })

    let items = try (0..<batchItems).map { index -> BatchItem in
        let itemMessage = counterBytes(8, UInt64(index))
        let signature = try signingKey.sign(itemMessage, randomness: counterBytes(40, UInt64(index)))
        return BatchItem(key: verifyingKey, signature: signature, message: itemMessage)
    }
    let batch = Batch(items)
    emit("batch-verify", logn, batchItems, threads, sample {
        let start = clock.now
        let results = batch.verify(workers: threads)
        let elapsed = nanoseconds(since: start)
        if !results.allSatisfy({ $0 }) { fail("batch-verify") }
        return elapsed
    })
}

for logn in logns {
    do {
        try run(logn)
    } catch {
        fail("\(error)")
    }
}
