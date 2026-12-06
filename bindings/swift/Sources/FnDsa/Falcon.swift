import CFalcon
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

/// Length of a key generation seed.
public let seedSize = Int(FALCON_SEED_SIZE)
/// Length of the randomness of one signature.
public let randomnessSize = Int(FALCON_RANDOMNESS_SIZE)
/// Length of the longest context.
public let contextSizeMax = Int(FALCON_CONTEXT_SIZE_MAX)
/// Length of an external μ (`HashID.externalMu`).
public let externalMuSize = Int(FALCON_EXTERNAL_MU_SIZE)

/// FN-DSA-512 or FN-DSA-1024.
public enum Degree: Int, CaseIterable, Sendable {
    case falcon512 = 512
    case falcon1024 = 1024

    var logn: UInt32 { self == .falcon512 ? UInt32(FALCON_LOGN_512) : UInt32(FALCON_LOGN_1024) }

    public var signingKeySize: Int { falcon_signing_key_size(logn) }
    public var verifyingKeySize: Int { falcon_verifying_key_size(logn) }
    public var signatureSize: Int { falcon_signature_size(logn) }

    static func of(length: Int, size: KeyPath<Degree, Int>) -> Degree? {
        allCases.first { $0[keyPath: size] == length }
    }
}

/// How the message is given: raw, pre-hashed by the caller with the hash named, or a 64-byte external μ.
public struct HashID: RawRepresentable, Hashable, Sendable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    public static let raw = HashID(rawValue: FALCON_HASH_RAW)
    public static let sha256 = HashID(rawValue: FALCON_HASH_SHA256)
    public static let sha384 = HashID(rawValue: FALCON_HASH_SHA384)
    public static let sha512 = HashID(rawValue: FALCON_HASH_SHA512)
    public static let sha512_256 = HashID(rawValue: FALCON_HASH_SHA512_256)
    public static let sha3_256 = HashID(rawValue: FALCON_HASH_SHA3_256)
    public static let sha3_384 = HashID(rawValue: FALCON_HASH_SHA3_384)
    public static let sha3_512 = HashID(rawValue: FALCON_HASH_SHA3_512)
    public static let shake128 = HashID(rawValue: FALCON_HASH_SHAKE128)
    public static let shake256 = HashID(rawValue: FALCON_HASH_SHAKE256)
    public static let externalMu = HashID(rawValue: FALCON_HASH_EXTERNAL_MU)
}

/// A status of the C ABI other than `FALCON_OK`.
public enum FalconError: Error, Equatable, Sendable {
    case invalidArgument
    case bufferLength
    case alignment
    case notDecoded
    case invalidSigningKey
    case invalidVerifyingKey
    case invalidSignature
    case contextTooLong
    case invalidMessage
    case signingFailed
    case faultDetected
    case unknown(Int32)

    init(status: Int32) {
        switch status {
        case FALCON_ERROR_INVALID_ARGUMENT: self = .invalidArgument
        case FALCON_ERROR_BUFFER_LENGTH: self = .bufferLength
        case FALCON_ERROR_ALIGNMENT: self = .alignment
        case FALCON_ERROR_NOT_DECODED: self = .notDecoded
        case FALCON_ERROR_INVALID_SIGNING_KEY: self = .invalidSigningKey
        case FALCON_ERROR_INVALID_VERIFYING_KEY: self = .invalidVerifyingKey
        case FALCON_ERROR_INVALID_SIGNATURE: self = .invalidSignature
        case FALCON_ERROR_CONTEXT_TOO_LONG: self = .contextTooLong
        case FALCON_ERROR_INVALID_MESSAGE: self = .invalidMessage
        case FALCON_ERROR_SIGNING_FAILED: self = .signingFailed
        case FALCON_ERROR_FAULT_DETECTED: self = .faultDetected
        default: self = .unknown(status)
        }
    }
}

func check(_ status: Int32) throws {
    if status != FALCON_OK {
        throw FalconError(status: status)
    }
}

func randomBytes(_ count: Int) -> [UInt8] {
    var generator = SystemRandomNumberGenerator()
    var bytes = [UInt8](repeating: 0, count: count)
    bytes.withUnsafeMutableBytes { buffer in
        var offset = 0
        while offset < count {
            let word = generator.next()
            let length = min(MemoryLayout<UInt64>.size, count - offset)
            withUnsafeBytes(of: word) { buffer[offset..<offset + length].copyBytes(from: $0.prefix(length)) }
            offset += length
        }
    }
    return bytes
}

func wipe(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { buffer in
        guard let base = buffer.baseAddress else { return }
        #if canImport(Darwin)
        _ = memset_s(base, buffer.count, 0, buffer.count)
        #else
        explicit_bzero(base, buffer.count)
        #endif
    }
}

/// A copy with a buffer of its own, which `wipe` clears in place.
func ownedCopy(_ bytes: [UInt8]) -> [UInt8] {
    [UInt8](unsafeUninitializedCapacity: bytes.count) { buffer, count in
        count = buffer.initialize(fromContentsOf: bytes)
    }
}

func allocateStorage(_ size: Int32) -> UnsafeMutableRawPointer {
    let storage = UnsafeMutableRawPointer.allocate(byteCount: Int(size), alignment: Int(FALCON_STORAGE_ALIGNMENT))
    storage.initializeMemory(as: UInt8.self, repeating: 0, count: Int(size))
    return storage
}

/// An encoded signature.
public struct Signature: Hashable, Sendable {
    public let bytes: [UInt8]
    public init(_ bytes: [UInt8]) { self.bytes = bytes }
}

/// A decoded verifying key. Verification is thread-safe.
public final class VerifyingKey: Hashable, @unchecked Sendable {
    public let degree: Degree
    /// The encoded key.
    public let bytes: [UInt8]
    let storage: UnsafeMutableRawPointer

    /// Checks and decodes an encoded verifying key.
    public init(_ encoded: [UInt8]) throws {
        guard let degree = Degree.of(length: encoded.count, size: \.verifyingKeySize) else {
            throw FalconError.invalidVerifyingKey
        }
        let storage = allocateStorage(FALCON_DECODED_VERIFYING_KEY_SIZE)
        let status = falcon_verifying_key_decode(storage, Int(FALCON_DECODED_VERIFYING_KEY_SIZE), encoded, encoded.count)
        guard status == FALCON_OK else {
            storage.deallocate()
            throw FalconError(status: status)
        }
        self.degree = degree
        self.storage = storage
        bytes = encoded
    }

    deinit { storage.deallocate() }

    /// True when the signature is valid; throws for a bad argument (context over 255 bytes,
    /// unknown hash id, external μ not 64 bytes).
    public func verify(_ signature: Signature, message: [UInt8], context: [UInt8] = [], hashID: HashID = .raw) throws -> Bool {
        let status = withExtendedLifetime(self) {
            falcon_verify_decoded(storage, signature.bytes, signature.bytes.count, context, context.count,
                                  hashID.rawValue, message, message.count)
        }
        if status == FALCON_ERROR_INVALID_SIGNATURE {
            return false
        }
        try check(status)
        return true
    }

    public static func == (left: VerifyingKey, right: VerifyingKey) -> Bool { left.bytes == right.bytes }
    public func hash(into hasher: inout Hasher) { hasher.combine(bytes) }
}

/// A decoded signing key (120 KiB), wiped by `clear()` or on deinit. Signing is thread-safe, one
/// signature at a time per key.
public final class SigningKey: @unchecked Sendable {
    public let degree: Degree
    private var encoded: [UInt8]
    private let storage: UnsafeMutableRawPointer
    private let lock: Lock

    /// Checks and decodes an encoded signing key.
    public init(_ encoded: [UInt8]) throws {
        guard let degree = Degree.of(length: encoded.count, size: \.signingKeySize) else {
            throw FalconError.invalidSigningKey
        }
        let storage = allocateStorage(FALCON_DECODED_SIGNING_KEY_SIZE)
        let status = falcon_signing_key_decode(storage, Int(FALCON_DECODED_SIGNING_KEY_SIZE), encoded, encoded.count)
        guard status == FALCON_OK else {
            storage.deallocate()
            throw FalconError(status: status)
        }
        self.degree = degree
        self.storage = storage
        self.encoded = ownedCopy(encoded)
        lock = Lock()
    }

    deinit {
        clear()
        storage.deallocate()
        lock.destroy()
    }

    /// A key pair from a 32-byte seed, which must come from a cryptographic random source
    /// (`SystemRandomNumberGenerator` when nil).
    public static func generate(degree: Degree = .falcon512, seed: [UInt8]? = nil) throws -> (SigningKey, VerifyingKey) {
        var encoded = try generateEncoded(degree: degree, seed: seed)
        defer { wipe(&encoded.signingKey) }
        return (try SigningKey(encoded.signingKey), try VerifyingKey(encoded.verifyingKey))
    }

    /// The encoded keys of `generate(degree:seed:)`, not decoded. The caller wipes the signing key
    /// when done with it.
    public static func generateEncoded(degree: Degree = .falcon512, seed: [UInt8]? = nil) throws
        -> (signingKey: [UInt8], verifyingKey: [UInt8])
    {
        let generated = seed == nil
        var seed = seed ?? randomBytes(seedSize)
        defer { if generated { wipe(&seed) } }
        guard seed.count == seedSize else { throw FalconError.invalidArgument }
        let signingKeySize = degree.signingKeySize, verifyingKeySize = degree.verifyingKeySize
        var signingKey = [UInt8](repeating: 0, count: signingKeySize)
        var verifyingKey = [UInt8](repeating: 0, count: verifyingKeySize)
        let scratch = allocateStorage(FALCON_KEYGEN_SCRATCH_SIZE)
        defer { scratch.deallocate() }
        let status = falcon_keygen(degree.logn, seed, &signingKey, signingKeySize, &verifyingKey, verifyingKeySize,
                                   scratch, Int(FALCON_KEYGEN_SCRATCH_SIZE))
        guard status == FALCON_OK else {
            wipe(&signingKey)
            throw FalconError(status: status)
        }
        return (signingKey, verifyingKey)
    }

    /// The encoded key.
    public var bytes: [UInt8] {
        withLock { ownedCopy(encoded) }
    }

    /// The public half of the key.
    public func verifyingKey() throws -> VerifyingKey {
        let size = degree.verifyingKeySize
        var verifyingKey = [UInt8](repeating: 0, count: size)
        try withLock { try check(falcon_signing_key_to_verifying_key(storage, &verifyingKey, size)) }
        return try VerifyingKey(verifyingKey)
    }

    /// Signs the message (raw, pre-hashed or external μ, as `hashID` says) under the context with 40
    /// bytes of fresh randomness (`SystemRandomNumberGenerator` when nil).
    public func sign(_ message: [UInt8], context: [UInt8] = [], hashID: HashID = .raw, randomness: [UInt8]? = nil) throws -> Signature {
        let generated = randomness == nil
        var randomness = randomness ?? randomBytes(randomnessSize)
        defer { if generated { wipe(&randomness) } }
        guard randomness.count == randomnessSize else { throw FalconError.invalidArgument }
        let size = degree.signatureSize
        var signature = [UInt8](repeating: 0, count: size)
        try withLock {
            try check(falcon_sign(storage, randomness, context, context.count, hashID.rawValue, message, message.count,
                                  &signature, size))
        }
        return Signature(signature)
    }

    /// Wipes the key; signing afterwards throws `FalconError.notDecoded`.
    public func clear() {
        withLock {
            _ = falcon_signing_key_clear(storage, Int(FALCON_DECODED_SIGNING_KEY_SIZE))
            wipe(&encoded)
        }
    }

    private func withLock<Result>(_ body: () throws -> Result) rethrows -> Result {
        try withExtendedLifetime(self) {
            lock.lock()
            defer { lock.unlock() }
            return try body()
        }
    }
}

/// Decodes an encoded verifying key and verifies, as `VerifyingKey.verify`.
public func verify(verifyingKey: [UInt8], signature: Signature, message: [UInt8], context: [UInt8] = [],
                   hashID: HashID = .raw) throws -> Bool {
    try VerifyingKey(verifyingKey).verify(signature, message: message, context: context, hashID: hashID)
}

/// One signature of a batch.
public struct BatchItem: Sendable {
    public var key: VerifyingKey
    public var signature: Signature
    public var message: [UInt8]
    public var context: [UInt8]
    public var hashID: HashID

    public init(key: VerifyingKey, signature: Signature, message: [UInt8], context: [UInt8] = [], hashID: HashID = .raw) {
        self.key = key
        self.signature = signature
        self.message = message
        self.context = context
        self.hashID = hashID
    }
}

/// Items prepared once for batch verification: their signatures, contexts and messages copied into
/// one buffer and the C array of items built, so that each `verify(workers:)` is one native call
/// with no copy. The batch holds its keys; later changes to the items do not affect it. Thread-safe.
public final class Batch: @unchecked Sendable {
    public let count: Int
    private let keys: [VerifyingKey]
    private let buffer: UnsafeMutableRawBufferPointer
    private let table: UnsafeMutablePointer<falcon_batch_item>

    public init(_ items: [BatchItem]) {
        let total = items.reduce(0) { $0 + $1.signature.bytes.count + $1.context.count + $1.message.count }
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: max(total, 1), alignment: 1)
        var offset = 0
        func place(_ bytes: [UInt8]) -> UnsafePointer<UInt8> {
            let start = buffer.baseAddress!.advanced(by: offset)
            bytes.withUnsafeBytes { UnsafeMutableRawBufferPointer(start: start, count: bytes.count).copyMemory(from: $0) }
            offset += bytes.count
            return UnsafePointer(start.assumingMemoryBound(to: UInt8.self))
        }
        let table = UnsafeMutablePointer<falcon_batch_item>.allocate(capacity: max(items.count, 1))
        for (index, item) in items.enumerated() {
            (table + index).initialize(to: falcon_batch_item(
                verifying_key: nil, verifying_key_len: 0, decoded_verifying_key: UnsafeRawPointer(item.key.storage),
                signature: place(item.signature.bytes), signature_len: item.signature.bytes.count,
                context: place(item.context), context_len: item.context.count,
                message: place(item.message), message_len: item.message.count, hash_id: item.hashID.rawValue))
        }
        count = items.count
        keys = items.map(\.key)
        self.buffer = buffer
        self.table = table
    }

    deinit {
        table.deallocate()
        buffer.deallocate()
    }

    /// For each item, whether `item.key.verify(...)` would return true (false for any error), on up
    /// to `workers` threads (0: one per CPU, capped at 64).
    public func verify(workers: Int = 0) -> [Bool] {
        guard count > 0 else { return [] }
        var results = [UInt8](repeating: 0, count: count)
        let status = withExtendedLifetime(self) {
            falcon_verify_batch(table, count, &results, UInt32(clamping: workers))
        }
        precondition(status == FALCON_OK)
        return results.map { $0 == 1 }
    }
}

/// For each item, whether `item.key.verify(...)` would return true (false for any error), on up
/// to `workers` threads (0: one per CPU, capped at 64). The same as `Batch(items).verify(workers:)`;
/// keep the `Batch` to verify the items again.
public func verifyBatch(_ items: [BatchItem], workers: Int = 0) -> [Bool] {
    Batch(items).verify(workers: workers)
}

/// A pthread mutex at a stable address.
struct Lock {
    private let mutex: UnsafeMutablePointer<pthread_mutex_t>

    init() {
        mutex = .allocate(capacity: 1)
        mutex.initialize(to: pthread_mutex_t())
        precondition(pthread_mutex_init(mutex, nil) == 0)
    }

    func lock() { precondition(pthread_mutex_lock(mutex) == 0) }
    func unlock() { precondition(pthread_mutex_unlock(mutex) == 0) }

    func destroy() {
        pthread_mutex_destroy(mutex)
        mutex.deallocate()
    }
}
