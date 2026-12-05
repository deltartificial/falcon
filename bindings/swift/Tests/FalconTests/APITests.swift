import Falcon
import Testing

private let message = Array("message".utf8)

struct RoundTripTests {
    @Test func roundTrip() throws {
        for degree in Degree.allCases {
            let (signingKey, verifyingKey) = try SigningKey.generate(degree: degree)
            #expect(signingKey.degree == degree)
            #expect(verifyingKey.degree == degree)
            #expect(verifyingKey.bytes.count == degree.verifyingKeySize)
            #expect(try signingKey.verifyingKey() == verifyingKey)
            let context = Array("context".utf8)
            let signature = try SigningKey(signingKey.bytes).sign(message, context: context)
            #expect(signature.bytes.count == degree.signatureSize)
            #expect(try verifyingKey.verify(signature, message: message, context: context))
            let digest = sha3_256(message)
            let prehashed = try signingKey.sign(digest, hashID: .sha3_256)
            #expect(try verifyingKey.verify(prehashed, message: digest, hashID: .sha3_256))
            let mu = [UInt8](repeating: 0, count: externalMuSize)
            let external = try signingKey.sign(mu, hashID: .externalMu)
            #expect(try verifyingKey.verify(external, message: mu, hashID: .externalMu))
        }
    }

    @Test func deterministic() throws {
        let seed = (0..<32).map(UInt8.init), randomness = (0..<40).map(UInt8.init)
        let first = try SigningKey.generate(seed: seed).0, second = try SigningKey.generate(seed: seed).0
        #expect(first.bytes == second.bytes)
        let encoded = try SigningKey.generateEncoded(seed: seed)
        #expect(encoded.signingKey == first.bytes)
        #expect(try encoded.verifyingKey == first.verifyingKey().bytes)
        #expect(try first.sign(message, randomness: randomness) == second.sign(message, randomness: randomness))
    }
}

struct NegativeTests {
    let signingKey: SigningKey
    let verifyingKey: VerifyingKey
    let signature: Signature

    init() throws {
        (signingKey, verifyingKey) = try SigningKey.generate()
        signature = try signingKey.sign(message)
    }

    @Test func rejectedSignatures() throws {
        var altered = signature.bytes
        altered[altered.count / 2] ^= 0x10
        let other = try SigningKey.generate().1
        #expect(try verifyingKey.verify(signature, message: Array("other".utf8)) == false)
        #expect(try verifyingKey.verify(signature, message: message, context: Array("x".utf8)) == false)
        #expect(try other.verify(signature, message: message) == false)
        #expect(try verifyingKey.verify(Signature(altered), message: message) == false)
        #expect(try verifyingKey.verify(Signature(Array(signature.bytes.dropFirst())), message: message) == false)
        #expect(try verifyingKey.verify(Signature([]), message: message) == false)
    }

    @Test func badArguments() throws {
        let longContext = [UInt8](repeating: 0, count: 256)
        #expect(throws: FalconError.contextTooLong) { try verifyingKey.verify(signature, message: message, context: longContext) }
        #expect(throws: FalconError.invalidArgument) { try verifyingKey.verify(signature, message: message, hashID: HashID(rawValue: 0x42)) }
        #expect(throws: FalconError.invalidMessage) { try verifyingKey.verify(signature, message: message, hashID: .externalMu) }
        #expect(throws: FalconError.contextTooLong) { try signingKey.sign(message, context: longContext) }
        #expect(throws: FalconError.invalidMessage) { try signingKey.sign(Array("short".utf8), hashID: .externalMu) }
        #expect(throws: FalconError.invalidVerifyingKey) { try VerifyingKey(Array(verifyingKey.bytes.dropFirst())) }
        #expect(throws: FalconError.invalidVerifyingKey) { try VerifyingKey([UInt8](repeating: 0, count: Degree.falcon512.verifyingKeySize)) }
        #expect(throws: FalconError.invalidSigningKey) { try SigningKey(Array(signingKey.bytes.dropFirst())) }
        var bad = signingKey.bytes
        bad[0] ^= 0xFF
        #expect(throws: FalconError.invalidSigningKey) { try SigningKey(bad) }
        #expect(throws: FalconError.invalidArgument) { try signingKey.sign(message, randomness: [UInt8](repeating: 0, count: 39)) }
        #expect(throws: FalconError.invalidArgument) { try SigningKey.generate(seed: [UInt8](repeating: 0, count: 31)) }
        #expect(throws: FalconError.invalidArgument) { try SigningKey.generateEncoded(seed: [UInt8](repeating: 0, count: 31)) }
    }

    @Test func cleared() throws {
        let key = try SigningKey(signingKey.bytes)
        _ = try key.sign(message)
        key.clear()
        #expect(throws: FalconError.notDecoded) { try key.sign(message) }
        #expect(key.bytes == [UInt8](repeating: 0, count: signingKey.bytes.count))
    }
}

struct BatchTests {
    @Test func batchEqualsOneByOne() throws {
        var items: [BatchItem] = []
        for degree in Degree.allCases {
            let (signingKey, verifyingKey) = try SigningKey.generate(degree: degree)
            let other = try SigningKey.generate(degree: degree).1
            for index in 0..<4 {
                let context = [UInt8](repeating: 0, count: index), message = randomBytes(10 + index)
                let signature = try signingKey.sign(message, context: context)
                var altered = signature.bytes
                altered[altered.count / 2] ^= 0x10
                items += [
                    BatchItem(key: verifyingKey, signature: signature, message: message, context: context),
                    BatchItem(key: verifyingKey, signature: Signature(altered), message: message, context: context),
                    BatchItem(key: other, signature: signature, message: message, context: context),
                    BatchItem(key: verifyingKey, signature: signature, message: message, context: Array("wrong".utf8)),
                    BatchItem(key: verifyingKey, signature: Signature(Array(signature.bytes.dropFirst())), message: message, context: context),
                    BatchItem(key: verifyingKey, signature: signature, message: message, context: context, hashID: .externalMu),
                    BatchItem(key: verifyingKey, signature: signature, message: message, context: [UInt8](repeating: 0, count: 256)),
                ]
            }
        }
        items = Array(Array(repeating: items, count: 5).joined().prefix(300))
        let expected = items.map { item in
            (try? item.key.verify(item.signature, message: item.message, context: item.context, hashID: item.hashID)) ?? false
        }
        #expect(expected.contains(true))
        #expect(expected.contains(false))
        for workers in [0, 1, 2, 7, 64] {
            for count in [0, 1, 9, 100, items.count] {
                #expect(verifyBatch(Array(items.prefix(count)), workers: workers) == Array(expected.prefix(count)), "\(workers) \(count)")
            }
        }
        let batch = Batch(items)
        #expect(batch.count == items.count)
        for workers in [0, 1, 3] {
            #expect(batch.verify(workers: workers) == expected)
        }
        #expect(Batch([]).verify().isEmpty)
    }
}
