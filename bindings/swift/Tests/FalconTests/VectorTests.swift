import Falcon
import Foundation
import Testing

private let vectorsPerDegree = 10
private let bulkSignatures = 64
private let domain = Array("domain".utf8)

private extension Degree {
    var logn: UInt8 { self == .falcon512 ? 9 : 10 }
}

private func rows(_ name: String, _ degree: Degree) throws -> [[String]] {
    let text = String(decoding: try vectorFile(name), as: UTF8.self)
    return text.split(separator: "\n").map { $0.split(separator: " ").map(String.init) }.filter { $0[0] == "\(degree.logn)" }
}

private func knownAnswerStream(_ degree: Degree, _ index: Int) -> [UInt8] {
    shake256([degree.logn] + littleEndian(UInt32(index)), length: 32 + 40)
}

private func knownAnswerMessage(_ index: Int) -> (HashID, [UInt8]) {
    index % 2 == 0 ? (.raw, Array("message".utf8)) : (.sha3_256, sha3_256(Array("message".utf8)))
}

/// Item of a file of known answers for logn 2 to 10, where the two supported degrees come last.
private func tail(_ data: [UInt8], _ degree: Degree, _ index: Int, _ size: KeyPath<Degree, Int>) -> [UInt8] {
    var end = data.count
    if degree == .falcon512 {
        end -= vectorsPerDegree * Degree.falcon1024[keyPath: size]
    }
    let start = end - (vectorsPerDegree - index) * degree[keyPath: size]
    return Array(data[start..<start + degree[keyPath: size]])
}

private func extraSignature(_ key: SigningKey, _ index: Int) throws -> Signature {
    let logn = key.degree.logn
    let contextLength = index * 28, messageLength = 1 + index * 100 + Int(logn)
    let stream = shake256(Array("extra".utf8) + [logn, UInt8(index)], length: 40 + contextLength + messageLength)
    let randomness = Array(stream[0..<40]), context = Array(stream[40..<40 + contextLength])
    let message = Array(stream[(40 + contextLength)...])
    if index % 3 == 1 {
        return try key.sign(sha3_256(message), context: context, hashID: .sha3_256, randomness: randomness)
    }
    return try key.sign(message, context: context, randomness: randomness)
}

struct VectorTests {
    @Test func keygen() throws {
        for degree in Degree.allCases {
            for row in try rows("keygen.txt", degree) {
                let seed = Array(knownAnswerStream(degree, Int(row[1])!)[0..<32])
                let (signingKey, verifyingKey) = try SigningKey.generate(degree: degree, seed: seed)
                #expect(hex(signingKey.bytes) == row[2])
                #expect(hex(verifyingKey.bytes) == row[3])
                let encoded = try SigningKey.generateEncoded(degree: degree, seed: seed)
                #expect(hex(encoded.signingKey) == row[2])
                #expect(hex(encoded.verifyingKey) == row[3])
            }
        }
    }

    @Test func verify() throws {
        for degree in Degree.allCases {
            for row in try rows("verify.txt", degree) {
                let (hashID, message) = knownAnswerMessage(Int(row[1])!)
                let encoded = bytes(hex: row[2]), signature = Signature(bytes(hex: row[3]))
                let key = try VerifyingKey(encoded)
                #expect(try key.verify(signature, message: message, context: domain, hashID: hashID))
                #expect(try Falcon.verify(verifyingKey: encoded, signature: signature, message: message, context: domain, hashID: hashID))
                #expect(try key.verify(signature, message: Array("other".utf8), context: domain, hashID: hashID) == false)
            }
        }
    }

    @Test func knownAnswers() throws {
        let signingKeys = try vectorFile("signing_keys.bin")
        let signatures = try vectorFile("kat_signatures.bin")
        let extras = try vectorFile("extra_signatures.bin")
        for degree in Degree.allCases {
            for row in try rows("kat.txt", degree) {
                let index = Int(row[1])!
                let stream = knownAnswerStream(degree, index)
                let (signingKey, verifyingKey) = try SigningKey.generate(degree: degree, seed: Array(stream[0..<32]))
                #expect(signingKey.bytes == tail(signingKeys, degree, index, \.signingKeySize))
                let (hashID, message) = knownAnswerMessage(index)
                let signature = try signingKey.sign(message, context: domain, hashID: hashID, randomness: Array(stream[32...]))
                #expect(signature.bytes == tail(signatures, degree, index, \.signatureSize))
                #expect(hex(sha3_256(signingKey.bytes + verifyingKey.bytes + signature.bytes)) == row[2])
                #expect(try extraSignature(signingKey, index).bytes == tail(extras, degree, index, \.signatureSize))
            }
        }
    }

    @Test func bulk() throws {
        for degree in Degree.allCases {
            let (signingKey, _) = try SigningKey.generate(degree: degree, seed: Array(knownAnswerStream(degree, 0)[0..<32]))
            var signatures: [UInt8] = []
            for counter in 0..<UInt32(bulkSignatures) {
                let randomness = shake256(Array("bulk".utf8) + [degree.logn] + littleEndian(counter), length: 40)
                let message = Array("bulk message ".utf8) + littleEndian(counter)
                signatures += try signingKey.sign(message, randomness: randomness).bytes
            }
            #expect(try hex(sha3_256(signatures)) == rows("bulk.txt", degree)[0][1])
        }
    }
}
