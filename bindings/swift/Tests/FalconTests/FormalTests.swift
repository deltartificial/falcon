import Falcon
import Foundation
import Testing

/// The conformance vectors of the Lean model (vectors/formal, see vectors/README.md): every verdict of the
/// Falcon-512 and Falcon-1024 files. An error (FalconError) is a rejection.
struct FormalTests {
    private func field(_ text: String) -> [UInt8] { text == "-" ? [] : bytes(hex: text) }

    private func verdict(_ fields: [String]) -> Bool {
        let hashID = HashID(rawValue: UInt32(fields[5], radix: 16)!)
        do {
            return try Falcon.verify(verifyingKey: field(fields[6]), signature: Signature(field(fields[7])),
                                     message: field(fields[9]), context: field(fields[8]), hashID: hashID)
        } catch {
            return false
        }
    }

    @Test func formalVectors() throws {
        for logn in [9, 10] {
            let text = String(decoding: try vectorFile("formal/logn\(logn).txt"), as: UTF8.self)
            let lines = text.split(separator: "\n").map { $0.split(separator: " ").map(String.init) }
            var accepted = 0
            for fields in lines {
                #expect(fields.count == 10)
                let result = verdict(fields)
                #expect(result == (fields[1] == "accept"), "logn \(logn) \(fields[0])")
                if result { accepted += 1 }
            }
            #expect(accepted > 0 && accepted < lines.count)
        }
    }
}
