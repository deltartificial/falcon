// The calls of bindings/bench.c through the Swift API: best of 5 rounds, microseconds per call.
import Falcon

let rounds = 5
let signIterations = 2000
let verifyIterations = 10000
let message = Array("message".utf8)

func microseconds(_ duration: Duration, _ iterations: Int) -> Double {
    let (seconds, attoseconds) = duration.components
    return (Double(seconds) * 1e6 + Double(attoseconds) / 1e12) / Double(iterations)
}

func run(_ degree: Degree) throws {
    let (signingKey, verifyingKey) = try SigningKey.generate(degree: degree, seed: [UInt8](repeating: 0, count: 32))
    var randomness = [UInt8](repeating: 0, count: 40)
    var signature = Signature([])
    var signBest = Double.infinity, verifyBest = Double.infinity
    let clock = ContinuousClock()
    for _ in 0..<rounds {
        let sign = try clock.measure {
            for index in 0..<signIterations {
                randomness[0] = UInt8(truncatingIfNeeded: index)
                randomness[1] = UInt8(truncatingIfNeeded: index >> 8)
                signature = try signingKey.sign(message, randomness: randomness)
            }
        }
        let verify = try clock.measure {
            for _ in 0..<verifyIterations {
                let valid = try verifyingKey.verify(signature, message: message)
                precondition(valid)
            }
        }
        signBest = min(signBest, microseconds(sign, signIterations))
        verifyBest = min(verifyBest, microseconds(verify, verifyIterations))
    }
    let name = "Falcon-\(degree.rawValue)".padding(13)
    print("\(name)sign \(format(signBest)) us   verify \(format(verifyBest)) us")
}

func format(_ value: Double) -> String {
    let hundredths = Int((value * 100).rounded())
    let fraction = hundredths % 100
    return "\(hundredths / 100).\(fraction < 10 ? "0" : "")\(fraction)"
}

extension String {
    func padding(_ width: Int) -> String { self + String(repeating: " ", count: max(width - count, 0)) }
}

try run(.falcon512)
try run(.falcon1024)
