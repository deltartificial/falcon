import Falcon

let (signingKey, verifyingKey) = try SigningKey.generate(degree: .falcon512, seed: [UInt8](repeating: 42, count: 32))
let signature = try signingKey.sign(Array("message".utf8), context: Array("context".utf8))
let valid = try verifyingKey.verify(signature, message: Array("message".utf8), context: Array("context".utf8))
let other = try verifyingKey.verify(signature, message: Array("other".utf8), context: Array("context".utf8))
precondition(valid, "signature rejected")
precondition(!other, "a signature of another message verified")
print("swift: keygen, sign and verify ok")
