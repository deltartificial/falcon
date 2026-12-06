// SHA3-256 and SHAKE256 (FIPS 202) for the vectors: CryptoKit has neither on every platform.

private let roundConstants: [UInt64] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808A, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808B, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008A, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000A,
    0x0000_0000_8000_808B, 0x8000_0000_0000_008B, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800A, 0x8000_0000_8000_000A,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
]
private let rotations = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]
private let lanes = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]

private func rotate(_ value: UInt64, _ count: Int) -> UInt64 { (value << count) | (value >> (64 - count)) }

private func permute(_ state: inout [UInt64]) {
    var columns = [UInt64](repeating: 0, count: 5)
    for constant in roundConstants {
        for x in 0..<5 {
            columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
        }
        for x in 0..<5 {
            let theta = columns[(x + 4) % 5] ^ rotate(columns[(x + 1) % 5], 1)
            for y in stride(from: 0, to: 25, by: 5) { state[y + x] ^= theta }
        }
        var current = state[1]
        for (lane, rotation) in zip(lanes, rotations) {
            (state[lane], current) = (rotate(current, rotation), state[lane])
        }
        for y in stride(from: 0, to: 25, by: 5) {
            let row = Array(state[y..<y + 5])
            for x in 0..<5 { state[y + x] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5]) }
        }
        state[0] ^= constant
    }
}

private func sponge(rate: Int, padding: UInt8, input: [UInt8], length: Int) -> [UInt8] {
    var state = [UInt64](repeating: 0, count: 25)
    func xor(_ byte: UInt8, at position: Int) { state[position / 8] ^= UInt64(byte) << (8 * (position % 8)) }
    var position = 0
    for byte in input {
        xor(byte, at: position)
        position += 1
        if position == rate {
            permute(&state)
            position = 0
        }
    }
    xor(padding, at: position)
    xor(0x80, at: rate - 1)
    permute(&state)
    var output: [UInt8] = []
    while true {
        for index in 0..<rate {
            if output.count == length { return output }
            output.append(UInt8(truncatingIfNeeded: state[index / 8] >> (8 * (index % 8))))
        }
        permute(&state)
    }
}

func sha3_256(_ input: [UInt8]) -> [UInt8] { sponge(rate: 136, padding: 0x06, input: input, length: 32) }

func shake256(_ input: [UInt8], length: Int) -> [UInt8] { sponge(rate: 136, padding: 0x1F, input: input, length: length) }
