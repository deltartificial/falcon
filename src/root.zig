const std = @import("std");

pub const params = @import("params.zig");
pub const codec = @import("codec.zig");
pub const mq = @import("mq.zig");
pub const hash = @import("hash.zig");
pub const prng = @import("prng.zig");
pub const keygen = @import("keygen.zig");
pub const sign = @import("sign.zig");
pub const verify = @import("verify.zig");
/// Fault injection, present only when built with `fault_options.enabled` (tests and `dst/`).
pub const fault = if (@import("fault_options").enabled) @import("fault.zig") else struct {};
pub const batch = @import("batch.zig");
const shake = @import("shake.zig");

pub const HashIdentifier = hash.HashIdentifier;
pub const KeygenScratch = keygen.Scratch;
pub const SigningKey = sign.SigningKey;
pub const ExpandedSigningKey = sign.ExpandedSigningKey;
pub const VerifyingKey = verify.VerifyingKey;
pub const generate = keygen.generate;
pub const verifyBatch = batch.verifyBatch;

pub const logn_512 = params.logn_512;
pub const logn_1024 = params.logn_1024;
pub const seed_size = params.seed_size;
pub const randomness_size = sign.randomness_size;
pub const signingKeySize = params.signingKeySize;
pub const verifyingKeySize = params.verifyingKeySize;
pub const signatureSize = params.signatureSize;

test {
    std.testing.refAllDecls(@This());
    _ = shake;
}

const known_answers = @embedFile("vectors/kat.txt");

var kat_scratch: keygen.Scratch = undefined;
var kat_signing_key: sign.SigningKey = undefined;
var kat_expanded_key: sign.ExpandedSigningKey = undefined;

fn katRun(logn: u32, index: u32, digest: *[32]u8) !void {
    var seed: [5]u8 = undefined;
    seed[0] = @intCast(logn);
    std.mem.writeInt(u32, seed[1..5], index, .little);
    var stream = prng.Prng.init(&seed);
    var keygen_seed: [seed_size]u8 = undefined;
    var signing_seed: [randomness_size]u8 = undefined;
    stream.nextBytes(&keygen_seed);
    stream.nextBytes(&signing_seed);
    var signing_key_bytes: [signingKeySize(logn_1024)]u8 = undefined;
    var verifying_key_bytes: [verifyingKeySize(logn_1024)]u8 = undefined;
    var signature: [signatureSize(logn_1024)]u8 = undefined;
    const sk = signing_key_bytes[0..signingKeySize(logn)];
    const vk = verifying_key_bytes[0..verifyingKeySize(logn)];
    const sig = signature[0..signatureSize(logn)];
    generate(logn, &keygen_seed, sk, vk, &kat_scratch);
    try kat_signing_key.init(sk);
    var prehashed: [32]u8 = undefined;
    std.crypto.hash.sha3.Sha3_256.hash("message", &prehashed, .{});
    const id = if (index % 2 == 0) HashIdentifier.raw else HashIdentifier.sha3_256;
    const message: []const u8 = if (index % 2 == 0) "message" else &prehashed;
    try kat_signing_key.sign(&signing_seed, "domain", id, message, sig);
    var signature_along_tree: [signatureSize(logn_1024)]u8 = undefined;
    try kat_expanded_key.init(sk);
    try kat_expanded_key.sign(&signing_seed, "domain", id, message, signature_along_tree[0..sig.len]);
    try std.testing.expectEqualSlices(u8, sig, signature_along_tree[0..sig.len]);
    const verifying_key = try VerifyingKey.decode(vk);
    try std.testing.expect(try verifying_key.verify(sig, "domain", id, message));
    var sha3 = std.crypto.hash.sha3.Sha3_256.init(.{});
    sha3.update(sk);
    sha3.update(vk);
    sha3.update(sig);
    sha3.final(digest);
}

test "known answers end to end: keygen, sign and verify, logn 2 to 10" {
    var lines = std.mem.tokenizeScalar(u8, known_answers, '\n');
    var checked: usize = 0;
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        const logn = try std.fmt.parseInt(u32, fields.next().?, 10);
        const index = try std.fmt.parseInt(u32, fields.next().?, 10);
        var expected: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected, fields.next().?);
        var digest: [32]u8 = undefined;
        try katRun(logn, index, &digest);
        try std.testing.expectEqualSlices(u8, &expected, &digest);
        checked += 1;
    }
    try std.testing.expectEqual(@as(usize, 90), checked);
}
