const std = @import("std");
const params = @import("../params.zig");
const hash = @import("../hash.zig");
const SigningKey = @import("../sign.zig").SigningKey;

const Shake256 = std.crypto.hash.sha3.Shake256;
const Sha3_256 = std.crypto.hash.sha3.Sha3_256;

const signing_keys = @embedFile("vectors/signing_keys.bin");
const kat_signatures = @embedFile("vectors/kat_signatures.bin");
const extra_signatures = @embedFile("vectors/extra_signatures.bin");
/// "logn index SHA3-256(signing key || verifying key || signature)" for each (logn, index).
const kat_digests = @embedFile("vectors/kat.txt");
/// "logn SHA3-256(64 concatenated signatures)" made with the first key of each degree.
const bulk_digests = @embedFile("vectors/bulk.txt");
const vectors_per_degree: u32 = 10;

var key: SigningKey = undefined;

const Vector = struct {
    logn: u32,
    index: u32,
    signing_key: []const u8,
};

const VectorIterator = struct {
    logn: u32 = params.logn_min,
    index: u32 = 0,
    offset: usize = 0,

    fn next(self: *VectorIterator) ?Vector {
        if (self.logn > params.logn_max) return null;
        const size = params.signingKeySize(self.logn);
        const vector: Vector = .{
            .logn = self.logn,
            .index = self.index,
            .signing_key = signing_keys[self.offset..][0..size],
        };
        self.offset += size;
        self.index += 1;
        if (self.index == vectors_per_degree) {
            self.index = 0;
            self.logn += 1;
        }
        return vector;
    }
};

const DigestLine = struct {
    logn: u32,
    index: u32,
    digest: [32]u8,
};

/// Parses "logn index digest", or "logn digest" with index 0 when `indexed` is false.
fn parseDigestLine(line: []const u8, indexed: bool) !DigestLine {
    var fields = std.mem.tokenizeScalar(u8, line, ' ');
    var result: DigestLine = undefined;
    result.logn = try std.fmt.parseInt(u32, fields.next().?, 10);
    result.index = if (indexed) try std.fmt.parseInt(u32, fields.next().?, 10) else 0;
    const digest = try std.fmt.hexToBytes(&result.digest, fields.next().?);
    std.debug.assert(digest.len == result.digest.len);
    std.debug.assert(fields.next() == null);
    return result;
}

fn expectDigestLine(line: ?[]const u8, indexed: bool, vector: Vector, actual: *const [32]u8) !void {
    const expected = try parseDigestLine(line.?, indexed);
    try std.testing.expectEqual(vector.logn, expected.logn);
    try std.testing.expectEqual(vector.index, expected.index);
    try std.testing.expectEqualSlices(u8, &expected.digest, actual);
}

test "fn-dsa known-answer vectors, logn 2 to 10, raw and SHA3-256 pre-hashed" {
    var iterator: VectorIterator = .{};
    var lines = std.mem.tokenizeScalar(u8, kat_digests, '\n');
    var signature_offset: usize = 0;
    var count: usize = 0;
    while (iterator.next()) |vector| : (count += 1) {
        const index_bytes: [4]u8 = @bitCast(std.mem.nativeToLittle(u32, vector.index));
        var shake = Shake256.init(.{});
        shake.update(&.{@intCast(vector.logn)});
        shake.update(&index_bytes);
        var keygen_seed: [32]u8 = undefined;
        var randomness: [40]u8 = undefined;
        shake.squeeze(&keygen_seed);
        shake.squeeze(&randomness);

        try key.init(vector.signing_key);
        try std.testing.expectEqual(vector.logn, key.degreeLog());
        var verifying_key: [params.verifyingKeySize(params.logn_max)]u8 = undefined;
        const verifying = verifying_key[0..key.verifyingKeyLength()];
        try key.toVerifyingKey(verifying);
        var hashed_verifying_key: [params.hashed_key_size]u8 = undefined;
        hash.hashVerifyingKey(verifying, &hashed_verifying_key);
        try std.testing.expectEqualSlices(u8, &key.hashed_verifying_key, &hashed_verifying_key);

        var signature_buffer: [params.signatureSize(params.logn_max)]u8 = undefined;
        const signature = signature_buffer[0..key.signatureLength()];
        if (vector.index & 1 == 0) {
            try key.sign(&randomness, "domain", .raw, "message", signature);
        } else {
            var prehash: [32]u8 = undefined;
            Sha3_256.hash("message", &prehash, .{});
            try key.sign(&randomness, "domain", .sha3_256, &prehash, signature);
        }
        try std.testing.expectEqualSlices(u8, kat_signatures[signature_offset..][0..signature.len], signature);
        signature_offset += signature.len;

        var digest: [32]u8 = undefined;
        var sha3 = Sha3_256.init(.{});
        sha3.update(vector.signing_key);
        sha3.update(verifying);
        sha3.update(signature);
        sha3.final(&digest);
        try expectDigestLine(lines.next(), true, vector, &digest);
    }
    try std.testing.expectEqual(@as(usize, 90), count);
    try std.testing.expectEqual(null, lines.next());
    try std.testing.expectEqual(kat_signatures.len, signature_offset);
}

test "reference vectors with contexts and messages of varied lengths" {
    var iterator: VectorIterator = .{};
    var signature_offset: usize = 0;
    var stream_buffer: [40 + 9 * 28 + 1 + 9 * 100 + 10]u8 = undefined;
    while (iterator.next()) |vector| {
        const context_length = vector.index * 28;
        const message_length = 1 + vector.index * 100 + vector.logn;
        const stream = stream_buffer[0 .. 40 + context_length + message_length];
        var shake = Shake256.init(.{});
        shake.update("extra");
        shake.update(&.{ @intCast(vector.logn), @intCast(vector.index) });
        shake.squeeze(stream);
        const randomness = stream[0..40];
        const context = stream[40..][0..context_length];
        const message = stream[40 + context_length ..];

        try key.init(vector.signing_key);
        var signature_buffer: [params.signatureSize(params.logn_max)]u8 = undefined;
        const signature = signature_buffer[0..key.signatureLength()];
        if (vector.index % 3 == 1) {
            var prehash: [32]u8 = undefined;
            Sha3_256.hash(message, &prehash, .{});
            try key.sign(randomness, context, .sha3_256, &prehash, signature);
        } else {
            try key.sign(randomness, context, .raw, message, signature);
        }
        try std.testing.expectEqualSlices(u8, extra_signatures[signature_offset..][0..signature.len], signature);
        signature_offset += signature.len;
    }
    try std.testing.expectEqual(extra_signatures.len, signature_offset);
}

test "64 signatures per degree with one key match the reference digest" {
    var iterator: VectorIterator = .{};
    var lines = std.mem.tokenizeScalar(u8, bulk_digests, '\n');
    while (iterator.next()) |vector| {
        if (vector.index != 0) continue;
        try key.init(vector.signing_key);
        var all = Sha3_256.init(.{});
        var counter: u32 = 0;
        while (counter < 64) : (counter += 1) {
            const counter_bytes: [4]u8 = @bitCast(std.mem.nativeToLittle(u32, counter));
            var randomness: [40]u8 = undefined;
            var shake = Shake256.init(.{});
            shake.update("bulk");
            shake.update(&.{@intCast(vector.logn)});
            shake.update(&counter_bytes);
            shake.squeeze(&randomness);
            const message = "bulk message " ++ [_]u8{0} ** 4;
            var message_buffer = message.*;
            @memcpy(message_buffer[13..17], &counter_bytes);
            var signature_buffer: [params.signatureSize(params.logn_max)]u8 = undefined;
            const signature = signature_buffer[0..key.signatureLength()];
            try key.sign(&randomness, "", .raw, &message_buffer, signature);
            all.update(signature);
        }
        var digest: [32]u8 = undefined;
        all.final(&digest);
        try expectDigestLine(lines.next(), false, vector, &digest);
    }
    try std.testing.expectEqual(null, lines.next());
}

test "malformed inputs are rejected" {
    var iterator: VectorIterator = .{};
    const vector = iterator.next().?;
    try std.testing.expectError(error.InvalidSigningKey, key.init(vector.signing_key[0 .. vector.signing_key.len - 1]));
    var corrupted: [params.signingKeySize(params.logn_min)]u8 = undefined;
    @memcpy(&corrupted, vector.signing_key);
    corrupted[0] = 0x40 | params.logn_min;
    try std.testing.expectError(error.InvalidSigningKey, key.init(&corrupted));
    try key.init(vector.signing_key);
    const randomness = [_]u8{0} ** 40;
    var signature: [params.signatureSize(params.logn_min)]u8 = undefined;
    try std.testing.expectError(error.InvalidSignatureLength, key.sign(&randomness, "", .raw, "m", signature[1..]));
    const long_context = [_]u8{0} ** 256;
    try std.testing.expectError(error.ContextTooLong, key.sign(&randomness, &long_context, .raw, "m", &signature));
    var verifying_key: [3]u8 = undefined;
    try std.testing.expectError(error.InvalidVerifyingKeyLength, key.toVerifyingKey(&verifying_key));
}
