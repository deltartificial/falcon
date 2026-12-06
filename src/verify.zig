const std = @import("std");
const params = @import("params.zig");
const codec = @import("codec.zig");
const mq = @import("mq.zig");
const hash = @import("hash.zig");

pub const Error = error{ InvalidKey, ContextTooLong, InvalidExternalMu };

const header_logn_mask: u8 = 0x0F;
const header_kind_mask: u8 = 0xF0;
const signature_header_base: u32 = 0x30;
const nonce_offset: usize = 1;
const body_offset: usize = nonce_offset + params.nonce_size;

pub const VerifyingKey = struct {
    logn: u32,
    h: [params.n_max]u16,
    hashed_key: [params.hashed_key_size]u8,

    pub fn decode(bytes: []const u8) Error!VerifyingKey {
        if (bytes.len == 0) return error.InvalidKey;
        const header = bytes[0];
        if (header & header_kind_mask != 0) return error.InvalidKey;
        const logn: u32 = header & header_logn_mask;
        if (logn < params.logn_min or logn > params.logn_max) return error.InvalidKey;
        if (bytes.len != params.verifyingKeySize(logn)) return error.InvalidKey;
        var key: VerifyingKey = .{ .logn = logn, .h = undefined, .hashed_key = undefined };
        const n = params.degree(logn);
        _ = codec.modqDecode(bytes[1..], key.h[0..n]) orelse return error.InvalidKey;
        mq.externalToInternal(logn, key.h[0..n]);
        hash.hashVerifyingKey(bytes, &key.hashed_key);
        std.debug.assert(key.logn == logn);
        return key;
    }

    pub fn verify(
        self: *const VerifyingKey,
        signature: []const u8,
        context: []const u8,
        id: hash.HashIdentifier,
        message: []const u8,
    ) Error!bool {
        if (context.len > params.context_size_max) return error.ContextTooLong;
        var mu: [params.mu_size]u8 = undefined;
        if (id.isExternalMu()) {
            if (message.len != params.mu_size) return error.InvalidExternalMu;
            @memcpy(&mu, message);
        } else {
            hash.computeMu(&self.hashed_key, context, id, message, &mu);
        }
        return self.verifyMu(signature, &mu);
    }

    pub fn verifyMu(self: *const VerifyingKey, signature: []const u8, mu: *const [params.mu_size]u8) bool {
        const logn = self.logn;
        const n = params.degree(logn);
        std.debug.assert(logn >= params.logn_min);
        if (signature.len != params.signatureSize(logn)) return false;
        if (signature[0] != signature_header_base + logn) return false;
        var s2: [params.n_max]i16 = undefined;
        var target: [params.n_max]u16 = undefined;
        var product: [params.n_max]u16 = undefined;
        // Groups of s2 are decoded between the blocks of hashToPoint, a scalar chain the core runs
        // beside the next permutation; whatever is left is decoded and checked after.
        var decoder = codec.CompressedDecoder.init(signature[body_offset..], s2[0..n]);
        hash.hashToPointWith(signature[nonce_offset..body_offset], mu, target[0..n], &decoder);
        if (!decoder.finish()) return false;
        const norm_s2 = mq.signedSquaredNorm(logn, s2[0..n]);
        mq.externalToInternal(logn, target[0..n]);
        mq.signedToInternal(logn, s2[0..n], product[0..n]);
        mq.toNtt(logn, product[0..n]);
        mq.multiplyNtt(logn, product[0..n], self.h[0..n]);
        mq.fromNtt(logn, product[0..n]);
        mq.subtractInternal(logn, target[0..n], product[0..n]);
        mq.internalToExternal(logn, target[0..n]);
        const norm_s1 = mq.squaredNormBounded(logn, target[0..n]);
        if (norm_s1 >= 0 -% norm_s2) return false;
        return norm_s1 + norm_s2 <= mq.squared_norm_bound[logn];
    }
};

const vectors = @embedFile("vectors/verify.txt");

fn hexDecode(comptime capacity: usize, text: []const u8, out: *[capacity]u8) []u8 {
    std.debug.assert(text.len % 2 == 0);
    std.debug.assert(text.len / 2 <= capacity);
    return std.fmt.hexToBytes(out, text) catch unreachable;
}

test "verifies the reference signatures and rejects altered ones" {
    var lines = std.mem.tokenizeScalar(u8, vectors, '\n');
    var checked: usize = 0;
    var key_buffer: [params.verifyingKeySize(params.logn_max)]u8 = undefined;
    var signature_buffer: [params.signatureSize(params.logn_max)]u8 = undefined;
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        _ = fields.next().?;
        const index = try std.fmt.parseInt(u32, fields.next().?, 10);
        const key_bytes = hexDecode(key_buffer.len, fields.next().?, &key_buffer);
        const signature = hexDecode(signature_buffer.len, fields.next().?, &signature_buffer);
        const key = try VerifyingKey.decode(key_bytes);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha3.Sha3_256.hash("message", &digest, .{});
        const id = if (index % 2 == 0) hash.HashIdentifier.raw else hash.HashIdentifier.sha3_256;
        const message: []const u8 = if (index % 2 == 0) "message" else &digest;
        try std.testing.expect(try key.verify(signature, "domain", id, message));
        try std.testing.expect(!try key.verify(signature, "domains", id, message));
        try std.testing.expect(!try key.verify(signature, "domain", id, "massage"));
        signature[signature.len / 2] ^= 0x40;
        try std.testing.expect(!try key.verify(signature, "domain", id, message));
        checked += 1;
    }
    try std.testing.expectEqual(@as(usize, 18), checked);
}

/// vectors/formal: one file per degree, written by the Lean model (`formal/`, `lake exe gen`).
const formal_vectors = [_][]const u8{
    @embedFile("vectors/formal/logn2.txt"),  @embedFile("vectors/formal/logn3.txt"),
    @embedFile("vectors/formal/logn4.txt"),  @embedFile("vectors/formal/logn5.txt"),
    @embedFile("vectors/formal/logn6.txt"),  @embedFile("vectors/formal/logn7.txt"),
    @embedFile("vectors/formal/logn8.txt"),  @embedFile("vectors/formal/logn9.txt"),
    @embedFile("vectors/formal/logn10.txt"),
};

/// The C ABI's hash identifier codes, as in src/ffi.zig.
fn formalIdentifier(code: u8) hash.HashIdentifier {
    return switch (code) {
        0x00 => .raw,
        0x01 => .sha256,
        0x02 => .sha384,
        0x03 => .sha512,
        0x06 => .sha512_256,
        0x08 => .sha3_256,
        0x09 => .sha3_384,
        0x0A => .sha3_512,
        0x0B => .shake128,
        0x0C => .shake256,
        0xFE => .external_mu,
        else => unreachable,
    };
}

fn formalField(out: []u8, text: []const u8) []u8 {
    if (std.mem.eql(u8, text, "-")) return out[0..0];
    return std.fmt.hexToBytes(out, text) catch unreachable;
}

/// The library's verdict: an error (key, context, external mu) is a rejection.
fn formalVerdict(key_bytes: []const u8, signature: []const u8, context: []const u8, code: u8, message: []const u8) bool {
    const key = VerifyingKey.decode(key_bytes) catch return false;
    return key.verify(signature, context, formalIdentifier(code), message) catch false;
}

test "conformance vectors of the Lean model: every verdict matches, logn 2 to 10" {
    var key_buffer: [params.verifyingKeySize(params.logn_max) + 1]u8 = undefined;
    var signature_buffer: [params.signatureSize(params.logn_max) + 1]u8 = undefined;
    var context_buffer: [params.context_size_max + 1]u8 = undefined;
    var message_buffer: [1024]u8 = undefined;
    for (formal_vectors) |file| {
        var accepted: usize = 0;
        var rejected: usize = 0;
        var lines = std.mem.tokenizeScalar(u8, file, '\n');
        while (lines.next()) |line| {
            var fields = std.mem.tokenizeScalar(u8, line, ' ');
            const name = fields.next().?;
            const expected = std.mem.eql(u8, fields.next().?, "accept");
            _ = fields.next().?; // the plain rule's verdict
            _ = fields.next().?; // the EVM verifiers' verdict
            _ = fields.next().?; // the reason
            var code: [1]u8 = undefined;
            _ = try std.fmt.hexToBytes(&code, fields.next().?);
            const key = formalField(&key_buffer, fields.next().?);
            const signature = formalField(&signature_buffer, fields.next().?);
            const context = formalField(&context_buffer, fields.next().?);
            const message = formalField(&message_buffer, fields.next().?);
            std.testing.expectEqual(expected, formalVerdict(key, signature, context, code[0], message)) catch |err| {
                std.debug.print("vectors/formal: {s}\n", .{name});
                return err;
            };
            if (expected) accepted += 1 else rejected += 1;
        }
        try std.testing.expect(accepted > 0 and rejected > 0);
    }
}
