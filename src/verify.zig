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
        if (!codec.compressedDecode(signature[body_offset..], s2[0..n])) return false;
        const norm_s2 = mq.signedSquaredNorm(logn, s2[0..n]);
        hash.hashToPoint(signature[nonce_offset..body_offset], mu, target[0..n]);
        mq.externalToInternal(logn, target[0..n]);
        mq.signedToExternal(logn, s2[0..n], product[0..n]);
        mq.externalToInternal(logn, product[0..n]);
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

const vectors = @embedFile("testdata/verify.txt");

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
