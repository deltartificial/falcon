const std = @import("std");
const params = @import("params.zig");

pub const Shake256 = @import("shake.zig").Shake256;

pub const HashIdentifier = struct {
    oid: []const u8,

    pub const raw: HashIdentifier = .{ .oid = &.{0x00} };
    pub const external_mu: HashIdentifier = .{ .oid = &.{0xFE} };
    pub const sha256: HashIdentifier = nist(0x01);
    pub const sha384: HashIdentifier = nist(0x02);
    pub const sha512: HashIdentifier = nist(0x03);
    pub const sha512_256: HashIdentifier = nist(0x06);
    pub const sha3_256: HashIdentifier = nist(0x08);
    pub const sha3_384: HashIdentifier = nist(0x09);
    pub const sha3_512: HashIdentifier = nist(0x0A);
    pub const shake128: HashIdentifier = nist(0x0B);
    pub const shake256: HashIdentifier = nist(0x0C);

    fn nist(comptime last: u8) HashIdentifier {
        return .{ .oid = &[_]u8{ 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last } };
    }

    pub fn isRaw(self: HashIdentifier) bool {
        return self.oid.len == 1 and self.oid[0] == 0x00;
    }

    pub fn isExternalMu(self: HashIdentifier) bool {
        return self.oid.len == 1 and self.oid[0] == 0xFE;
    }
};

pub fn hashVerifyingKey(verifying_key: []const u8, out: *[params.hashed_key_size]u8) void {
    std.debug.assert(verifying_key.len >= 1);
    var shake = Shake256.init(.{});
    shake.update(verifying_key);
    shake.squeeze(out);
}

pub fn computeMu(
    hashed_key: *const [params.hashed_key_size]u8,
    context: []const u8,
    id: HashIdentifier,
    message: []const u8,
    out: *[params.mu_size]u8,
) void {
    std.debug.assert(context.len <= params.context_size_max);
    std.debug.assert(id.oid.len >= 1);
    std.debug.assert(!id.isExternalMu());
    const raw = id.isRaw();
    var shake = Shake256.init(.{});
    shake.update(hashed_key);
    shake.update(&.{@intFromBool(!raw)});
    shake.update(&.{@intCast(context.len)});
    shake.update(context);
    if (!raw) shake.update(id.oid);
    shake.update(message);
    shake.squeeze(out);
}

const hash_rejection_limit: u16 = 61445;

const Idle = struct {
    inline fn step(self: *Idle) void {
        _ = self;
    }
};

pub fn hashToPoint(nonce: []const u8, mu: *const [params.mu_size]u8, c: []u16) void {
    var idle: Idle = .{};
    hashToPointWith(nonce, mu, c, &idle);
}

/// Steps of the side work of hashToPointWith run after each block squeezed.
const side_steps_per_block = 8;

/// hashToPoint, running `side.step()` after each block squeezed: independent integer work the
/// core overlaps with the next permutation, on NEON with the SHA3 extension.
pub fn hashToPointWith(nonce: []const u8, mu: *const [params.mu_size]u8, c: []u16, side: anytype) void {
    std.debug.assert(nonce.len == params.nonce_size);
    std.debug.assert(c.len >= 4);
    std.debug.assert(c.len <= params.n_max);
    var shake = Shake256.init(.{});
    shake.update(nonce);
    shake.update(mu);
    var buffer: [136]u8 = undefined;
    var filled: usize = 0;
    while (filled < c.len) {
        shake.squeeze(&buffer);
        for (0..side_steps_per_block) |_| side.step();
        var position: usize = 0;
        while (position < buffer.len and filled < c.len) : (position += 2) {
            const w = std.mem.readInt(u16, buffer[position..][0..2], .little);
            c[filled] = @intCast(w % params.q);
            filled += @intFromBool(w < hash_rejection_limit);
        }
    }
    std.debug.assert(filled == c.len);
}
