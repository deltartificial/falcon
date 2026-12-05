const std = @import("std");
const Shake256 = @import("shake.zig").Shake256;

/// SHAKE256 output stream, squeezed several blocks at a time.
pub const Prng = struct {
    const block_size: usize = 136;
    const blocks_per_refill: usize = 4;
    /// Most bytes a caller may reserve before reading them with the `take` functions.
    pub const reserve_max: usize = 32;
    const capacity = block_size * blocks_per_refill + reserve_max;

    shake: Shake256,
    buffer: [capacity]u8,
    position: usize,
    end: usize,

    pub fn init(seed: []const u8) Prng {
        var shake = Shake256.init(.{});
        shake.update(seed);
        return .{ .shake = shake, .buffer = undefined, .position = 0, .end = 0 };
    }

    /// Make at least `count` bytes readable with the `take` functions.
    pub inline fn reserve(self: *Prng, count: usize) void {
        std.debug.assert(count <= reserve_max);
        if (self.end - self.position < count) self.refill();
    }

    /// Keep the unread bytes and append fresh output after them.
    fn refill(self: *Prng) void {
        @branchHint(.unlikely);
        std.debug.assert(self.position <= self.end);
        const remaining = self.end - self.position;
        std.debug.assert(remaining < reserve_max);
        std.mem.copyForwards(u8, self.buffer[0..remaining], self.buffer[self.position..self.end]);
        const fresh = block_size * blocks_per_refill;
        self.shake.squeeze(self.buffer[remaining..][0..fresh]);
        self.position = 0;
        self.end = remaining + fresh;
    }

    /// The next `count` reserved bytes, left unread.
    pub inline fn peek(self: *const Prng, comptime count: usize) *const [count]u8 {
        std.debug.assert(self.position + count <= self.end);
        return self.buffer[self.position..][0..count];
    }

    pub inline fn skip(self: *Prng, count: usize) void {
        std.debug.assert(self.position + count <= self.end);
        self.position += count;
    }

    pub inline fn takeU8(self: *Prng) u8 {
        std.debug.assert(self.position + 1 <= self.end);
        const value = self.buffer[self.position];
        self.position += 1;
        return value;
    }

    pub inline fn takeU16(self: *Prng) u16 {
        std.debug.assert(self.position + 2 <= self.end);
        const value = std.mem.readInt(u16, self.buffer[self.position..][0..2], .little);
        self.position += 2;
        return value;
    }

    pub inline fn takeU64(self: *Prng) u64 {
        std.debug.assert(self.position + 8 <= self.end);
        const value = std.mem.readInt(u64, self.buffer[self.position..][0..8], .little);
        self.position += 8;
        return value;
    }

    pub fn nextU8(self: *Prng) u8 {
        self.reserve(1);
        return self.takeU8();
    }

    pub fn nextU16(self: *Prng) u16 {
        self.reserve(2);
        return self.takeU16();
    }

    pub fn nextU64(self: *Prng) u64 {
        self.reserve(8);
        return self.takeU64();
    }

    pub fn nextBytes(self: *Prng, out: []u8) void {
        var written: usize = 0;
        while (written < out.len) {
            if (self.position == self.end) self.refill();
            const take = @min(self.end - self.position, out.len - written);
            @memcpy(out[written..][0..take], self.buffer[self.position..][0..take]);
            self.position += take;
            written += take;
        }
        std.debug.assert(written == out.len);
    }
};

test "the stream does not depend on how it is read" {
    var bytes_reader = Prng.init("seed");
    var words_reader = Prng.init("seed");
    var mixed_reader = Prng.init("seed");
    var bytes: [8 * 400]u8 = undefined;
    bytes_reader.nextBytes(&bytes);
    for (0..400) |index| {
        const expected = std.mem.readInt(u64, bytes[index * 8 ..][0..8], .little);
        try std.testing.expectEqual(expected, words_reader.nextU64());
    }
    var shake = std.crypto.hash.sha3.Shake256.init(.{});
    shake.update("seed");
    var reference: [8 * 400]u8 = undefined;
    shake.squeeze(&reference);
    try std.testing.expectEqualSlices(u8, &reference, &bytes);
    var offset: usize = 0;
    while (offset + 11 <= reference.len) {
        mixed_reader.reserve(11);
        try std.testing.expectEqual(std.mem.readInt(u64, reference[offset..][0..8], .little), mixed_reader.takeU64());
        try std.testing.expectEqual(std.mem.readInt(u16, reference[offset + 8 ..][0..2], .little), mixed_reader.takeU16());
        try std.testing.expectEqual(reference[offset + 10], mixed_reader.takeU8());
        offset += 11;
    }
}
