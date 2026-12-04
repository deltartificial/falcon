const std = @import("std");
const Shake256 = std.crypto.hash.sha3.Shake256;

pub const Prng = struct {
    const block_size: usize = 136;

    shake: Shake256,
    buffer: [block_size]u8,
    position: usize,

    pub fn init(seed: []const u8) Prng {
        var shake = Shake256.init(.{});
        shake.update(seed);
        return .{ .shake = shake, .buffer = undefined, .position = block_size };
    }

    fn refill(self: *Prng) void {
        std.debug.assert(self.position == block_size);
        self.shake.squeeze(&self.buffer);
        self.position = 0;
    }

    pub fn nextU8(self: *Prng) u8 {
        if (self.position == block_size) self.refill();
        const value = self.buffer[self.position];
        self.position += 1;
        return value;
    }

    pub fn nextU16(self: *Prng) u16 {
        if (self.position + 2 > block_size) {
            const low: u16 = self.nextU8();
            return low | (@as(u16, self.nextU8()) << 8);
        }
        const value = std.mem.readInt(u16, self.buffer[self.position..][0..2], .little);
        self.position += 2;
        return value;
    }

    pub fn nextU64(self: *Prng) u64 {
        if (self.position + 8 > block_size) {
            var value: u64 = 0;
            for (0..8) |index| value |= @as(u64, self.nextU8()) << @intCast(index * 8);
            return value;
        }
        const value = std.mem.readInt(u64, self.buffer[self.position..][0..8], .little);
        self.position += 8;
        return value;
    }

    pub fn nextBytes(self: *Prng, out: []u8) void {
        var written: usize = 0;
        while (written < out.len) {
            if (self.position == block_size) self.refill();
            const take = @min(block_size - self.position, out.len - written);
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
    var bytes: [8 * 40]u8 = undefined;
    bytes_reader.nextBytes(&bytes);
    for (0..40) |index| {
        const expected = std.mem.readInt(u64, bytes[index * 8 ..][0..8], .little);
        try std.testing.expectEqual(expected, words_reader.nextU64());
    }
}
