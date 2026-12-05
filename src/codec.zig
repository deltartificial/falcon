const std = @import("std");
const params = @import("params.zig");

pub const coefficient_bound: i32 = 840;
const modulus_bits: u6 = 14;
const coefficient_mask: u64 = (1 << modulus_bits) - 1;
const coefficients_per_group: usize = 4;
const bytes_per_group: usize = 7;

pub fn trimEncode(f: []const i8, bits: u32, out: []u8) usize {
    std.debug.assert(bits >= 2);
    std.debug.assert(bits <= 8);
    std.debug.assert((f.len * bits) % 8 == 0);
    std.debug.assert(out.len >= f.len * bits / 8);
    const mask: u32 = (@as(u32, 1) << @intCast(bits)) - 1;
    var written: usize = 0;
    var accumulator: u32 = 0;
    var accumulated: u5 = 0;
    for (f) |value| {
        const byte: u8 = @bitCast(value);
        accumulator |= (@as(u32, byte) & mask) << accumulated;
        accumulated += @intCast(bits);
        while (accumulated >= 8) {
            out[written] = @truncate(accumulator);
            written += 1;
            accumulator >>= 8;
            accumulated -= 8;
        }
    }
    std.debug.assert(written == f.len * bits / 8);
    return written;
}

pub fn trimDecode(in: []const u8, f: []i8, bits: u32) ?usize {
    std.debug.assert(bits >= 2);
    std.debug.assert(bits <= 8);
    std.debug.assert((f.len * bits) % 8 == 0);
    const needed = f.len * bits / 8;
    if (in.len < needed) return null;
    const mask: u32 = (@as(u32, 1) << @intCast(bits)) - 1;
    const sign: u32 = @as(u32, 1) << @intCast(bits - 1);
    var decoded: usize = 0;
    var accumulator: u32 = 0;
    var accumulated: u5 = 0;
    for (in[0..needed]) |byte| {
        accumulator |= @as(u32, byte) << accumulated;
        accumulated += 8;
        while (accumulated >= bits) {
            const raw = accumulator & mask;
            accumulator >>= @intCast(bits);
            accumulated -= @intCast(bits);
            const extended = raw | (0 -% (raw & sign));
            if (extended == 0 -% sign) return null;
            if (decoded >= f.len) return null;
            f[decoded] = @bitCast(@as(u8, @truncate(extended)));
            decoded += 1;
        }
    }
    std.debug.assert(decoded == f.len);
    return needed;
}

pub fn modqEncode(h: []const u16, out: []u8) usize {
    std.debug.assert(h.len % coefficients_per_group == 0);
    const size = h.len / coefficients_per_group * bytes_per_group;
    std.debug.assert(out.len >= size);
    var group: usize = 0;
    while (group < h.len / coefficients_per_group) : (group += 1) {
        var packed_value: u64 = 0;
        for (0..coefficients_per_group) |lane| {
            const value = h[group * coefficients_per_group + lane];
            std.debug.assert(value < params.q);
            packed_value |= @as(u64, value) << @intCast(lane * modulus_bits);
        }
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, packed_value, .little);
        @memcpy(out[group * bytes_per_group ..][0..bytes_per_group], bytes[0..bytes_per_group]);
    }
    return size;
}

pub fn modqDecode(in: []const u8, h: []u16) ?usize {
    std.debug.assert(h.len % coefficients_per_group == 0);
    const size = h.len / coefficients_per_group * bytes_per_group;
    if (in.len != size) return null;
    var overflow: u32 = 0xFFFF;
    var group: usize = 0;
    while (group < h.len / coefficients_per_group) : (group += 1) {
        var bytes = [_]u8{0} ** 8;
        @memcpy(bytes[0..bytes_per_group], in[group * bytes_per_group ..][0..bytes_per_group]);
        const packed_value = std.mem.readInt(u64, &bytes, .little);
        for (0..coefficients_per_group) |lane| {
            const value: u32 = @truncate((packed_value >> @intCast(lane * modulus_bits)) & coefficient_mask);
            overflow &= value -% params.q;
            h[group * coefficients_per_group + lane] = @intCast(value);
        }
    }
    if (overflow & 0x8000 == 0) return null;
    return size;
}

pub fn compressedEncode(s: []const i16, out: []u8) bool {
    var accumulator: u32 = 0;
    var accumulated: u5 = 0;
    var written: usize = 0;
    for (s) |coefficient| {
        const x: i32 = coefficient;
        const sign_word: u32 = @bitCast(x >> 16);
        const magnitude = (@as(u32, @bitCast(x)) ^ sign_word) -% sign_word;
        if (magnitude > coefficient_bound) return false;
        accumulator |= ((sign_word & 1) | ((magnitude & 0x7F) << 1)) << accumulated;
        accumulated += 8;
        const high: u5 = @intCast(magnitude >> 7);
        accumulator |= @as(u32, 1) << (accumulated + high);
        accumulated += high + 1;
        while (accumulated >= 8) {
            if (written >= out.len) return false;
            out[written] = @truncate(accumulator);
            written += 1;
            accumulator >>= 8;
            accumulated -= 8;
        }
    }
    if (accumulated > 0) {
        if (written >= out.len) return false;
        out[written] = @truncate(accumulator);
        written += 1;
    }
    @memset(out[written..], 0);
    return true;
}

/// Bits of a coefficient before its unary part: the sign, then the 7 low bits of the magnitude.
const low_part_bits = 8;
/// Longest unary part of a coefficient within the bound, terminator included: 840 >> 7 zeros.
const unary_bits_max = (coefficient_bound >> 7) + 1;
const coefficient_bits_max = low_part_bits + unary_bits_max;

/// Bits of the stream, least significant first, read from `in` up to 8 bytes at a time. Bits of
/// `bits` above `count` are the next bits of the stream too (or zero past its end).
const BitReader = struct {
    in: []const u8,
    read: usize,
    bits: u64,
    count: u32,

    /// Top up to at least 56 bits from 8 bytes of input, without a branch; needs 8 bytes left.
    inline fn refillWord(self: *BitReader) void {
        std.debug.assert(self.read + 8 <= self.in.len);
        std.debug.assert(self.count < 64);
        const word = std.mem.readInt(u64, self.in[self.read..][0..8], .little);
        self.bits |= word << @intCast(self.count);
        const bytes = (63 - self.count) >> 3;
        self.read += bytes;
        self.count += 8 * bytes;
    }

    /// At least `coefficient_bits_max` bits available, or every byte read.
    inline fn refill(self: *BitReader) void {
        if (self.count >= coefficient_bits_max) return;
        if (self.read + 8 <= self.in.len) return self.refillWord();
        while (self.count + 8 < 64 and self.read < self.in.len) {
            self.bits |= @as(u64, self.in[self.read]) << @intCast(self.count);
            self.read += 1;
            self.count += 8;
        }
    }
};

/// Decode a compressed s2 into `v`: per coefficient the sign, 7 low bits, then the high bits in
/// unary (zeros, then a one), least significant bit first. False for a magnitude above the bound,
/// a negative zero, a stream that ends too soon, or a nonzero bit after the last coefficient.
pub fn compressedDecode(in: []const u8, v: []i16) bool {
    var reader: BitReader = .{ .in = in, .read = 0, .bits = 0, .count = 0 };
    var invalid: u32 = 0;
    for (v) |*coefficient| {
        reader.refill();
        const low = reader.bits & 0xFF;
        const sign: u32 = @intCast(low & 1);
        const zeros: u32 = @min(@ctz(reader.bits >> low_part_bits), unary_bits_max);
        const magnitude: u32 = @as(u32, @intCast(low >> 1)) + (zeros << 7);
        const used = low_part_bits + zeros + 1;
        if (used > reader.count) return false;
        invalid |= @intFromBool(magnitude > coefficient_bound);
        invalid |= sign & @intFromBool(magnitude == 0);
        reader.bits >>= @intCast(used);
        reader.count -= used;
        const sign_word = 0 -% sign;
        coefficient.* = @bitCast(@as(u16, @truncate((magnitude ^ sign_word) -% sign_word)));
    }
    if (invalid != 0) return false;
    const remaining_mask = (@as(u64, 1) << @intCast(reader.count)) -% 1;
    if (reader.bits & remaining_mask != 0) return false;
    for (in[reader.read..]) |byte| {
        if (byte != 0) return false;
    }
    return true;
}

/// The byte-at-a-time decoder the fast one is tested against.
fn compressedDecodeReference(in: []const u8, v: []i16) bool {
    var read: usize = 0;
    var accumulator: u32 = 0;
    var accumulated: u5 = 0;
    for (v) |*coefficient| {
        if (read >= in.len) return false;
        accumulator |= @as(u32, in[read]) << accumulated;
        read += 1;
        const sign = accumulator & 1;
        var magnitude = (accumulator >> 1) & 0x7F;
        accumulator >>= 8;
        if (accumulator == 0) {
            if (read >= in.len) return false;
            accumulator |= @as(u32, in[read]) << accumulated;
            read += 1;
            accumulated += 8;
            if (accumulator == 0) return false;
        }
        const zeros: u5 = @intCast(@ctz(accumulator));
        magnitude += @as(u32, zeros) << 7;
        if (magnitude > coefficient_bound) return false;
        accumulator >>= zeros;
        accumulator >>= 1;
        accumulated -= zeros + 1;
        if (sign & ((magnitude -% 1) >> 31) != 0) return false;
        const sign_word = 0 -% sign;
        coefficient.* = @bitCast(@as(u16, @truncate((magnitude ^ sign_word) -% sign_word)));
    }
    if (accumulator != 0) return false;
    for (in[read..]) |byte| {
        if (byte != 0) return false;
    }
    return true;
}

test "modq round trip and overflow" {
    var values: [512]u16 = undefined;
    var decoded: [512]u16 = undefined;
    var bytes: [896]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(9);
    for (&values) |*value| value.* = prng.random().uintLessThan(u16, params.q);
    try std.testing.expectEqual(bytes.len, modqEncode(&values, &bytes));
    try std.testing.expectEqual(bytes.len, modqDecode(&bytes, &decoded).?);
    try std.testing.expectEqualSlices(u16, &values, &decoded);
    bytes[0] |= 0xFF;
    bytes[1] |= 0x3F;
    try std.testing.expect(modqDecode(&bytes, &decoded) == null);
}

test "compressed round trip and bound" {
    var values: [512]i16 = undefined;
    var decoded: [512]i16 = undefined;
    var bytes: [1200]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(7);
    for (&values) |*value| value.* = prng.random().intRangeAtMost(i16, -coefficient_bound, coefficient_bound);
    try std.testing.expect(compressedEncode(&values, &bytes));
    try std.testing.expect(compressedDecode(&bytes, &decoded));
    try std.testing.expectEqualSlices(i16, &values, &decoded);
    values[3] = coefficient_bound + 1;
    try std.testing.expect(!compressedEncode(&values, &bytes));
}

test "the compressed decoder agrees with the byte-at-a-time one" {
    var values: [1024]i16 = undefined;
    var bytes: [1500]u8 = undefined;
    var fast: [1024]i16 = undefined;
    var reference: [1024]i16 = undefined;
    var prng = std.Random.DefaultPrng.init(206);
    const random = prng.random();
    var accepted: usize = 0;
    for (0..20_000) |round| {
        const n: usize = @as(usize, 4) << @intCast(round % 9);
        const length = random.intRangeAtMost(usize, n, @min(bytes.len, 2 * n + 16));
        const spread = random.intRangeAtMost(i16, 1, coefficient_bound + 3);
        for (values[0..n]) |*value| value.* = @intCast(std.math.clamp(random.intRangeAtMost(i16, -spread, spread), -coefficient_bound, coefficient_bound));
        const encoded = compressedEncode(values[0..n], bytes[0..length]);
        if (!encoded) random.bytes(bytes[0..length]);
        switch (round % 4) {
            0 => {},
            1 => bytes[random.uintLessThan(usize, length)] ^= @as(u8, 1) << random.int(u3),
            2 => bytes[random.uintLessThan(usize, length)] = random.int(u8),
            else => if (random.boolean()) {
                bytes[length - 1] |= 1;
            },
        }
        const expected = compressedDecodeReference(bytes[0..length], reference[0..n]);
        try std.testing.expectEqual(expected, compressedDecode(bytes[0..length], fast[0..n]));
        if (expected) {
            try std.testing.expectEqualSlices(i16, reference[0..n], fast[0..n]);
            accepted += 1;
        }
    }
    try std.testing.expect(accepted > 1000);
}

test "trim round trip" {
    var values: [512]i8 = undefined;
    var decoded: [512]i8 = undefined;
    var bytes: [384]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(5);
    for (&values) |*value| value.* = prng.random().intRangeAtMost(i8, -31, 31);
    try std.testing.expectEqual(bytes.len, trimEncode(&values, 6, &bytes));
    try std.testing.expectEqual(bytes.len, trimDecode(&bytes, &decoded, 6).?);
    try std.testing.expectEqualSlices(i8, &values, &decoded);
}
