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

pub fn compressedDecode(in: []const u8, v: []i16) bool {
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
