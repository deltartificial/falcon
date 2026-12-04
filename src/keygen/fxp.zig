const std = @import("std");
const tables = @import("tables.zig");

pub const fraction_bits = 32;

pub const Fxr = struct {
    bits: u64,

    pub const zero: Fxr = .{ .bits = 0 };

    pub inline fn fromInt(j: i32) Fxr {
        return .{ .bits = @as(u64, @as(u32, @bitCast(j))) << fraction_bits };
    }

    pub inline fn fromScaled32(x: u64) Fxr {
        return .{ .bits = x };
    }

    pub inline fn round(self: Fxr) i32 {
        const v: i64 = @bitCast(self.bits +% 0x80000000);
        return @truncate(v >> fraction_bits);
    }

    pub inline fn add(self: Fxr, other: Fxr) Fxr {
        return .{ .bits = self.bits +% other.bits };
    }

    pub inline fn sub(self: Fxr, other: Fxr) Fxr {
        return .{ .bits = self.bits -% other.bits };
    }

    pub inline fn neg(self: Fxr) Fxr {
        return .{ .bits = 0 -% self.bits };
    }

    pub inline fn mul(self: Fxr, other: Fxr) Fxr {
        const x: i128 = @as(i64, @bitCast(self.bits));
        const y: i128 = @as(i64, @bitCast(other.bits));
        return .{ .bits = @truncate(@as(u128, @bitCast(x * y)) >> fraction_bits) };
    }

    pub inline fn sqr(self: Fxr) Fxr {
        return self.mul(self);
    }

    pub inline fn half(self: Fxr) Fxr {
        const z: i64 = @bitCast(self.bits +% 1);
        return .{ .bits = @bitCast(z >> 1) };
    }

    pub inline fn mul2e(self: Fxr, e: u32) Fxr {
        std.debug.assert(e < 64);
        return .{ .bits = self.bits << @intCast(e) };
    }

    pub fn div(self: Fxr, other: Fxr) Fxr {
        return .{ .bits = divide(self.bits, other.bits) };
    }

    pub inline fn lessThan(self: Fxr, other: Fxr) bool {
        return @as(i64, @bitCast(self.bits)) < @as(i64, @bitCast(other.bits));
    }
};

inline fn signMask(x: u64) u64 {
    return @bitCast(@as(i64, @bitCast(x)) >> 63);
}

inline fn notBelow(num: u64, y: u64) u64 {
    return @bitCast((@as(i64, @bitCast(num -% y)) >> 63) + 1);
}

fn divide(x_signed: u64, y_signed: u64) u64 {
    const sx = signMask(x_signed);
    const x = (x_signed ^ sx) -% sx;
    const sy = signMask(y_signed);
    const y = (y_signed ^ sy) -% sy;
    var quotient: u64 = 0;
    var num = x >> 31;
    var i: u32 = 63;
    while (i >= 33) : (i -= 1) {
        const b = notBelow(num, y);
        quotient |= b << @intCast(i);
        num -%= y & (0 -% b);
        num <<= 1;
        num |= (x >> @intCast(i - 33)) & 1;
    }
    i = 33;
    while (i > 0) {
        i -= 1;
        const b = notBelow(num, y);
        quotient |= b << @intCast(i);
        num -%= y & (0 -% b);
        num <<= 1;
    }
    quotient +%= notBelow(num, y);
    const s = sx ^ sy;
    return (quotient ^ s) -% s;
}

pub const division_lanes = 4;
pub const Words = @Vector(division_lanes, u64);

inline fn signMaskLanes(x: Words) Words {
    return @bitCast(@as(@Vector(division_lanes, i64), @bitCast(x)) >> @splat(63));
}

inline fn notBelowLanes(num: Words, y: Words) Words {
    return @bitCast((@as(@Vector(division_lanes, i64), @bitCast(num -% y)) >> @splat(63)) + @as(@Vector(division_lanes, i64), @splat(1)));
}

/// `divide` on each lane: x / y for fixed-point values given by their bits.
pub fn divideLanes(x_signed: Words, y_signed: Words) Words {
    const zero: Words = @splat(0);
    const sx = signMaskLanes(x_signed);
    const x = (x_signed ^ sx) -% sx;
    const sy = signMaskLanes(y_signed);
    const y = (y_signed ^ sy) -% sy;
    var quotient: Words = zero;
    var num = x >> @splat(31);
    var i: u32 = 63;
    while (i >= 33) : (i -= 1) {
        const b = notBelowLanes(num, y);
        quotient |= b << @splat(@as(u6, @intCast(i)));
        num -%= y & (zero -% b);
        num <<= @splat(1);
        num |= (x >> @splat(@as(u6, @intCast(i - 33)))) & @as(Words, @splat(1));
    }
    i = 33;
    while (i > 0) {
        i -= 1;
        const b = notBelowLanes(num, y);
        quotient |= b << @splat(@as(u6, @intCast(i)));
        num -%= y & (zero -% b);
        num <<= @splat(1);
    }
    quotient +%= notBelowLanes(num, y);
    const s = sx ^ sy;
    return (quotient ^ s) -% s;
}

pub const Fxc = struct {
    re: Fxr,
    im: Fxr,

    pub inline fn add(self: Fxc, other: Fxc) Fxc {
        return .{ .re = self.re.add(other.re), .im = self.im.add(other.im) };
    }

    pub inline fn sub(self: Fxc, other: Fxc) Fxc {
        return .{ .re = self.re.sub(other.re), .im = self.im.sub(other.im) };
    }

    pub inline fn half(self: Fxc) Fxc {
        return .{ .re = self.re.half(), .im = self.im.half() };
    }

    pub inline fn conj(self: Fxc) Fxc {
        return .{ .re = self.re, .im = self.im.neg() };
    }

    pub inline fn mul(self: Fxc, other: Fxc) Fxc {
        const z0 = self.re.mul(other.re);
        const z1 = self.im.mul(other.im);
        const z2 = self.re.add(self.im).mul(other.re.add(other.im));
        return .{ .re = z0.sub(z1), .im = z2.sub(z0.add(z1)) };
    }
};

pub inline fn fftRoot(index: usize) Fxc {
    const entry = tables.fft_roots[index];
    return .{ .re = .{ .bits = entry[0] }, .im = .{ .bits = entry[1] } };
}

test "fft root table digest" {
    var sha = std.crypto.hash.sha2.Sha256.init(.{});
    for (tables.fft_roots) |entry| {
        var bytes: [16]u8 = undefined;
        std.mem.writeInt(u64, bytes[0..8], entry[0], .little);
        std.mem.writeInt(u64, bytes[8..16], entry[1], .little);
        sha.update(&bytes);
    }
    var digest: [32]u8 = undefined;
    sha.final(&digest);
    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "e0746da83816f05bd5a3bbe0867bba11ee2bab9cd781780ce4d205d6c51b03d9");
    try std.testing.expectEqualSlices(u8, &expected, &digest);
}

test "division on lanes matches the scalar division" {
    const numerators = [_]u64{ 7 << 32, 0xFFFFFFF900000000, 123456789123, 1 << 62 };
    const denominators = [_]u64{ 2 << 32, 3 << 32, 0xFFFFFFFFFA1CB848, 5 };
    const lanes = divideLanes(numerators, denominators);
    for (numerators, denominators, 0..) |x, y, lane| try std.testing.expectEqual(divide(x, y), lanes[lane]);
}

test "fixed point division and rounding" {
    const seven = Fxr.fromInt(7);
    const two = Fxr.fromInt(2);
    try std.testing.expectEqual(@as(i32, 4), seven.div(two).round());
    try std.testing.expectEqual(@as(i32, -3), seven.neg().div(two).add(Fxr.fromScaled32(1)).round());
    try std.testing.expectEqual(@as(i32, 14), seven.mul(two).round());
}
