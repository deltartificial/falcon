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
        if (comptime @import("builtin").cpu.arch == .aarch64) {
            // In general registers: auto-vectorized, the product moves every operand to and from
            // the vector registers.
            var low: u64 = undefined;
            return .{ .bits = asm ("mul %[low], %[x], %[y]\n" ++
                    "smulh %[out], %[x], %[y]\n" ++
                    "extr %[out], %[out], %[low], #32"
                : [out] "=&r" (-> u64),
                  [low] "=&r" (low),
                : [x] "r" (self.bits),
                  [y] "r" (other.bits),
            ) };
        }
        return mulPortable(self, other);
    }

    pub inline fn mulPortable(self: Fxr, other: Fxr) Fxr {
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

/// Divisors at or above this make the comparisons of `divideBitwise` differ from unsigned ones.
const divisor_bound: u64 = 1 << 62;
const two_pow_32: f64 = 4294967296.0;

/// Whether `divideInRange` gives the result of `divideBitwise` for these absolute values: the
/// quotient fits in 64 bits and the divisor is small enough for the signed comparisons.
inline fn inRange(x: u64, y: u64) bool {
    return y != 0 and y < divisor_bound and x >> fraction_bits < y;
}

/// x / y for fixed-point values given by their bits, as the reference computes it.
fn divide(x_signed: u64, y_signed: u64) u64 {
    const sx = signMask(x_signed);
    const x = (x_signed ^ sx) -% sx;
    const sy = signMask(y_signed);
    const y = (y_signed ^ sy) -% sy;
    if (!inRange(x, y)) return divideBitwise(x_signed, y_signed);
    const s = sx ^ sy;
    return (divideInRange(x, y) ^ s) -% s;
}

const Digit = struct { value: u64, remainder: u64 };

/// floor(n / y) and n mod y, for a quotient below 2^32, from n_float near n and the low 64 bits
/// of n: the f64 estimate is within one of the quotient, and the remainder of that estimate,
/// in [-y, 2y), corrects it.
inline fn quotientDigit(numerator_low: u64, numerator_float: f64, y: u64, y_float: f64) Digit {
    const estimate: u64 = @intFromFloat(numerator_float / y_float);
    const remainder = numerator_low -% estimate *% y;
    const below = signMask(remainder);
    const raised_remainder = remainder +% (y & below);
    const above = notBelow(raised_remainder, y);
    return .{
        .value = estimate +% below +% above,
        .remainder = raised_remainder -% (y & (0 -% above)),
    };
}

/// x 2^32 / y rounded half up, for absolute values with inRange(x, y): the high and low 32-bit
/// halves of the quotient, one `quotientDigit` each. A fixed sequence of operations.
inline fn divideInRange(x: u64, y: u64) u64 {
    std.debug.assert(inRange(x, y));
    const y_float: f64 = @floatFromInt(y);
    const high = quotientDigit(x, @floatFromInt(x), y, y_float);
    const low_float = @as(f64, @floatFromInt(high.remainder)) * two_pow_32;
    const low = quotientDigit(high.remainder << fraction_bits, low_float, y, y_float);
    std.debug.assert(high.value >> fraction_bits == 0 and low.value >> fraction_bits == 0);
    return (high.value << fraction_bits | low.value) +% notBelow(low.remainder << 1, y);
}

/// The reference's bit-by-bit division, for every input.
fn divideBitwise(x_signed: u64, y_signed: u64) u64 {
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
    const sx = signMaskLanes(x_signed);
    const x = (x_signed ^ sx) -% sx;
    const sy = signMaskLanes(y_signed);
    const y = (y_signed ^ sy) -% sy;
    var in_range: u1 = 1;
    inline for (0..division_lanes) |lane| in_range &= @intFromBool(inRange(x[lane], y[lane]));
    if (in_range == 0) return divideLanesBitwise(x_signed, y_signed);
    var quotient: Words = undefined;
    inline for (0..division_lanes) |lane| quotient[lane] = divideInRange(x[lane], y[lane]);
    const s = sx ^ sy;
    return (quotient ^ s) -% s;
}

/// `divideBitwise` on each lane.
fn divideLanesBitwise(x_signed: Words, y_signed: Words) Words {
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

test "division matches the bit-by-bit division on every kind of operand" {
    var prng = std.Random.DefaultPrng.init(17);
    const random = prng.random();
    const edges = [_]u64{ 0, 1, 2, 3, (1 << 31) - 1, 1 << 31, 1 << 32, (1 << 32) + 1, divisor_bound - 1, divisor_bound, 1 << 63, std.math.maxInt(u64) };
    for (0..200_000) |round_index| {
        var numerators: Words = undefined;
        var denominators: Words = undefined;
        for (0..division_lanes) |lane| {
            const index = round_index * division_lanes + lane;
            const x_bits = random.uintLessThan(u32, 65);
            const y_bits = random.uintLessThan(u32, 65);
            numerators[lane] = if (index % 11 == 0) edges[random.uintLessThan(usize, edges.len)] else random.int(u64) >> @intCast(@min(x_bits, 63));
            denominators[lane] = if (index % 13 == 0) edges[random.uintLessThan(usize, edges.len)] else random.int(u64) >> @intCast(@min(y_bits, 63));
            if (random.boolean()) numerators[lane] = 0 -% numerators[lane];
            if (random.boolean()) denominators[lane] = 0 -% denominators[lane];
            try std.testing.expectEqual(divideBitwise(numerators[lane], denominators[lane]), divide(numerators[lane], denominators[lane]));
        }
        try std.testing.expectEqual(divideLanesBitwise(numerators, denominators), divideLanes(numerators, denominators));
    }
}

test "fixed point division and rounding" {
    const seven = Fxr.fromInt(7);
    const two = Fxr.fromInt(2);
    try std.testing.expectEqual(@as(i32, 4), seven.div(two).round());
    try std.testing.expectEqual(@as(i32, -3), seven.neg().div(two).add(Fxr.fromScaled32(1)).round());
    try std.testing.expectEqual(@as(i32, 14), seven.mul(two).round());
}

test "the fixed point product matches the portable one" {
    var prng = std.Random.DefaultPrng.init(0xf1);
    const random = prng.random();
    const edges = [_]u64{ 0, 1, 0xFFFFFFFF, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF };
    for (edges) |x| for (edges) |y| {
        try std.testing.expectEqual(Fxr.mulPortable(.{ .bits = x }, .{ .bits = y }).bits, Fxr.mul(.{ .bits = x }, .{ .bits = y }).bits);
    };
    for (0..100_000) |_| {
        const x = Fxr{ .bits = random.int(u64) };
        const y = Fxr{ .bits = random.int(u64) };
        try std.testing.expectEqual(x.mulPortable(y).bits, x.mul(y).bits);
    }
}
