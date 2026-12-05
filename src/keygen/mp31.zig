const std = @import("std");
const tables = @import("tables.zig");

pub const SmallPrime = tables.SmallPrime;
pub const primes = &tables.primes;
pub const reverse10 = &tables.reverse10;
pub const p0 = tables.primes[0];

pub inline fn topBitMask(x: u32) u32 {
    return @bitCast(@as(i32, @bitCast(x)) >> 31);
}

pub inline fn set(v: i32, p: u32) u32 {
    const w: u32 = @bitCast(v);
    return w +% (p & topBitMask(w));
}

pub inline fn setUnsigned(v: u32, p: u32) u32 {
    const w = v -% p;
    return w +% (p & topBitMask(w));
}

pub inline fn norm(x: u32, p: u32) i32 {
    const c = topBitMask(x -% ((p + 1) >> 1));
    return @bitCast(x -% (p & ~c));
}

pub inline fn montgomeryOne(p: u32) u32 {
    return (0 -% p) << 1;
}

pub inline fn montgomeryHalf(p: u32) u32 {
    return 0x80000000 - p;
}

pub inline fn add(a: u32, b: u32, p: u32) u32 {
    const d = a +% b -% p;
    return d +% (p & topBitMask(d));
}

pub inline fn sub(a: u32, b: u32, p: u32) u32 {
    const d = a -% b;
    return d +% (p & topBitMask(d));
}

pub inline fn half(a: u32, p: u32) u32 {
    return (a +% (p & (0 -% (a & 1)))) >> 1;
}

pub inline fn mmul(a: u32, b: u32, p: u32, p0i: u32) u32 {
    const z = @as(u64, a) * @as(u64, b);
    const w = @as(u32, @truncate(z)) *% p0i;
    const d = @as(u32, @truncate((z + @as(u64, w) * @as(u64, p)) >> 32)) -% p;
    return d +% (p & topBitMask(d));
}

/// Lanes for the vector forms below; each computes, lane by lane, what the scalar form does.
pub const lanes = 8;
pub const Lanes = @Vector(lanes, u32);
const Wide = @Vector(lanes, u64);

pub inline fn topBitMaskLanes(x: Lanes) Lanes {
    return topBitMaskOf(lanes, x);
}

pub inline fn addLanes(a: Lanes, b: Lanes, p: Lanes) Lanes {
    return addOf(lanes, a, b, p);
}

pub inline fn subLanes(a: Lanes, b: Lanes, p: Lanes) Lanes {
    return subOf(lanes, a, b, p);
}

/// The vector forms for any width: `width` integers side by side.
pub inline fn topBitMaskOf(comptime width: usize, x: @Vector(width, u32)) @Vector(width, u32) {
    return @bitCast(@as(@Vector(width, i32), @bitCast(x)) >> @splat(31));
}

pub inline fn addOf(comptime width: usize, a: @Vector(width, u32), b: @Vector(width, u32), p: @Vector(width, u32)) @Vector(width, u32) {
    const d = a +% b -% p;
    return d +% (p & topBitMaskOf(width, d));
}

pub inline fn subOf(comptime width: usize, a: @Vector(width, u32), b: @Vector(width, u32), p: @Vector(width, u32)) @Vector(width, u32) {
    const d = a -% b;
    return d +% (p & topBitMaskOf(width, d));
}

pub inline fn mmulOf(comptime width: usize, a: @Vector(width, u32), b: @Vector(width, u32), p: @Vector(width, u32), p0i: @Vector(width, u32)) @Vector(width, u32) {
    const Words = @Vector(width, u32);
    const Doubles = @Vector(width, u64);
    const z = @as(Doubles, a) * @as(Doubles, b);
    const w = @as(Words, @truncate(z)) *% p0i;
    const d = @as(Words, @truncate((z + @as(Doubles, w) * @as(Doubles, p)) >> @splat(32))) -% p;
    return d +% (p & topBitMaskOf(width, d));
}

pub inline fn halfLanes(a: Lanes, p: Lanes) Lanes {
    const one: Lanes = @splat(1);
    return (a +% (p & (@as(Lanes, @splat(0)) -% (a & one)))) >> @splat(1);
}

pub inline fn mmulLanes(a: Lanes, b: Lanes, p: Lanes, p0i: Lanes) Lanes {
    return mmulOf(lanes, a, b, p, p0i);
}

pub fn rx31(exponent: u32, p: u32, p0i: u32, r2: u32) u32 {
    std.debug.assert(exponent > 0);
    var x = half(r2, p);
    var d: u32 = 1;
    var e = exponent;
    while (true) {
        if (e & 1 != 0) d = mmul(d, x, p, p0i);
        e >>= 1;
        if (e == 0) return d;
        x = mmul(x, x, p, p0i);
    }
}

pub fn div(x: u32, y: u32, p: u32) u32 {
    const iterations = 60;
    var a = y;
    var b = p;
    var u = x;
    var v: u32 = 0;
    for (0..iterations) |_| {
        const a_odd = 0 -% (a & 1);
        const swap = topBitMask(a -% b) & a_odd;
        const t1 = swap & (a ^ b);
        a ^= t1;
        b ^= t1;
        const t2 = swap & (u ^ v);
        u ^= t2;
        v ^= t2;
        a -%= a_odd & b;
        u = sub(u, a_odd & v, p);
        a >>= 1;
        u = half(u, p);
    }
    return v & topBitMask(b -% 2);
}

/// `div` on each lane.
pub fn divLanes(x: Lanes, y: Lanes, p: Lanes) Lanes {
    const iterations = 60;
    const zero: Lanes = @splat(0);
    const one: Lanes = @splat(1);
    var a = y;
    var b = p;
    var u = x;
    var v: Lanes = zero;
    for (0..iterations) |_| {
        const a_odd = zero -% (a & one);
        const swap = topBitMaskLanes(a -% b) & a_odd;
        const t1 = swap & (a ^ b);
        a ^= t1;
        b ^= t1;
        const t2 = swap & (u ^ v);
        u ^= t2;
        v ^= t2;
        a -%= a_odd & b;
        u = subLanes(u, a_odd & v, p);
        a >>= @splat(1);
        u = halfLanes(u, p);
    }
    return v & topBitMaskLanes(b -% @as(Lanes, @splat(2)));
}

test "montgomery multiplication and division" {
    const prime = p0;
    const x: u32 = 123456789;
    const y: u32 = 987654321;
    const product = mmul(mmul(x, y, prime.p, prime.p0i), prime.r2, prime.p, prime.p0i);
    try std.testing.expectEqual(@as(u32, @intCast((@as(u64, x) * y) % prime.p)), product);
    try std.testing.expectEqual(x, div(product, y, prime.p));
    var numerators: Lanes = undefined;
    var denominators: Lanes = undefined;
    for (0..lanes) |lane| {
        numerators[lane] = @intCast((@as(u64, x) * (lane + 3)) % prime.p);
        denominators[lane] = @intCast((@as(u64, y) * (lane + 1)) % prime.p);
    }
    const quotients = divLanes(numerators, denominators, @splat(prime.p));
    for (0..lanes) |lane| try std.testing.expectEqual(div(numerators[lane], denominators[lane], prime.p), quotients[lane]);
}
