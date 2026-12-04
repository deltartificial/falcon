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

test "montgomery multiplication and division" {
    const prime = p0;
    const x: u32 = 123456789;
    const y: u32 = 987654321;
    const product = mmul(mmul(x, y, prime.p, prime.p0i), prime.r2, prime.p, prime.p0i);
    try std.testing.expectEqual(@as(u32, @intCast((@as(u64, x) * y) % prime.p)), product);
    try std.testing.expectEqual(x, div(product, y, prime.p));
}
