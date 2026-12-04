const std = @import("std");
const params = @import("params.zig");
const codec = @import("codec.zig");
const tables = @import("ntt_tables.zig");

const q = params.q;
const q_inverse_negated: u32 = 4143984639;
const montgomery_squared: u32 = 5664;

pub const squared_norm_bound = [_]u32{
    0,       101498,  208714,   428865,   892039,   1852696,
    3842630, 7959734, 16468416, 34034726, 70265242,
};

inline fn add(x: u32, y: u32) u32 {
    const a = q -% (x + y);
    const b = a +% (q & (a >> 16));
    return q - b;
}

inline fn sub(x: u32, y: u32) u32 {
    const a = y -% x;
    const b = a +% (q & (a >> 16));
    return q - b;
}

inline fn half(x: u32) u32 {
    return (x + ((0 -% (x & 1)) & q)) >> 1;
}

inline fn reduce(x: u32) u32 {
    const b = x *% q_inverse_negated;
    const c = (b >> 16) * q;
    return (c >> 16) + 1;
}

inline fn multiply(x: u32, y: u32) u32 {
    return reduce(x * y);
}

fn divide(x: u32, y_plain: u32) u32 {
    const y = multiply(y_plain, montgomery_squared);
    const y2 = multiply(y, y);
    const y3 = multiply(y2, y);
    const y5 = multiply(y3, y2);
    const y10 = multiply(y5, y5);
    const y20 = multiply(y10, y10);
    const y40 = multiply(y20, y20);
    const y80 = multiply(y40, y40);
    const y160 = multiply(y80, y80);
    const y163 = multiply(y160, y3);
    const y323 = multiply(y163, y160);
    const y646 = multiply(y323, y323);
    const y1292 = multiply(y646, y646);
    const y1455 = multiply(y1292, y163);
    const y2910 = multiply(y1455, y1455);
    const y5820 = multiply(y2910, y2910);
    const y6143 = multiply(y5820, y323);
    const y12286 = multiply(y6143, y6143);
    const inverse = multiply(y12286, y);
    return multiply(x, inverse);
}

pub fn signedToExternal(logn: u32, v: []const i16, out: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(v.len >= n);
    std.debug.assert(out.len >= n);
    for (v[0..n], out[0..n]) |value, *result| {
        const x: u32 = @bitCast(@as(i32, value));
        result.* = @truncate(x +% ((x >> 16) & q));
    }
}

pub fn smallToInternal(logn: u32, f: []const i8, out: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(f.len >= n);
    std.debug.assert(out.len >= n);
    for (f[0..n], out[0..n]) |value, *result| {
        const x: u32 = @bitCast(-@as(i32, value));
        result.* = @intCast(q - (x +% ((x >> 16) & q)));
    }
}

pub fn internalToSmall(logn: u32, d: []const u16, f: []i8) bool {
    const n = params.degree(logn);
    std.debug.assert(d.len >= n);
    std.debug.assert(f.len >= n);
    var overflow: u32 = 0;
    for (d[0..n], f[0..n]) |value, *result| {
        const x = add(value, 128);
        overflow |= x >> 8;
        result.* = @bitCast(@as(u8, @truncate(x -% 128)));
    }
    return overflow == 0;
}

pub fn externalToInternal(logn: u32, a: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    for (a[0..n]) |*value| {
        const x: u32 = value.*;
        value.* = @intCast(x + (q & ((x -% 1) >> 16)));
    }
}

pub fn internalToExternal(logn: u32, a: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    for (a[0..n]) |*value| {
        const x = @as(u32, value.*) -% q;
        value.* = @truncate(x +% (q & (x >> 16)));
    }
}

pub fn toNtt(logn: u32, a: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    var t = n;
    var level: u32 = 0;
    while (level < logn) : (level += 1) {
        const m = @as(usize, 1) << @intCast(level);
        const half_t = t >> 1;
        var start: usize = 0;
        for (0..m) |i| {
            const s: u32 = tables.forward[i + m];
            for (start..start + half_t) |j1| {
                const j2 = j1 + half_t;
                const x1: u32 = a[j1];
                const x2 = multiply(a[j2], s);
                a[j1] = @intCast(add(x1, x2));
                a[j2] = @intCast(sub(x1, x2));
            }
            start += t;
        }
        t = half_t;
    }
}

pub fn fromNtt(logn: u32, a: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    var t: usize = 1;
    var level: u32 = 0;
    while (level < logn) : (level += 1) {
        const half_m = @as(usize, 1) << @intCast(logn - 1 - level);
        const double_t = t << 1;
        var start: usize = 0;
        for (0..half_m) |i| {
            const s: u32 = tables.inverse[i + half_m];
            for (start..start + t) |j1| {
                const j2 = j1 + t;
                const x1: u32 = a[j1];
                const x2: u32 = a[j2];
                a[j1] = @intCast(half(add(x1, x2)));
                a[j2] = @intCast(multiply(sub(x1, x2), s));
            }
            start += double_t;
        }
        t = double_t;
    }
}

pub fn multiplyNtt(logn: u32, a: []u16, b: []const u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    std.debug.assert(b.len >= n);
    for (a[0..n], b[0..n]) |*x, y| {
        x.* = @intCast(multiply(multiply(x.*, y), montgomery_squared));
    }
}

pub fn divideNtt(logn: u32, a: []u16, b: []const u16) bool {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    std.debug.assert(b.len >= n);
    var nonzero: u32 = 0xFFFFFFFF;
    for (a[0..n], b[0..n]) |*x, y| {
        nonzero &= @as(u32, y) -% q;
        x.* = @intCast(divide(x.*, y));
    }
    return (nonzero >> 16) != 0;
}

pub fn subtractInternal(logn: u32, a: []u16, b: []const u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    std.debug.assert(b.len >= n);
    for (a[0..n], b[0..n]) |*x, y| x.* = @intCast(sub(x.*, y));
}

pub fn squaredNormBounded(logn: u32, a: []const u16) u32 {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    var sum: u32 = 0;
    var saturated: u32 = 0;
    for (a[0..n]) |value| {
        const x: u32 = value;
        const above_half = ((q - 1) >> 1) -% x >> 16;
        const y: i32 = @bitCast(x -% (above_half & q));
        sum +%= @bitCast(y *% y);
        saturated |= sum;
        saturated |= @bitCast(codec.coefficient_bound - y);
        saturated |= @bitCast(codec.coefficient_bound + y);
    }
    return sum | (0 -% (saturated >> 31));
}

pub fn signedSquaredNorm(logn: u32, a: []const i16) u32 {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    var sum: u32 = 0;
    for (a[0..n]) |value| {
        const x: i32 = value;
        sum +%= @bitCast(x * x);
    }
    return sum;
}

pub fn smallIsInvertible(logn: u32, f: []const i8, scratch: []u16) bool {
    const n = params.degree(logn);
    std.debug.assert(scratch.len >= n);
    smallToInternal(logn, f, scratch);
    toNtt(logn, scratch);
    var nonzero: u32 = 0xFFFFFFFF;
    for (scratch[0..n]) |value| nonzero &= @as(u32, value) -% q;
    return (nonzero >> 16) != 0;
}

pub fn divideSmallToExternal(logn: u32, f: []const i8, g: []const i8, h: []u16, scratch: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(h.len >= n);
    std.debug.assert(scratch.len >= n);
    smallToInternal(logn, f, scratch);
    smallToInternal(logn, g, h);
    toNtt(logn, scratch);
    toNtt(logn, h);
    for (h[0..n], scratch[0..n]) |*x, y| x.* = @intCast(divide(x.*, y));
    internalToExternal(logn, h);
}

test "ntt round trip and division" {
    const logn = params.logn_512;
    var a: [512]u16 = undefined;
    var b: [512]u16 = undefined;
    var prng = std.Random.DefaultPrng.init(3);
    for (&a) |*value| value.* = prng.random().intRangeAtMost(u16, 1, q);
    b = a;
    toNtt(logn, &a);
    fromNtt(logn, &a);
    try std.testing.expectEqualSlices(u16, &b, &a);
    var c = a;
    toNtt(logn, &c);
    var d = c;
    try std.testing.expect(divideNtt(logn, &d, &c));
    fromNtt(logn, &d);
    internalToExternal(logn, &d);
    try std.testing.expectEqual(@as(u16, 1), d[0]);
    for (d[1..]) |value| try std.testing.expectEqual(@as(u16, 0), value);
}
