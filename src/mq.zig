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

/// Butterflies run on vectors of `lanes` pairs; degrees below `vector_degree_min` stay scalar.
const lanes = 16;
const Lanes = @Vector(lanes, u32);
const vector_degree_min = 2 * lanes;

inline fn addLanes(x: Lanes, y: Lanes) Lanes {
    const modulus: Lanes = @splat(q);
    const a = modulus -% (x + y);
    const b = a +% (modulus & (a >> @splat(16)));
    return modulus - b;
}

inline fn subLanes(x: Lanes, y: Lanes) Lanes {
    const modulus: Lanes = @splat(q);
    const a = y -% x;
    const b = a +% (modulus & (a >> @splat(16)));
    return modulus - b;
}

inline fn halfLanes(x: Lanes) Lanes {
    const modulus: Lanes = @splat(q);
    const one: Lanes = @splat(1);
    return (x + ((@as(Lanes, @splat(0)) -% (x & one)) & modulus)) >> @splat(1);
}

inline fn multiplyLanes(x: Lanes, y: Lanes) Lanes {
    const b = (x * y) *% @as(Lanes, @splat(q_inverse_negated));
    const c = (b >> @splat(16)) * @as(Lanes, @splat(q));
    return (c >> @splat(16)) + @as(Lanes, @splat(1));
}

/// Shuffle masks for butterflies at distance `distance` < lanes, over a chunk of 2 * lanes
/// coefficients: `first` and `second` pick the two inputs of each butterfly, `merged` puts the
/// two outputs back in place, `twiddle` repeats each block's twiddle over its butterflies.
fn SmallLevel(comptime distance: usize) type {
    std.debug.assert(distance < lanes);
    return struct {
        const blocks = lanes / distance;
        const first = masks(0);
        const second = masks(distance);
        const twiddle = twiddleMask();
        const merged = mergedMask();

        fn masks(comptime offset: usize) [lanes]i32 {
            var mask: [lanes]i32 = undefined;
            for (&mask, 0..) |*entry, k| entry.* = @intCast((k / distance) * 2 * distance + k % distance + offset);
            return mask;
        }

        fn twiddleMask() [lanes]i32 {
            var mask: [lanes]i32 = undefined;
            for (&mask, 0..) |*entry, k| entry.* = @intCast(k / distance);
            return mask;
        }

        fn mergedMask() [2 * lanes]i32 {
            var mask: [2 * lanes]i32 = undefined;
            for (&mask, 0..) |*entry, e| {
                const lane: i32 = @intCast((e / (2 * distance)) * distance + e % distance);
                entry.* = if (e % (2 * distance) < distance) lane else ~lane;
            }
            return mask;
        }
    };
}

inline fn loadChunk(a: []const u16, start: usize) @Vector(2 * lanes, u32) {
    const words: @Vector(2 * lanes, u16) = a[start..][0 .. 2 * lanes].*;
    return words;
}

inline fn storeChunk(a: []u16, start: usize, chunk: @Vector(2 * lanes, u32)) void {
    a[start..][0 .. 2 * lanes].* = @as([2 * lanes]u16, @as(@Vector(2 * lanes, u16), @intCast(chunk)));
}

inline fn loadLanes(a: []const u16, start: usize) Lanes {
    const words: @Vector(lanes, u16) = a[start..][0..lanes].*;
    return words;
}

inline fn storeLanes(a: []u16, start: usize, values: Lanes) void {
    a[start..][0..lanes].* = @as([lanes]u16, @as(@Vector(lanes, u16), @intCast(values)));
}

fn forwardLevelSmall(comptime distance: usize, a: []u16, n: usize) void {
    const Level = SmallLevel(distance);
    const m = n / (2 * distance);
    var start: usize = 0;
    while (start < n) : (start += 2 * lanes) {
        const chunk = loadChunk(a, start);
        const block = m + start / (2 * distance);
        const twiddles: @Vector(Level.blocks, u32) = @as(@Vector(Level.blocks, u16), tables.forward[block..][0..Level.blocks].*);
        const s = @shuffle(u32, twiddles, undefined, Level.twiddle);
        const x1 = @shuffle(u32, chunk, undefined, Level.first);
        const x2 = multiplyLanes(@shuffle(u32, chunk, undefined, Level.second), s);
        storeChunk(a, start, @shuffle(u32, addLanes(x1, x2), subLanes(x1, x2), Level.merged));
    }
}

fn forwardLevelWide(a: []u16, n: usize, half_t: usize) void {
    std.debug.assert(half_t >= lanes);
    const m = n / (2 * half_t);
    var start: usize = 0;
    for (0..m) |i| {
        const s: Lanes = @splat(tables.forward[i + m]);
        var j1 = start;
        while (j1 < start + half_t) : (j1 += lanes) {
            const x1 = loadLanes(a, j1);
            const x2 = multiplyLanes(loadLanes(a, j1 + half_t), s);
            storeLanes(a, j1, addLanes(x1, x2));
            storeLanes(a, j1 + half_t, subLanes(x1, x2));
        }
        start += 2 * half_t;
    }
}

pub fn toNtt(logn: u32, a: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    if (n < vector_degree_min) return toNttScalar(logn, a);
    var half_t = n >> 1;
    while (half_t >= lanes) : (half_t >>= 1) forwardLevelWide(a, n, half_t);
    forwardLevelSmall(8, a, n);
    forwardLevelSmall(4, a, n);
    forwardLevelSmall(2, a, n);
    forwardLevelSmall(1, a, n);
}

fn inverseLevelSmall(comptime distance: usize, a: []u16, n: usize) void {
    const Level = SmallLevel(distance);
    const half_m = n / (2 * distance);
    var start: usize = 0;
    while (start < n) : (start += 2 * lanes) {
        const chunk = loadChunk(a, start);
        const block = half_m + start / (2 * distance);
        const twiddles: @Vector(Level.blocks, u32) = @as(@Vector(Level.blocks, u16), tables.inverse[block..][0..Level.blocks].*);
        const s = @shuffle(u32, twiddles, undefined, Level.twiddle);
        const x1 = @shuffle(u32, chunk, undefined, Level.first);
        const x2 = @shuffle(u32, chunk, undefined, Level.second);
        const y1 = halfLanes(addLanes(x1, x2));
        const y2 = multiplyLanes(subLanes(x1, x2), s);
        storeChunk(a, start, @shuffle(u32, y1, y2, Level.merged));
    }
}

fn inverseLevelWide(a: []u16, n: usize, t: usize) void {
    std.debug.assert(t >= lanes);
    const half_m = n / (2 * t);
    var start: usize = 0;
    for (0..half_m) |i| {
        const s: Lanes = @splat(tables.inverse[i + half_m]);
        var j1 = start;
        while (j1 < start + t) : (j1 += lanes) {
            const x1 = loadLanes(a, j1);
            const x2 = loadLanes(a, j1 + t);
            storeLanes(a, j1, halfLanes(addLanes(x1, x2)));
            storeLanes(a, j1 + t, multiplyLanes(subLanes(x1, x2), s));
        }
        start += 2 * t;
    }
}

pub fn fromNtt(logn: u32, a: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    if (n < vector_degree_min) return fromNttScalar(logn, a);
    inverseLevelSmall(1, a, n);
    inverseLevelSmall(2, a, n);
    inverseLevelSmall(4, a, n);
    inverseLevelSmall(8, a, n);
    var t: usize = lanes;
    while (t < n) : (t <<= 1) inverseLevelWide(a, n, t);
}

fn toNttScalar(logn: u32, a: []u16) void {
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

fn fromNttScalar(logn: u32, a: []u16) void {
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
    var scalar = b;
    toNttScalar(logn, &scalar);
    try std.testing.expectEqualSlices(u16, &scalar, &a);
    fromNtt(logn, &a);
    try std.testing.expectEqualSlices(u16, &b, &a);
    fromNttScalar(logn, &scalar);
    try std.testing.expectEqualSlices(u16, &b, &scalar);
    var c = a;
    toNtt(logn, &c);
    var d = c;
    try std.testing.expect(divideNtt(logn, &d, &c));
    fromNtt(logn, &d);
    internalToExternal(logn, &d);
    try std.testing.expectEqual(@as(u16, 1), d[0]);
    for (d[1..]) |value| try std.testing.expectEqual(@as(u16, 0), value);
}
