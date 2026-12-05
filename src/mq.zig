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

/// Butterflies run on vectors of `lanes` 16-bit values in [1, q]; degrees below
/// `vector_degree_min` stay scalar. @select computes both of its operands, hence the wrapping
/// arithmetic in the branch not taken.
const lanes = 16;
const Lanes = @Vector(lanes, u16);
const Wide = @Vector(lanes, u32);
const vector_degree_min = 2 * lanes;
const modulus_lanes: Lanes = @splat(q);

/// Montgomery multiplication with R = 2^16 in the vector butterflies: a twiddle s of the tables
/// (s = w * 2^32 mod q, for the 2^-32 of `mmul`) is stored as s * 2^-16 mod q, so that the
/// product is the same residue, together with its product by -1/q mod 2^16.
const montgomery_factor: u32 = 16;
const q_inverse_negated_16: u16 = @truncate(q_inverse_negated);

const Twiddles16 = struct { value: [1024]u16, prime: [1024]u16 };

fn twiddlesFor16(comptime source: [1024]u16) Twiddles16 {
    @setEvalBranchQuota(200_000);
    var result: Twiddles16 = undefined;
    const inverse_r = inverseModQ(1 << montgomery_factor);
    for (source, 0..) |entry, index| {
        const value: u32 = (@as(u32, entry) * inverse_r) % q;
        const canonical: u16 = @intCast(if (value == 0) q else value);
        result.value[index] = canonical;
        result.prime[index] = canonical *% q_inverse_negated_16;
    }
    return result;
}

fn inverseModQ(x: u32) u32 {
    var result: u32 = 1;
    var base = x % q;
    var exponent: u32 = q - 2;
    while (exponent > 0) : (exponent >>= 1) {
        if (exponent & 1 == 1) result = (result * base) % q;
        base = (base * base) % q;
    }
    return result;
}

const forward_16 = twiddlesFor16(tables.forward);
const inverse_16 = twiddlesFor16(tables.inverse);

inline fn addLanes(x: Lanes, y: Lanes) Lanes {
    const sum = x + y;
    return @select(u16, sum > modulus_lanes, sum -% modulus_lanes, sum);
}

inline fn subLanes(x: Lanes, y: Lanes) Lanes {
    return @select(u16, x > y, x -% y, (x + modulus_lanes) -% y);
}

inline fn halfLanes(x: Lanes) Lanes {
    const one: Lanes = @splat(1);
    return (x + ((@as(Lanes, @splat(0)) -% (x & one)) & modulus_lanes)) >> @splat(1);
}

/// x * s * 2^-16 mod q in [1, q], for x, s in [1, q] and prime = s * (-1/q) mod 2^16.
inline fn multiplyLanes(x: Lanes, s: Lanes, prime: Lanes) Lanes {
    const m = x *% prime;
    const t = @as(Wide, x) * @as(Wide, s) + @as(Wide, m) * @as(Wide, @splat(q));
    const u: Lanes = @truncate(t >> @splat(montgomery_factor));
    return @select(u16, u > modulus_lanes, u -% modulus_lanes, u);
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

inline fn loadChunk(a: []const u16, start: usize) @Vector(2 * lanes, u16) {
    return a[start..][0 .. 2 * lanes].*;
}

inline fn storeChunk(a: []u16, start: usize, chunk: @Vector(2 * lanes, u16)) void {
    a[start..][0 .. 2 * lanes].* = chunk;
}

inline fn loadLanes(a: []const u16, start: usize) Lanes {
    return a[start..][0..lanes].*;
}

inline fn storeLanes(a: []u16, start: usize, values: Lanes) void {
    a[start..][0..lanes].* = values;
}

fn forwardLevelSmall(comptime distance: usize, a: []u16, n: usize) void {
    const Level = SmallLevel(distance);
    const m = n / (2 * distance);
    var start: usize = 0;
    while (start < n) : (start += 2 * lanes) {
        const chunk = loadChunk(a, start);
        const block = m + start / (2 * distance);
        const twiddles: @Vector(Level.blocks, u16) = forward_16.value[block..][0..Level.blocks].*;
        const primes: @Vector(Level.blocks, u16) = forward_16.prime[block..][0..Level.blocks].*;
        const s = @shuffle(u16, twiddles, undefined, Level.twiddle);
        const s_prime = @shuffle(u16, primes, undefined, Level.twiddle);
        const x1 = @shuffle(u16, chunk, undefined, Level.first);
        const x2 = multiplyLanes(@shuffle(u16, chunk, undefined, Level.second), s, s_prime);
        storeChunk(a, start, @shuffle(u16, addLanes(x1, x2), subLanes(x1, x2), Level.merged));
    }
}

fn forwardLevelWide(a: []u16, n: usize, half_t: usize) void {
    std.debug.assert(half_t >= lanes);
    const m = n / (2 * half_t);
    var start: usize = 0;
    for (0..m) |i| {
        const s: Lanes = @splat(forward_16.value[i + m]);
        const s_prime: Lanes = @splat(forward_16.prime[i + m]);
        var j1 = start;
        while (j1 < start + half_t) : (j1 += lanes) {
            const x1 = loadLanes(a, j1);
            const x2 = multiplyLanes(loadLanes(a, j1 + half_t), s, s_prime);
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
        const twiddles: @Vector(Level.blocks, u16) = inverse_16.value[block..][0..Level.blocks].*;
        const primes: @Vector(Level.blocks, u16) = inverse_16.prime[block..][0..Level.blocks].*;
        const s = @shuffle(u16, twiddles, undefined, Level.twiddle);
        const s_prime = @shuffle(u16, primes, undefined, Level.twiddle);
        const x1 = @shuffle(u16, chunk, undefined, Level.first);
        const x2 = @shuffle(u16, chunk, undefined, Level.second);
        const y1 = halfLanes(addLanes(x1, x2));
        const y2 = multiplyLanes(subLanes(x1, x2), s, s_prime);
        storeChunk(a, start, @shuffle(u16, y1, y2, Level.merged));
    }
}

fn inverseLevelWide(a: []u16, n: usize, t: usize) void {
    std.debug.assert(t >= lanes);
    const half_m = n / (2 * t);
    var start: usize = 0;
    for (0..half_m) |i| {
        const s: Lanes = @splat(inverse_16.value[i + half_m]);
        const s_prime: Lanes = @splat(inverse_16.prime[i + half_m]);
        var j1 = start;
        while (j1 < start + t) : (j1 += lanes) {
            const x1 = loadLanes(a, j1);
            const x2 = loadLanes(a, j1 + t);
            storeLanes(a, j1, halfLanes(addLanes(x1, x2)));
            storeLanes(a, j1 + t, multiplyLanes(subLanes(x1, x2), s, s_prime));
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

test "the 16-bit vector NTT matches the scalar one at every vector degree" {
    var prng = std.Random.DefaultPrng.init(7);
    var logn: u32 = 5;
    while (logn <= params.logn_1024) : (logn += 1) {
        const n = params.degree(logn);
        for (0..12) |round| {
            var a: [1024]u16 = undefined;
            for (a[0..n]) |*value| value.* = switch (round) {
                0 => 1,
                1 => q,
                2 => @intCast(q - 1),
                else => prng.random().intRangeAtMost(u16, 1, q),
            };
            var scalar = a;
            toNtt(logn, &a);
            toNttScalar(logn, &scalar);
            try std.testing.expectEqualSlices(u16, scalar[0..n], a[0..n]);
            fromNtt(logn, &a);
            fromNttScalar(logn, &scalar);
            try std.testing.expectEqualSlices(u16, scalar[0..n], a[0..n]);
        }
    }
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
