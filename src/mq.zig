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

/// The square of the Montgomery factor 2^16 of the lanes, modulo q.
const montgomery_squared_16: u16 = @intCast((@as(u64, 1) << 32) % q);

/// divide on lanes, in the Montgomery domain of the lanes (2^16 where `multiply` has 2^32): the
/// same chain, so y^(q-2) and the quotient x / y, as the representative in [1, q].
fn divideLanes(x: Lanes, y_plain: Lanes) Lanes {
    const y = productLanes(y_plain, @splat(montgomery_squared_16));
    const y2 = productLanes(y, y);
    const y3 = productLanes(y2, y);
    const y5 = productLanes(y3, y2);
    const y10 = productLanes(y5, y5);
    const y20 = productLanes(y10, y10);
    const y40 = productLanes(y20, y20);
    const y80 = productLanes(y40, y40);
    const y160 = productLanes(y80, y80);
    const y163 = productLanes(y160, y3);
    const y323 = productLanes(y163, y160);
    const y646 = productLanes(y323, y323);
    const y1292 = productLanes(y646, y646);
    const y1455 = productLanes(y1292, y163);
    const y2910 = productLanes(y1455, y1455);
    const y5820 = productLanes(y2910, y2910);
    const y6143 = productLanes(y5820, y323);
    const y12286 = productLanes(y6143, y6143);
    const inverse = productLanes(y12286, y);
    return productLanes(x, inverse);
}

/// x * y * 2^-16 mod q in [1, q], for x, y in [1, q].
inline fn productLanes(x: Lanes, y: Lanes) Lanes {
    return multiplyLanes(x, y, y *% @as(Lanes, @splat(q_inverse_negated_16)));
}

/// a[i] = divide(a[i], b[i]) for i below n, on lanes where they fill.
fn divideAll(n: usize, a: []u16, b: []const u16) void {
    var start: usize = 0;
    while (start + lanes <= n) : (start += lanes) {
        storeLanes(a, start, divideLanes(loadLanes(a, start), loadLanes(b, start)));
    }
    for (a[start..n], b[start..n]) |*x, y| x.* = @intCast(divide(x.*, y));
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

/// signedToExternal then externalToInternal: x <= 0 becomes x + q.
pub fn signedToInternal(logn: u32, v: []const i16, out: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(v.len >= n);
    std.debug.assert(out.len >= n);
    if (n < lanes) {
        signedToExternal(logn, v, out);
        return externalToInternal(logn, out);
    }
    var start: usize = 0;
    while (start < n) : (start += lanes) {
        const x: @Vector(lanes, i16) = v[start..][0..lanes].*;
        const raw: Lanes = @bitCast(x);
        const lifted = raw +% modulus_lanes;
        storeLanes(out, start, @select(u16, x <= @as(@Vector(lanes, i16), @splat(0)), lifted, raw));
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
    if (n >= lanes) {
        var start: usize = 0;
        while (start < n) : (start += lanes) {
            const x = loadLanes(a, start);
            storeLanes(a, start, @select(u16, x == @as(Lanes, @splat(0)), modulus_lanes, x));
        }
        return;
    }
    for (a[0..n]) |*value| {
        const x: u32 = value.*;
        value.* = @intCast(x + (q & ((x -% 1) >> 16)));
    }
}

pub fn internalToExternal(logn: u32, a: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    if (n >= lanes) {
        var start: usize = 0;
        while (start < n) : (start += lanes) {
            const x = loadLanes(a, start);
            storeLanes(a, start, @select(u16, x == modulus_lanes, @as(Lanes, @splat(0)), x));
        }
        return;
    }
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
const inverse_16 = twiddlesFor16(doubled(tables.inverse));

/// The inverse twiddles without their factor 1/2: fromNtt divides by 2^logn once, at the end.
fn doubled(comptime source: [1024]u16) [1024]u16 {
    @setEvalBranchQuota(100_000);
    var result: [1024]u16 = undefined;
    for (source, 0..) |entry, index| result[index] = @intCast((2 * @as(u32, entry)) % q);
    return result;
}

/// 2^16 / 2^logn modulo q, as multiplyLanes takes it: its product by x is x / 2^logn.
const inverse_degree_16 = inverseDegreeScales(16);
/// 2^32 / 2^logn modulo q: x / 2^logn from the Montgomery product x 2^-16 of multiplyLanes.
const inverse_degree_32 = inverseDegreeScales(32);

fn inverseDegreeScales(comptime shift: u6) [params.logn_max + 1]Twiddles16Entry {
    @setEvalBranchQuota(100_000);
    var scales: [params.logn_max + 1]Twiddles16Entry = undefined;
    for (&scales, 0..) |*scale, logn| {
        const value: u32 = @intCast(((@as(u64, 1) << shift) % q * inverseModQ(@as(u32, 1) << logn)) % q);
        const canonical: u16 = @intCast(if (value == 0) q else value);
        scale.* = .{ .value = canonical, .prime = canonical *% q_inverse_negated_16 };
    }
    return scales;
}
const Twiddles16Entry = struct { value: u16, prime: u16 };

inline fn addLanes(x: Lanes, y: Lanes) Lanes {
    const sum = x + y;
    return @select(u16, sum > modulus_lanes, sum -% modulus_lanes, sum);
}

inline fn subLanes(x: Lanes, y: Lanes) Lanes {
    return @select(u16, x > y, x -% y, (x + modulus_lanes) -% y);
}

const SignedLanes = @Vector(lanes, i16);
const SignedWideLanes = @Vector(lanes, i32);

const Half = @Vector(8, i16);

/// The high half of 2 * a * b, by lane: SQDMULH.
inline fn doubledHigh(a: Half, b: Half) Half {
    return asm ("sqdmulh %[r].8h, %[a].8h, %[b].8h"
        : [r] "=w" (-> Half),
        : [a] "w" (a),
          [b] "w" (b),
    );
}

/// x * s * 2^-16 mod q in [1, q], for x, s in [1, q] and prime = s * (-1/q) mod 2^16: with
/// m = -x * prime = x * s / q mod 2^16, x * s - m * q is a multiple of 2^16, and its quotient
/// is in (-q, q): half the difference of the doubled high halves.
inline fn multiplyLanes(x: Lanes, s: Lanes, prime: Lanes) Lanes {
    if (comptime @import("builtin").cpu.arch != .aarch64) return multiplyLanesWide(x, s, prime);
    const m: SignedLanes = @bitCast(@as(Lanes, @splat(0)) -% (x *% prime));
    const xs: SignedLanes = @bitCast(x);
    const ss: SignedLanes = @bitCast(s);
    const modulus: Half = @splat(q);
    const low_mask = [8]i32{ 0, 1, 2, 3, 4, 5, 6, 7 };
    const high_mask = [8]i32{ 8, 9, 10, 11, 12, 13, 14, 15 };
    const joined_mask = [lanes]i32{ 0, 1, 2, 3, 4, 5, 6, 7, -1, -2, -3, -4, -5, -6, -7, -8 };
    const low = halfProduct(@shuffle(i16, xs, undefined, low_mask), @shuffle(i16, ss, undefined, low_mask), @shuffle(i16, m, undefined, low_mask), modulus);
    const high = halfProduct(@shuffle(i16, xs, undefined, high_mask), @shuffle(i16, ss, undefined, high_mask), @shuffle(i16, m, undefined, high_mask), modulus);
    const r: SignedLanes = @shuffle(i16, low, high, joined_mask);
    const lifted = r +% @select(i16, r <= @as(SignedLanes, @splat(0)), @as(SignedLanes, @splat(q)), @as(SignedLanes, @splat(0)));
    return @bitCast(lifted);
}

/// (x * s - m * q) / 2^16 on eight lanes, for x * s = m * q mod 2^16.
inline fn halfProduct(x: Half, s: Half, m: Half, modulus: Half) Half {
    const t = doubledHigh(x, s);
    const u = doubledHigh(m, modulus);
    // |t| < 2^13 and |u| < 2^14: the difference fits, and it is even.
    return (t -% u) >> @splat(1);
}

inline fn multiplyLanesWide(x: Lanes, s: Lanes, prime: Lanes) Lanes {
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
        const y1 = addLanes(x1, x2);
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
            storeLanes(a, j1, addLanes(x1, x2));
            storeLanes(a, j1 + t, multiplyLanes(subLanes(x1, x2), s, s_prime));
        }
        start += 2 * t;
    }
}

pub fn fromNtt(logn: u32, a: []u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    if (n < vector_degree_min) return fromNttScalar(logn, a);
    fromNttScaled(logn, a, inverse_degree_16[logn]);
}

/// multiplyNtt then fromNtt: the product's correction by 2^16 joins the division by 2^logn,
/// one Montgomery product less per coefficient, the same residues.
pub fn multiplyFromNtt(logn: u32, a: []u16, b: []const u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    std.debug.assert(b.len >= n);
    if (n < vector_degree_min) {
        multiplyNtt(logn, a, b);
        return fromNttScalar(logn, a);
    }
    var start: usize = 0;
    while (start < n) : (start += lanes) {
        const y = loadLanes(b, start);
        storeLanes(a, start, multiplyLanes(loadLanes(a, start), y, y *% @as(Lanes, @splat(q_inverse_negated_16))));
    }
    fromNttScaled(logn, a, inverse_degree_32[logn]);
}

fn fromNttScaled(logn: u32, a: []u16, scale: Twiddles16Entry) void {
    const n = params.degree(logn);
    std.debug.assert(n >= vector_degree_min);
    inverseLevelSmall(1, a, n);
    inverseLevelSmall(2, a, n);
    inverseLevelSmall(4, a, n);
    inverseLevelSmall(8, a, n);
    var t: usize = lanes;
    while (t < n) : (t <<= 1) inverseLevelWide(a, n, t);
    const s: Lanes = @splat(scale.value);
    const s_prime: Lanes = @splat(scale.prime);
    var j: usize = 0;
    while (j < n) : (j += lanes) storeLanes(a, j, multiplyLanes(loadLanes(a, j), s, s_prime));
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
    if (n >= lanes) {
        // x * y * 2^-16, then times 2^32 * 2^-16: the plain product, as mmul twice gives it.
        const scale: u16 = @intCast((@as(u64, 1) << 32) % q);
        const scale_lanes: Lanes = @splat(scale);
        const scale_prime: Lanes = @splat(scale *% q_inverse_negated_16);
        var start: usize = 0;
        while (start < n) : (start += lanes) {
            const y = loadLanes(b, start);
            const product = multiplyLanes(loadLanes(a, start), y, y *% @as(Lanes, @splat(q_inverse_negated_16)));
            storeLanes(a, start, multiplyLanes(product, scale_lanes, scale_prime));
        }
        return;
    }
    for (a[0..n], b[0..n]) |*x, y| {
        x.* = @intCast(multiply(multiply(x.*, y), montgomery_squared));
    }
}

pub fn divideNtt(logn: u32, a: []u16, b: []const u16) bool {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    std.debug.assert(b.len >= n);
    var nonzero: u32 = 0xFFFFFFFF;
    for (b[0..n]) |y| nonzero &= @as(u32, y) -% q;
    divideAll(n, a, b);
    return (nonzero >> 16) != 0;
}

pub fn subtractInternal(logn: u32, a: []u16, b: []const u16) void {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    std.debug.assert(b.len >= n);
    if (n >= lanes) {
        var start: usize = 0;
        while (start < n) : (start += lanes) storeLanes(a, start, subLanes(loadLanes(a, start), loadLanes(b, start)));
        return;
    }
    for (a[0..n], b[0..n]) |*x, y| x.* = @intCast(sub(x.*, y));
}

pub fn squaredNormBounded(logn: u32, a: []const u16) u32 {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    if (n >= lanes) return squaredNormBoundedLanes(n, a);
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

/// squaredNormBounded on lanes. Each square is below 2^26, so the running sum cannot wrap past 2^32
/// without first reaching 2^31: saturating on a 64-bit total of at least 2^31 is the same rule as
/// saturating on any running sum with bit 31 set. Each lane adds at most n / lanes <= 64 squares.
fn squaredNormBoundedLanes(n: usize, a: []const u16) u32 {
    const Signed = @Vector(lanes, i32);
    const half_q: Lanes = @splat((q - 1) >> 1);
    const bound: Signed = @splat(codec.coefficient_bound);
    var sums: @Vector(lanes, u32) = @splat(0);
    var out_of_bound: @Vector(lanes, bool) = @splat(false);
    var start: usize = 0;
    while (start < n) : (start += lanes) {
        const x = loadLanes(a, start);
        const centred: Signed = @select(i32, x > half_q, @as(Signed, x) - @as(Signed, @splat(q)), @as(Signed, x));
        sums += @bitCast(centred * centred);
        out_of_bound = out_of_bound | (centred > bound) | (centred < -bound);
    }
    const total = @reduce(.Add, @as(@Vector(lanes, u64), sums));
    if (total >= (1 << 31) or @reduce(.Or, out_of_bound)) return std.math.maxInt(u32);
    return @intCast(total);
}

/// squaredNormBounded of target - product mod q, target in [0, q) and product in [1, q]: q is
/// odd, so the centred representative is unique and one pass gives what the conversions,
/// the subtraction and the norm give in four.
pub fn differenceSquaredNorm(logn: u32, target: []u16, product: []const u16) u32 {
    const n = params.degree(logn);
    std.debug.assert(target.len >= n);
    std.debug.assert(product.len >= n);
    if (n < lanes) {
        externalToInternal(logn, target);
        subtractInternal(logn, target, product);
        internalToExternal(logn, target);
        return squaredNormBounded(logn, target);
    }
    const Signed = @Vector(lanes, i32);
    const half_q: Signed = @splat((q - 1) >> 1);
    const modulus: Signed = @splat(q);
    const bound: Signed = @splat(codec.coefficient_bound);
    var sums: @Vector(lanes, u32) = @splat(0);
    var out_of_bound: @Vector(lanes, bool) = @splat(false);
    var start: usize = 0;
    while (start < n) : (start += lanes) {
        const difference = @as(Signed, loadLanes(target, start)) - @as(Signed, loadLanes(product, start));
        const raised = @select(i32, difference < -half_q, difference + modulus, difference);
        const centred = @select(i32, raised > half_q, raised - modulus, raised);
        sums += @bitCast(centred * centred);
        out_of_bound = out_of_bound | (centred > bound) | (centred < -bound);
    }
    const total = @reduce(.Add, @as(@Vector(lanes, u64), sums));
    if (total >= (1 << 31) or @reduce(.Or, out_of_bound)) return std.math.maxInt(u32);
    return @intCast(total);
}

pub fn signedSquaredNorm(logn: u32, a: []const i16) u32 {
    const n = params.degree(logn);
    std.debug.assert(a.len >= n);
    if (n >= lanes) {
        var sums: @Vector(lanes, u32) = @splat(0);
        var start: usize = 0;
        while (start < n) : (start += lanes) {
            const x: @Vector(lanes, i32) = @as(@Vector(lanes, i16), a[start..][0..lanes].*);
            sums +%= @bitCast(x *% x);
        }
        return @reduce(.Add, sums);
    }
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
    divideAll(n, h, scratch);
    internalToExternal(logn, h);
}

test "division on lanes matches the scalar one" {
    var prng = std.Random.DefaultPrng.init(11);
    const random = prng.random();
    for (0..2000) |round| {
        var x: [lanes]u16 = undefined;
        var y: [lanes]u16 = undefined;
        for (&x, &y, 0..) |*xv, *yv, lane| {
            xv.* = random.intRangeAtMost(u16, 1, q);
            yv.* = if ((round + lane) % 97 == 0) q else random.intRangeAtMost(u16, 1, q);
        }
        const actual: [lanes]u16 = divideLanes(x, y);
        for (actual, x, y) |value, xv, yv| try std.testing.expectEqual(@as(u16, @intCast(divide(xv, yv))), value);
    }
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

test "the vector passes of verification match their scalar forms" {
    var prng = std.Random.DefaultPrng.init(11);
    const random = prng.random();
    var logn: u32 = 4;
    while (logn <= params.logn_1024) : (logn += 1) {
        const n = params.degree(logn);
        for (0..20) |round| {
            var signed: [1024]i16 = undefined;
            var a: [1024]u16 = undefined;
            var b: [1024]u16 = undefined;
            for (signed[0..n], a[0..n], b[0..n]) |*s, *x, *y| {
                s.* = switch (round) {
                    0 => 0,
                    1 => -codec.coefficient_bound,
                    2 => codec.coefficient_bound,
                    3 => -@as(i16, q - 1),
                    else => random.intRangeAtMost(i16, -@as(i16, q - 1), q - 1),
                };
                x.* = switch (round) {
                    0 => q,
                    1 => 1,
                    2 => (q - 1) >> 1,
                    3 => (q + 1) >> 1,
                    else => random.intRangeAtMost(u16, 1, q),
                };
                y.* = random.intRangeAtMost(u16, 1, q);
            }
            if (round == 4) for (a[0..n], 0..) |*x, index| {
                x.* = if (index % 2 == 0) codec.coefficient_bound else q - codec.coefficient_bound;
            };

            var expected_norm: u32 = 0;
            for (signed[0..n]) |value| expected_norm +%= @bitCast(@as(i32, value) * @as(i32, value));
            try std.testing.expectEqual(expected_norm, signedSquaredNorm(logn, &signed));

            var internal: [1024]u16 = undefined;
            signedToInternal(logn, &signed, &internal);
            for (signed[0..n], internal[0..n]) |value, got| {
                const external: u32 = @intCast(@mod(@as(i32, value), @as(i32, q)));
                try std.testing.expectEqual(@as(u16, @intCast(if (external == 0) q else external)), got);
            }

            var product = a;
            multiplyNtt(logn, &product, &b);
            for (a[0..n], b[0..n], product[0..n]) |x, y, got| {
                try std.testing.expectEqual(@as(u16, @intCast(multiply(multiply(x, y), montgomery_squared))), got);
            }

            var difference = a;
            subtractInternal(logn, &difference, &b);
            for (a[0..n], b[0..n], difference[0..n]) |x, y, got| try std.testing.expectEqual(@as(u16, @intCast(sub(x, y))), got);

            var expected_sum: u32 = 0;
            var saturated: u32 = 0;
            for (a[0..n]) |value| {
                const x: u32 = value;
                const above_half = ((q - 1) >> 1) -% x >> 16;
                const y: i32 = @bitCast(x -% (above_half & q));
                expected_sum +%= @bitCast(y *% y);
                saturated |= expected_sum;
                saturated |= @bitCast(codec.coefficient_bound - y);
                saturated |= @bitCast(codec.coefficient_bound + y);
            }
            try std.testing.expectEqual(expected_sum | (0 -% (saturated >> 31)), squaredNormBounded(logn, &a));

            var external = a;
            internalToExternal(logn, &external);
            for (a[0..n], external[0..n]) |x, got| try std.testing.expectEqual(if (x == q) 0 else x, got);
            externalToInternal(logn, &external);
            try std.testing.expectEqualSlices(u16, a[0..n], external[0..n]);
        }
    }
}

test "multiplyFromNtt matches multiplyNtt then fromNtt at every degree" {
    var prng = std.Random.DefaultPrng.init(17);
    const random = prng.random();
    for (params.logn_min..params.logn_max + 1) |level| {
        const logn: u32 = @intCast(level);
        const n = params.degree(logn);
        for (0..20) |_| {
            var a: [params.n_max]u16 = undefined;
            var b: [params.n_max]u16 = undefined;
            for (a[0..n], b[0..n]) |*x, *y| {
                x.* = random.intRangeAtMost(u16, 1, q);
                y.* = random.intRangeAtMost(u16, 1, q);
            }
            var expected = a;
            multiplyNtt(logn, expected[0..n], b[0..n]);
            fromNtt(logn, expected[0..n]);
            multiplyFromNtt(logn, a[0..n], b[0..n]);
            try std.testing.expectEqualSlices(u16, expected[0..n], a[0..n]);
        }
    }
}

test "differenceSquaredNorm matches the conversions, subtraction and norm at every degree" {
    var prng = std.Random.DefaultPrng.init(23);
    const random = prng.random();
    for (params.logn_min..params.logn_max + 1) |level| {
        const logn: u32 = @intCast(level);
        const n = params.degree(logn);
        for (0..200) |round| {
            var target: [params.n_max]u16 = undefined;
            var product: [params.n_max]u16 = undefined;
            // Half the rounds near the product, so that the norm stays under its bound.
            for (target[0..n], product[0..n]) |*t, *p| {
                p.* = random.intRangeAtMost(u16, 1, q);
                const spread: u32 = if (round % 2 == 0) 300 else q - 1;
                const offset = random.uintAtMost(u32, spread);
                t.* = @intCast((@as(u32, p.*) + offset + q - spread / 2) % q);
            }
            var expected = target;
            externalToInternal(logn, expected[0..n]);
            subtractInternal(logn, expected[0..n], product[0..n]);
            internalToExternal(logn, expected[0..n]);
            const norm = squaredNormBounded(logn, expected[0..n]);
            try std.testing.expectEqual(norm, differenceSquaredNorm(logn, target[0..n], product[0..n]));
        }
    }
}
