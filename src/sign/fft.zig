const std = @import("std");
const gm = @import("gm_table.zig").gm;

fn size(logn: u32) usize {
    std.debug.assert(logn >= 1);
    std.debug.assert(logn <= 10);
    return @as(usize, 1) << @intCast(logn);
}

/// Normal representation to FFT representation (n/2 real parts, then n/2 imaginary parts).
pub fn forward(logn: u32, f: []f64) void {
    std.debug.assert(logn >= 2);
    const n = size(logn);
    const hn = n >> 1;
    std.debug.assert(f.len >= n);
    var t = hn;
    var level: u32 = 1;
    while (level < logn - 1) : (level += 1) {
        const m = @as(usize, 1) << @intCast(level);
        const ht = t >> 1;
        var j0: usize = 0;
        for (0..m >> 1) |i| {
            const s_re = gm[(m + i) << 1];
            const s_im = gm[((m + i) << 1) + 1];
            forwardButterflies(f[j0..], f[j0 + hn ..], ht, s_re, s_im);
            j0 += t;
        }
        t = ht;
    }
    forwardLast(f, n);
}

fn forwardButterflies(re: []f64, im: []f64, ht: usize, s_re: f64, s_im: f64) void {
    for (0..ht) |j| {
        const x_re = re[j];
        const x_im = im[j];
        const y_re = re[j + ht];
        const y_im = im[j + ht];
        const z_re = y_re * s_re - y_im * s_im;
        const z_im = y_im * s_re + y_re * s_im;
        re[j] = x_re + z_re;
        im[j] = x_im + z_im;
        re[j + ht] = x_re - z_re;
        im[j + ht] = x_im - z_im;
    }
}

fn forwardLast(f: []f64, n: usize) void {
    const hn = n >> 1;
    for (0..hn >> 1) |i| {
        const s_re = gm[n + (i << 1)];
        const s_im = gm[n + (i << 1) + 1];
        const x_re = f[i << 1];
        const y_re = f[(i << 1) + 1];
        const x_im = f[(i << 1) + hn];
        const y_im = f[(i << 1) + 1 + hn];
        const a = y_re * s_re;
        const b = y_im * s_im;
        const c = y_im * s_re;
        const d = y_re * s_im;
        f[i << 1] = (a - b) + x_re;
        f[(i << 1) + 1] = (b - a) + x_re;
        f[(i << 1) + hn] = (c + d) + x_im;
        f[(i << 1) + 1 + hn] = -(d + c) + x_im;
    }
}

/// FFT representation back to normal representation.
pub fn inverse(logn: u32, f: []f64) void {
    std.debug.assert(logn >= 2);
    const n = size(logn);
    const hn = n >> 1;
    std.debug.assert(f.len >= n);
    inverseFirst(f, n);
    var t: usize = 2;
    var level: u32 = 2;
    while (level < logn) : (level += 1) {
        const hm = @as(usize, 1) << @intCast(logn - level);
        const dt = t << 1;
        var j0: usize = 0;
        for (0..hm >> 1) |i| {
            const s_re = gm[(hm + i) << 1];
            const s_im = gm[((hm + i) << 1) + 1];
            inverseButterflies(f[j0..], f[j0 + hn ..], t, s_re, s_im);
            j0 += dt;
        }
        t = dt;
    }
    const scale = std.math.ldexp(@as(f64, 1.0), -@as(i32, @intCast(logn - 1)));
    for (f[0..n]) |*value| value.* *= scale;
}

fn inverseFirst(f: []f64, n: usize) void {
    const hn = n >> 1;
    for (0..hn >> 1) |i| {
        const s_re = gm[n + (i << 1)];
        const s_im = gm[n + (i << 1) + 1];
        const x_re = f[i << 1];
        const y_re = f[(i << 1) + 1];
        const x_im = f[(i << 1) + hn];
        const y_im = f[(i << 1) + 1 + hn];
        const z_re = x_re - y_re;
        const z_im = x_im - y_im;
        f[i << 1] = x_re + y_re;
        f[(i << 1) + hn] = x_im + y_im;
        f[(i << 1) + 1] = z_re * s_re + z_im * s_im;
        f[(i << 1) + 1 + hn] = z_re * -s_im + z_im * s_re;
    }
}

fn inverseButterflies(re: []f64, im: []f64, t: usize, s_re: f64, s_im: f64) void {
    for (0..t) |j| {
        const x_re = re[j];
        const x_im = im[j];
        const y_re = re[j + t];
        const y_im = im[j + t];
        re[j] = x_re + y_re;
        im[j] = x_im + y_im;
        const d_re = x_re - y_re;
        const d_im = x_im - y_im;
        re[j + t] = d_re * s_re + d_im * s_im;
        im[j + t] = d_im * s_re - d_re * s_im;
    }
}

pub fn setSmall(logn: u32, d: []f64, f: []const i8) void {
    const n = size(logn);
    for (d[0..n], f[0..n]) |*out, value| out.* = @floatFromInt(value);
}

pub fn add(logn: u32, a: []f64, b: []const f64) void {
    const n = size(logn);
    for (a[0..n], b[0..n]) |*x, y| x.* += y;
}

pub fn sub(logn: u32, a: []f64, b: []const f64) void {
    const n = size(logn);
    for (a[0..n], b[0..n]) |*x, y| x.* -= y;
}

pub fn negate(logn: u32, a: []f64) void {
    const n = size(logn);
    for (a[0..n]) |*x| x.* = -x.*;
}

pub fn mulConst(logn: u32, a: []f64, constant: f64) void {
    const n = size(logn);
    for (a[0..n]) |*x| x.* *= constant;
}

/// a <- a * b (FFT representation).
pub fn mul(logn: u32, a: []f64, b: []const f64) void {
    const hn = size(logn) >> 1;
    for (0..hn) |i| {
        const a_re = a[i];
        const a_im = a[i + hn];
        const b_re = b[i];
        const b_im = b[i + hn];
        a[i] = a_re * b_re - a_im * b_im;
        a[i + hn] = a_im * b_re + a_re * b_im;
    }
}

/// a <- a * adj(b) (FFT representation).
pub fn mulAdjoint(logn: u32, a: []f64, b: []const f64) void {
    const hn = size(logn) >> 1;
    for (0..hn) |i| {
        const a_re = a[i];
        const a_im = a[i + hn];
        const b_re = b[i];
        const b_im = b[i + hn];
        a[i] = a_re * b_re + a_im * b_im;
        a[i + hn] = a_im * b_re - a_re * b_im;
    }
}

/// a <- a * adj(a); the result is self-adjoint, its imaginary half is zeroed.
pub fn mulOwnAdjoint(logn: u32, a: []f64) void {
    const hn = size(logn) >> 1;
    for (0..hn) |i| {
        const a_re = a[i];
        const a_im = a[i + hn];
        a[i] = a_re * a_re + a_im * a_im;
        a[i + hn] = 0.0;
    }
}

/// LDL decomposition of [[g00, g01], [adj(g01), g11]]: l10 and d11 into their own buffers. d11
/// may be g11 itself (each coefficient is read before it is written), and g11 may be g00.
pub fn ldl(logn: u32, g00: []const f64, g01: []const f64, g11: []const f64, l10: []f64, d11: []f64) void {
    const hn = size(logn) >> 1;
    var start: usize = 0;
    while (start + pair_lanes <= hn) : (start += pair_lanes) {
        const inverse_g00 = @as(Pair, @splat(1.0)) / @as(Pair, g00[start..][0..pair_lanes].*);
        const g01_re: Pair = g01[start..][0..pair_lanes].*;
        const g01_im: Pair = g01[start + hn ..][0..pair_lanes].*;
        const mu_re = g01_re * inverse_g00;
        const mu_im = g01_im * inverse_g00;
        d11[start..][0..pair_lanes].* = @as(Pair, g11[start..][0..pair_lanes].*) - (mu_re * g01_re + mu_im * g01_im);
        l10[start..][0..pair_lanes].* = mu_re;
        l10[start + hn ..][0..pair_lanes].* = -mu_im;
    }
    for (start..hn) |i| {
        const inverse_g00 = 1.0 / g00[i];
        const g01_re = g01[i];
        const g01_im = g01[i + hn];
        const mu_re = g01_re * inverse_g00;
        const mu_im = g01_im * inverse_g00;
        d11[i] = g11[i] - (mu_re * g01_re + mu_im * g01_im);
        l10[i] = mu_re;
        l10[i + hn] = -mu_im;
    }
}

/// Coefficients of split, merge and splitSelfAdjoint handled together: the same operations on
/// each lane, so the same values.
const pair_lanes = 2;
const Pair = @Vector(pair_lanes, f64);
const Quad = @Vector(2 * pair_lanes, f64);
const even_lanes = [pair_lanes]i32{ 0, 2 };
const odd_lanes = [pair_lanes]i32{ 1, 3 };
const interleave_lanes = [2 * pair_lanes]i32{ 0, -1, 1, -2 };

inline fn evens(x: Quad) Pair {
    return @shuffle(f64, x, undefined, even_lanes);
}

inline fn odds(x: Quad) Pair {
    return @shuffle(f64, x, undefined, odd_lanes);
}

inline fn interleave(low: Pair, high: Pair) Quad {
    return @shuffle(f64, low, high, interleave_lanes);
}

/// Split f into f0, f1 with f = f0(x^2) + x*f1(x^2) (FFT representation).
pub fn split(logn: u32, f0: []f64, f1: []f64, f: []const f64) void {
    std.debug.assert(logn >= 2);
    const hn = size(logn) >> 1;
    const qn = hn >> 1;
    const half: Pair = @splat(0.5);
    var start: usize = 0;
    while (start + pair_lanes <= qn) : (start += pair_lanes) {
        const re: Quad = f[start << 1 ..][0 .. 2 * pair_lanes].*;
        const im: Quad = f[(start << 1) + hn ..][0 .. 2 * pair_lanes].*;
        const s: Quad = gm[(start + hn) << 1 ..][0 .. 2 * pair_lanes].*;
        const a_re = evens(re);
        const b_re = odds(re);
        const a_im = evens(im);
        const b_im = odds(im);
        const s_re = evens(s);
        const s_im = odds(s);
        f0[start..][0..pair_lanes].* = (a_re + b_re) * half;
        f0[start + qn ..][0..pair_lanes].* = (a_im + b_im) * half;
        const v_re = a_re - b_re;
        const v_im = a_im - b_im;
        f1[start..][0..pair_lanes].* = (v_re * s_re + v_im * s_im) * half;
        f1[start + qn ..][0..pair_lanes].* = (v_re * -s_im + v_im * s_re) * half;
    }
    for (start..qn) |i| {
        const a_re = f[i << 1];
        const b_re = f[(i << 1) + 1];
        const a_im = f[(i << 1) + hn];
        const b_im = f[(i << 1) + 1 + hn];
        const s_re = gm[(i + hn) << 1];
        const s_im = gm[((i + hn) << 1) + 1];
        f0[i] = (a_re + b_re) * 0.5;
        f0[i + qn] = (a_im + b_im) * 0.5;
        const v_re = a_re - b_re;
        const v_im = a_im - b_im;
        f1[i] = (v_re * s_re + v_im * s_im) * 0.5;
        f1[i + qn] = (v_re * -s_im + v_im * s_re) * 0.5;
    }
}

/// Split for a self-adjoint f (only its n/2 real coefficients are read).
pub fn splitSelfAdjoint(logn: u32, f0: []f64, f1: []f64, f: []const f64) void {
    std.debug.assert(logn >= 2);
    const hn = size(logn) >> 1;
    const qn = hn >> 1;
    const half: Pair = @splat(0.5);
    var start: usize = 0;
    while (start + pair_lanes <= qn) : (start += pair_lanes) {
        const re: Quad = f[start << 1 ..][0 .. 2 * pair_lanes].*;
        const s: Quad = gm[(start + hn) << 1 ..][0 .. 2 * pair_lanes].*;
        const a_re = evens(re);
        const b_re = odds(re);
        f0[start..][0..pair_lanes].* = half * (a_re + b_re);
        f0[start + qn ..][0..pair_lanes].* = @splat(0.0);
        f1[start..][0..pair_lanes].* = (half * (a_re - b_re)) * evens(s);
        f1[start + qn ..][0..pair_lanes].* = (half * (b_re - a_re)) * odds(s);
    }
    for (start..qn) |i| {
        const a_re = f[i << 1];
        const b_re = f[(i << 1) + 1];
        const s_re = gm[(i + hn) << 1];
        const s_im = gm[((i + hn) << 1) + 1];
        f0[i] = 0.5 * (a_re + b_re);
        f0[i + qn] = 0.0;
        f1[i] = (0.5 * (a_re - b_re)) * s_re;
        f1[i + qn] = (0.5 * (b_re - a_re)) * s_im;
    }
}

/// splitSelfAdjoint of g into its own halves: f0 into g[0..n/2], f1 into g[n/2..n]. The real
/// parts of f0 are written in increasing order, each after the two coefficients it reads, which
/// are not read again; its zero imaginary parts last, past every read.
pub fn splitSelfAdjointInPlace(logn: u32, g: []f64) void {
    std.debug.assert(logn >= 2);
    const hn = size(logn) >> 1;
    const qn = hn >> 1;
    std.debug.assert(g.len >= 2 * hn);
    const half: Pair = @splat(0.5);
    var start: usize = 0;
    while (start + pair_lanes <= qn) : (start += pair_lanes) {
        const re: Quad = g[start << 1 ..][0 .. 2 * pair_lanes].*;
        const s: Quad = gm[(start + hn) << 1 ..][0 .. 2 * pair_lanes].*;
        const a_re = evens(re);
        const b_re = odds(re);
        g[start..][0..pair_lanes].* = half * (a_re + b_re);
        g[hn + start ..][0..pair_lanes].* = (half * (a_re - b_re)) * evens(s);
        g[hn + start + qn ..][0..pair_lanes].* = (half * (b_re - a_re)) * odds(s);
    }
    for (start..qn) |i| {
        const a_re = g[i << 1];
        const b_re = g[(i << 1) + 1];
        const s_re = gm[(i + hn) << 1];
        const s_im = gm[((i + hn) << 1) + 1];
        g[i] = 0.5 * (a_re + b_re);
        g[hn + i] = (0.5 * (a_re - b_re)) * s_re;
        g[hn + i + qn] = (0.5 * (b_re - a_re)) * s_im;
    }
    @memset(g[qn..hn], 0.0);
}

/// Inverse of split: f = f0(x^2) + x*f1(x^2).
pub fn merge(logn: u32, f: []f64, f0: []const f64, f1: []const f64) void {
    std.debug.assert(logn >= 2);
    const hn = size(logn) >> 1;
    const qn = hn >> 1;
    var start: usize = 0;
    while (start + pair_lanes <= qn) : (start += pair_lanes) {
        const a_re: Pair = f0[start..][0..pair_lanes].*;
        const a_im: Pair = f0[start + qn ..][0..pair_lanes].*;
        const b_re: Pair = f1[start..][0..pair_lanes].*;
        const b_im: Pair = f1[start + qn ..][0..pair_lanes].*;
        const s: Quad = gm[(start + hn) << 1 ..][0 .. 2 * pair_lanes].*;
        const s_re = evens(s);
        const s_im = odds(s);
        const c0 = s_re * b_re;
        const c1 = s_im * b_im;
        const d0 = s_re * b_im;
        const d1 = s_im * b_re;
        f[start << 1 ..][0 .. 2 * pair_lanes].* = interleave((c0 - c1) + a_re, (c1 - c0) + a_re);
        f[(start << 1) + hn ..][0 .. 2 * pair_lanes].* = interleave((d0 + d1) + a_im, -(d1 + d0) + a_im);
    }
    for (start..qn) |i| {
        const a_re = f0[i];
        const a_im = f0[i + qn];
        const b_re = f1[i];
        const b_im = f1[i + qn];
        const s_re = gm[(i + hn) << 1];
        const s_im = gm[((i + hn) << 1) + 1];
        const c0 = s_re * b_re;
        const c1 = s_im * b_im;
        const d0 = s_re * b_im;
        const d1 = s_im * b_re;
        f[i << 1] = (c0 - c1) + a_re;
        f[(i << 1) + 1] = (c1 - c0) + a_re;
        f[(i << 1) + hn] = (d0 + d1) + a_im;
        f[(i << 1) + 1 + hn] = -(d1 + d0) + a_im;
    }
}

test "the twiddle table matches its reference digest" {
    var shake = std.crypto.hash.sha3.Shake256.init(.{});
    for (gm) |value| {
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, @bitCast(value), .little);
        shake.update(&bytes);
    }
    var digest: [32]u8 = undefined;
    shake.squeeze(&digest);
    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "f45a496cf56ccc6e3e3395a20209206d81d71a7905a661447bd5bc0e24e0af1e");
    try std.testing.expectEqualSlices(u8, &expected, &digest);
}

test "forward and inverse transforms round-trip" {
    var f: [1024]f64 = undefined;
    var g: [1024]f64 = undefined;
    for (2..11) |logn_index| {
        const logn: u32 = @intCast(logn_index);
        const n = size(logn);
        for (0..n) |i| f[i] = @floatFromInt(@as(i64, @intCast((i * 37) % 1001)) - 500);
        @memcpy(g[0..n], f[0..n]);
        forward(logn, &g);
        var parts: [1024]f64 = undefined;
        split(logn, parts[0 .. n / 2], parts[n / 2 .. n], &g);
        merge(logn, &g, parts[0 .. n / 2], parts[n / 2 .. n]);
        inverse(logn, &g);
        for (0..n) |i| try std.testing.expectApproxEqAbs(f[i], g[i], 1e-6);
    }
}

test "splitSelfAdjointInPlace is splitSelfAdjoint, bit for bit" {
    var random = std.Random.DefaultPrng.init(206);
    for (2..11) |logn_usize| {
        const logn: u32 = @intCast(logn_usize);
        const n = size(logn);
        var g: [1024]f64 = undefined;
        for (g[0..n]) |*x| x.* = random.random().float(f64) * 64.0 - 32.0;
        var expected: [1024]f64 = undefined;
        splitSelfAdjoint(logn, expected[0 .. n / 2], expected[n / 2 .. n], g[0..n]);
        splitSelfAdjointInPlace(logn, g[0..n]);
        for (expected[0..n], g[0..n]) |x, y| try std.testing.expectEqual(@as(u64, @bitCast(x)), @as(u64, @bitCast(y)));
    }
}
