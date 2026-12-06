const std = @import("std");
const mp = @import("mp31.zig");
const zint = @import("zint31.zig");
const fxp = @import("fxp.zig");

const Fxr = fxp.Fxr;
const reverse_bits = 10;
const word_bits = 31;
const word_mask: u32 = (1 << word_bits) - 1;
/// Highest degree that subtracts without the NTT (ntru.min_logn_subtract_ntt is 6).
const convolution_degree_max = 32;
/// Partial sums of subScaledConvolution: degree times the words of F, at most 32 * 21 and
/// 2 * 308 at the levels that subtract without the NTT.
const convolution_sums_max = 1024;

inline fn degree(logn: u32) usize {
    return @as(usize, 1) << @intCast(logn);
}

fn primitiveRoot(logn: u32, root: u32, p: u32, p0i: u32) u32 {
    std.debug.assert(logn <= reverse_bits);
    var g = root;
    var i = logn;
    while (i < reverse_bits) : (i += 1) g = mp.mmul(g, g, p, p0i);
    return g;
}

fn fillRoots(logn: u32, root: u32, start: u32, p: u32, p0i: u32, out: []u32) void {
    const n = degree(logn);
    std.debug.assert(out.len >= n);
    // out[j] = start root^rev(j). Since rev(j + 2^k) = rev(j) + n / 2^(k+1) for j < 2^k, each
    // doubling multiplies the filled prefix by root^(n / 2^(k+1)); Montgomery products are exact
    // in [0, p), so the values are those of the powers in order.
    var factors: [reverse_bits]u32 = undefined;
    var factor = root;
    var level = logn;
    while (level > 0) {
        level -= 1;
        factors[level] = factor;
        factor = mp.mmul(factor, factor, p, p0i);
    }
    out[0] = start;
    var filled: usize = 1;
    for (factors[0..logn]) |multiplier| {
        if (filled >= mp.lanes) {
            const modulus: mp.Lanes = @splat(p);
            const inverse: mp.Lanes = @splat(p0i);
            var j: usize = 0;
            while (j < filled) : (j += mp.lanes) {
                out[filled + j ..][0..mp.lanes].* = mp.mmulLanes(out[j..][0..mp.lanes].*, @splat(multiplier), modulus, inverse);
            }
        } else {
            for (0..filled) |j| out[filled + j] = mp.mmul(out[j], multiplier, p, p0i);
        }
        filled *= 2;
    }
    std.debug.assert(filled == n);
}

pub fn makeRoots(logn: u32, g: u32, p: u32, p0i: u32, gm: []u32) void {
    fillRoots(logn, primitiveRoot(logn, g, p, p0i), mp.montgomeryOne(p), p, p0i, gm);
}

pub fn makeInverseRoots(logn: u32, ig: u32, p: u32, p0i: u32, igm: []u32) void {
    // Without the halving of each stage: inverseNtt divides by 2^logn once, at the end.
    fillRoots(logn, primitiveRoot(logn, ig, p, p0i), mp.montgomeryOne(p), p, p0i, igm);
}

pub fn makeBothRoots(logn: u32, prime: mp.SmallPrime, gm: []u32, igm: []u32) void {
    makeRoots(logn, prime.g, prime.p, prime.p0i, gm);
    makeInverseRoots(logn, prime.ig, prime.p, prime.p0i, igm);
}

/// The twiddles s of a stage with -s * p0i mod 2^32, for mmulPreparedOf.
const Twiddles = struct {
    s: mp.Lanes,
    factor: mp.Lanes,

    inline fn of(s: mp.Lanes, p0i: u32) Twiddles {
        return .{ .s = s, .factor = @as(mp.Lanes, @splat(0)) -% s *% @as(mp.Lanes, @splat(p0i)) };
    }

    inline fn splat(s: u32, p0i: u32) Twiddles {
        return .{ .s = @splat(s), .factor = @splat(0 -% s *% p0i) };
    }

    inline fn multiply(self: Twiddles, x: mp.Lanes, p: u32, p0i: u32) mp.Lanes {
        return mp.mmulPreparedOf(mp.lanes, x, self.s, self.factor, @splat(p), @splat(p0i));
    }
};

fn forwardButterfliesLanes(x1: *[mp.lanes]u32, x2: *[mp.lanes]u32, s: Twiddles, p: u32, p0i: u32) void {
    const modulus: mp.Lanes = @splat(p);
    const y = s.multiply(x2.*, p, p0i);
    const x: mp.Lanes = x1.*;
    x1.* = mp.addLanes(x, y, modulus);
    x2.* = mp.subLanes(x, y, modulus);
}

fn inverseButterfliesLanes(x1: *[mp.lanes]u32, x2: *[mp.lanes]u32, s: Twiddles, p: u32, p0i: u32) void {
    const modulus: mp.Lanes = @splat(p);
    const x: mp.Lanes = x1.*;
    const y: mp.Lanes = x2.*;
    x1.* = mp.addLanes(x, y, modulus);
    x2.* = s.multiply(mp.subLanes(x, y, modulus), p, p0i);
}

/// Lane l of the first halves of the butterflies of width `half` in two vectors side by side.
fn splitMask(comptime half: usize, comptime second: bool) @Vector(mp.lanes, i32) {
    var mask: [mp.lanes]i32 = undefined;
    for (&mask, 0..) |*entry, lane| {
        const index = (lane / half) * 2 * half + lane % half + (if (second) half else 0);
        entry.* = if (index < mp.lanes) index else ~@as(i32, @intCast(index - mp.lanes));
    }
    return mask;
}

/// The inverse of splitMask: element `part * lanes + k` of the two vectors from the halves.
fn mergeMask(comptime half: usize, comptime part: usize) @Vector(mp.lanes, i32) {
    var mask: [mp.lanes]i32 = undefined;
    for (&mask, 0..) |*entry, k| {
        const index = part * mp.lanes + k;
        const lane = (index / (2 * half)) * half + index % half;
        entry.* = if (index % (2 * half) < half) lane else ~@as(i32, @intCast(lane));
    }
    return mask;
}

fn twiddleMask(comptime half: usize) @Vector(mp.lanes, i32) {
    var mask: [mp.lanes]i32 = undefined;
    for (&mask, 0..) |*entry, lane| entry.* = @intCast(lane / half);
    return mask;
}

/// The butterflies of a stage of width `half` below mp.lanes, two vectors at a time: lanes are
/// regrouped into first and second halves, with the twiddle of each butterfly beside them.
fn smallStage(comptime half: usize, comptime inverse: bool, n: usize, a: []u32, twiddles: []const u32, p: u32, p0i: u32) void {
    comptime std.debug.assert(half < mp.lanes);
    const chunk = 2 * mp.lanes;
    std.debug.assert(n % chunk == 0 and twiddles.len >= (n - chunk) / (2 * half) + mp.lanes);
    var start: usize = 0;
    while (start < n) : (start += chunk) {
        const low: mp.Lanes = a[start..][0..mp.lanes].*;
        const high: mp.Lanes = a[start + mp.lanes ..][0..mp.lanes].*;
        var x1 = @shuffle(u32, low, high, splitMask(half, false));
        var x2 = @shuffle(u32, low, high, splitMask(half, true));
        const loaded: mp.Lanes = twiddles[start / (2 * half) ..][0..mp.lanes].*;
        const s = @shuffle(u32, loaded, undefined, twiddleMask(half));
        if (inverse) {
            inverseButterfliesLanes(@ptrCast(&x1), @ptrCast(&x2), .of(s, p0i), p, p0i);
        } else {
            forwardButterfliesLanes(@ptrCast(&x1), @ptrCast(&x2), .of(s, p0i), p, p0i);
        }
        a[start..][0..mp.lanes].* = @shuffle(u32, x1, x2, mergeMask(half, 0));
        a[start + mp.lanes ..][0..mp.lanes].* = @shuffle(u32, x1, x2, mergeMask(half, 1));
    }
}

pub fn ntt(logn: u32, a: []u32, gm: []const u32, p: u32, p0i: u32) void {
    if (logn == 0) return;
    const n = degree(logn);
    std.debug.assert(a.len >= n);
    var t = n;
    var m: usize = 1;
    stages: while (m < n) : (m <<= 1) {
        const ht = t >> 1;
        if (ht < mp.lanes and n >= 2 * mp.lanes) {
            inline for (0..comptime std.math.log2_int(usize, mp.lanes)) |shift| {
                if (ht == 1 << shift) {
                    smallStage(1 << shift, false, n, a, gm[m..], p, p0i);
                    t = ht;
                    continue :stages;
                }
            }
            unreachable;
        }
        var j0: usize = 0;
        for (0..m) |i| {
            const s = gm[i + m];
            if (ht >= mp.lanes) {
                const twiddles: Twiddles = .splat(s, p0i);
                var j: usize = j0;
                while (j < j0 + ht) : (j += mp.lanes) {
                    forwardButterfliesLanes(a[j..][0..mp.lanes], a[j + ht ..][0..mp.lanes], twiddles, p, p0i);
                }
                j0 += t;
                continue;
            }
            for (a[j0..][0..ht], a[j0 + ht ..][0..ht]) |*x1, *x2| {
                const y = mp.mmul(x2.*, s, p, p0i);
                const x = x1.*;
                x1.* = mp.add(x, y, p);
                x2.* = mp.sub(x, y, p);
            }
            j0 += t;
        }
        t = ht;
    }
}

pub fn inverseNtt(logn: u32, a: []u32, igm: []const u32, p: u32, p0i: u32) void {
    if (logn == 0) return;
    const n = degree(logn);
    std.debug.assert(a.len >= n);
    var t: usize = 1;
    var hm = n >> 1;
    stages: while (hm > 0) : (hm >>= 1) {
        const dt = t << 1;
        if (t < mp.lanes and n >= 2 * mp.lanes) {
            inline for (0..comptime std.math.log2_int(usize, mp.lanes)) |shift| {
                if (t == 1 << shift) {
                    smallStage(1 << shift, true, n, a, igm[hm..], p, p0i);
                    t = dt;
                    continue :stages;
                }
            }
            unreachable;
        }
        var j0: usize = 0;
        for (0..hm) |i| {
            const s = igm[i + hm];
            if (t >= mp.lanes) {
                const twiddles: Twiddles = .splat(s, p0i);
                var j: usize = j0;
                while (j < j0 + t) : (j += mp.lanes) {
                    inverseButterfliesLanes(a[j..][0..mp.lanes], a[j + t ..][0..mp.lanes], twiddles, p, p0i);
                }
                j0 += dt;
                continue;
            }
            for (a[j0..][0..t], a[j0 + t ..][0..t]) |*x1, *x2| {
                const x = x1.*;
                const y = x2.*;
                x1.* = mp.add(x, y, p);
                x2.* = mp.mmul(mp.sub(x, y, p), s, p, p0i);
            }
            j0 += dt;
        }
        t = dt;
    }
    scaleByInverseDegree(logn, a[0..n], p, p0i);
}

/// a / 2^logn modulo p: the halvings of every stage of the inverse NTT at once, the same
/// residues.
fn scaleByInverseDegree(logn: u32, a: []u32, p: u32, p0i: u32) void {
    // R / 2^logn modulo p, so that a Montgomery product by it divides by 2^logn.
    var factor: u32 = @intCast((@as(u64, 1) << 32) % p);
    for (0..logn) |_| factor = mp.half(factor, p);
    var start: usize = 0;
    if (a.len >= mp.lanes) {
        const twiddles: Twiddles = .splat(factor, p0i);
        while (start + mp.lanes <= a.len) : (start += mp.lanes) {
            a[start..][0..mp.lanes].* = twiddles.multiply(a[start..][0..mp.lanes].*, p, p0i);
        }
    }
    for (a[start..]) |*x| x.* = mp.mmul(x.*, factor, p, p0i);
}

pub fn setSmall(logn: u32, f: []const i8, p: u32, d: []u32) void {
    const n = degree(logn);
    for (f[0..n], d[0..n]) |x, *y| y.* = mp.set(x, p);
}

pub inline fn signExtend31(x: u32) u32 {
    return x | ((x & 0x40000000) << 1);
}

pub fn setSigned(logn: u32, f: []u32, p: u32) void {
    for (f[0..degree(logn)]) |*x| x.* = mp.set(@bitCast(signExtend31(x.*)), p);
}

pub fn normalize(logn: u32, f: []u32, p: u32) void {
    for (f[0..degree(logn)]) |*x| x.* = @bitCast(mp.norm(x.*, p));
}

pub fn maxBitLength(logn: u32, x: []const u32, xlen: usize) u32 {
    const n = degree(logn);
    var t: u32 = 0;
    var tk: u32 = 0;
    for (0..n) |i| {
        const m = (0 -% (x[i + ((xlen - 1) << @intCast(logn))] >> 30)) & 0x7FFFFFFF;
        var c: u32 = 0;
        var ck: u32 = 0;
        for (0..xlen) |j| {
            const w = x[i + (j << @intCast(logn))] ^ m;
            const nz = ((w -% 1) >> 31) -% 1;
            c ^= nz & (c ^ w);
            ck ^= nz & (ck ^ @as(u32, @intCast(j)));
        }
        const nz1 = tk -% ck;
        const nz2 = ((tk ^ ck) -% 1) & (t -% c);
        const nz = mp.topBitMask(nz1 | nz2);
        t ^= nz & (t ^ c);
        tk ^= nz & (tk ^ ck);
    }
    return 31 * tk + zint.bitLength(t);
}

pub const DivRem = struct { quotient: u32, remainder: u32 };

pub inline fn divRem31(x: u32) DivRem {
    std.debug.assert(x <= 63487);
    const quotient = (x *% 67651) >> 21;
    return .{ .quotient = quotient, .remainder = x - 31 * quotient };
}

/// Where a word of a coefficient of `bigToFixed` comes from, for every coefficient.
const WordSource = struct {
    kind: enum { zero, sign, stored },
    offset: usize,

    fn of(index: i32, flen: usize) WordSource {
        if (index < 0) return .{ .kind = .zero, .offset = 0 };
        const position: usize = @intCast(index);
        if (position >= flen) return .{ .kind = .sign, .offset = 0 };
        return .{ .kind = .stored, .offset = position };
    }

    inline fn word(self: WordSource, f: []const u32, i: usize, logn: u32, sign_word: u32) u32 {
        return switch (self.kind) {
            .zero => 0,
            .sign => sign_word,
            .stored => f[i + (self.offset << @intCast(logn))],
        };
    }
};

pub fn bigToFixed(logn: u32, f: []const u32, flen: usize, sc: u32, d: []Fxr) void {
    const n = degree(logn);
    if (flen == 0) {
        @memset(d[0..n], Fxr.zero);
        return;
    }
    const split = divRem31(sc);
    var sch = split.quotient;
    var scl = split.remainder;
    const t = (scl -% 1) >> 5;
    sch -%= t & 1;
    scl |= t & 31;
    const low_shift: u5 = @intCast(scl - 1);
    const mid_shift: u5 = @intCast(32 - scl);
    const high_shift: u5 = @intCast(31 - scl);
    // Words sch - 1, sch and sch + 1 of each coefficient: zero below the first word, the sign
    // word past the last.
    const first: i32 = @as(i32, @bitCast(sch)) - 1;
    const sources = [3]WordSource{ .of(first, flen), .of(first + 1, flen), .of(first + 2, flen) };
    for (0..n) |i| {
        const ws = (0 -% (f[i + ((flen - 1) << @intCast(logn))] >> 30)) >> 1;
        const w0 = sources[0].word(f, i, logn, ws);
        const w1 = sources[1].word(f, i, logn, ws);
        var w2 = sources[2].word(f, i, logn, ws);
        w2 |= (w2 & 0x40000000) << 1;
        const xl = (w0 >> low_shift) | (w1 << mid_shift);
        const xh = (w1 >> @intCast(scl)) | (w2 << high_shift);
        d[i] = Fxr.fromScaled32(@as(u64, xl) | (@as(u64, xh) << 32));
    }
}

pub fn subScaled(logn: u32, big_f: []u32, big_len: usize, f: []const u32, flen_full: usize, k: []const u32, sc: u32) void {
    if (flen_full == 0) return;
    const split = divRem31(sc);
    if (split.quotient >= big_len) return;
    const flen = @min(flen_full, big_len - split.quotient);
    const n = degree(logn);
    if (subScaledConvolution(n, big_f, big_len, f, flen, k, split.quotient, split.remainder)) return;
    subScaledRows(n, big_f, big_len, f, flen, k, split.quotient, split.remainder);
}

fn subScaledRows(n: usize, big_f: []u32, big_len: usize, f: []const u32, flen: usize, k: []const u32, sch: u32, scl: u32) void {
    for (0..n) |i| {
        const kf: i32 = @bitCast(0 -% k[i]);
        zint.addScaledMulSmallRow(big_f[i..], big_len, f, flen, n, n - i, kf, sch, scl);
        zint.addScaledMulSmallRow(big_f, big_len, f[n - i ..], flen, n, i, 0 -% kf, sch, scl);
    }
}

/// F -= (k*f mod X^n+1) * 2^(31*sch + scl), as subScaled, when n times every |k| stays below 2^31:
/// each word of the product is then summed exactly in 64 bits, and carried once per coefficient
/// of F instead of once per coefficient of k. False, and F untouched, otherwise (k is large in the
/// first rounds of a reduction, where subtracting row by row is faster than splitting k).
fn subScaledConvolution(n: usize, big_f: []u32, big_len: usize, f: []const u32, flen: usize, k: []const u32, sch: u32, scl: u32) bool {
    std.debug.assert(flen > 0 and sch < big_len and scl < word_bits);
    if (n > convolution_degree_max or n * (big_len - sch) > convolution_sums_max) return false;
    var k_max: u64 = 0;
    for (k[0..n]) |x| k_max = @max(k_max, @abs(@as(i64, @as(i32, @bitCast(x)))));
    if (k_max * n >= (1 << word_bits)) return false;
    switch (n) {
        inline 2, 4, 8, 16, 32 => |degree_n| convolutionOfDegree(degree_n, big_f, big_len, f, flen, k, sch, scl),
        else => return false,
    }
    return true;
}

/// subScaledConvolution for degree n, one word of every coefficient of F at a time: the words of
/// f shifted left by scl bits, as a vector over the coefficients, times the negacyclic rotations
/// of -k, summed in 64 bits and carried on every coefficient at once.
fn convolutionOfDegree(comptime n: usize, big_f: []u32, big_len: usize, f: []const u32, flen: usize, k: []const u32, sch: u32, scl: u32) void {
    const Words = @Vector(n, u32);
    const Factors = @Vector(n, i32);
    const Sums = @Vector(n, i64);
    // Column j of the product: rotation[j][t] multiplies word j of f into coefficient t of F.
    var rotation: [n]Factors = undefined;
    for (0..n) |j| {
        for (0..n) |t| {
            const factor: i32 = @bitCast(k[if (t >= j) t - j else n + t - j]);
            rotation[j][t] = if (t >= j) -factor else factor;
        }
    }
    const mask: Words = @splat(word_mask);
    const shift: @Vector(n, u5) = @splat(@intCast(scl));
    const back_shift: @Vector(n, u5) = @splat(@intCast(word_bits - scl));
    const top: Words = f[(flen - 1) * n ..][0..n].*;
    const sign_words = (@as(Words, @splat(0)) -% (top >> @splat(30))) >> @splat(1);
    const words = big_len - sch;
    std.debug.assert(n * words <= convolution_sums_max);
    var partial_storage: [convolution_sums_max]i64 = undefined;
    var previous: Words = @splat(0);
    const f_words = @min(flen, words);
    var first_scalar: usize = 0;
    if (n == 2 and f_words >= 3) {
        first_scalar = pairsOfDegree2(big_f, sch, f, f_words, &rotation, shift, back_shift, partial_storage[0 .. 2 * f_words]);
        previous = f[(first_scalar - 1) * n ..][0..n].*;
    }
    for (first_scalar..f_words) |w| {
        const current: Words = f[w * n ..][0..n].*;
        const shifted: Factors = @bitCast(((current << shift) & mask) | (previous >> back_shift));
        previous = current;
        var sum: Sums = @as(Sums, big_f[(sch + w) * n ..][0..n].*);
        inline for (0..n) |j| sum += @as(Sums, @splat(shifted[j])) * @as(Sums, rotation[j]);
        partial_storage[w * n ..][0..n].* = sum;
    }
    for (f_words..words) |w| {
        const shifted: Factors = @bitCast(((sign_words << shift) & mask) | (previous >> back_shift));
        previous = sign_words;
        var sum: Sums = @as(Sums, big_f[(sch + w) * n ..][0..n].*);
        inline for (0..n) |j| sum += @as(Sums, @splat(shifted[j])) * @as(Sums, rotation[j]);
        partial_storage[w * n ..][0..n].* = sum;
    }
    // The carries alone are serial: one add and one shift per word.
    var carry: [n]i64 = @splat(0);
    for (0..words) |w| {
        const sum = partial_storage[w * n ..][0..n];
        const target = big_f[(sch + w) * n ..][0..n];
        inline for (0..n) |t| {
            const z = sum[t] + carry[t];
            target[t] = @as(u32, @truncate(@as(u64, @bitCast(z)))) & word_mask;
            carry[t] = inGeneralRegister(n, z >> word_bits);
        }
    }
}

/// x, kept out of vector registers for a few lanes: a chain of vector adds and shifts has
/// twice the latency of the same chain in general registers.
inline fn inGeneralRegister(comptime lanes: usize, x: i64) i64 {
    if (comptime lanes > 4 or @import("builtin").cpu.arch != .aarch64) return x;
    return asm (""
        : [r] "=r" (-> i64),
        : [x] "0" (x),
    );
}

/// Pass 1 of the degree-2 convolution on words 0 to an odd count below f_words, two words a
/// vector: the shifted word needs only its own and the previous word of f, both loaded. Returns
/// the first word left.
fn pairsOfDegree2(big_f: []const u32, sch: usize, f: []const u32, f_words: usize, rotation: *const [2]@Vector(2, i32), shift: @Vector(2, u5), back_shift: @Vector(2, u5), partial: []i64) usize {
    const Quad = @Vector(4, u32);
    const Sums = @Vector(4, i64);
    const mask: Quad = @splat(word_mask);
    const quad_shift: @Vector(4, u5) = @splat(shift[0]);
    const quad_back: @Vector(4, u5) = @splat(back_shift[0]);
    const r0: Sums = @as(@Vector(4, i32), @shuffle(i32, rotation[0], undefined, [4]i32{ 0, 1, 0, 1 }));
    const r1: Sums = @as(@Vector(4, i32), @shuffle(i32, rotation[1], undefined, [4]i32{ 0, 1, 0, 1 }));
    // Word 0 has no previous word: done with the pairs from word 1.
    {
        const current: @Vector(2, u32) = f[0..2].*;
        const shifted: @Vector(2, i32) = @bitCast((current << shift) & @as(@Vector(2, u32), @splat(word_mask)));
        var sum: @Vector(2, i64) = big_f[sch * 2 ..][0..2].*;
        sum += @as(@Vector(2, i64), @splat(shifted[0])) * @as(@Vector(2, i64), rotation[0]);
        sum += @as(@Vector(2, i64), @splat(shifted[1])) * @as(@Vector(2, i64), rotation[1]);
        partial[0..2].* = sum;
    }
    var w: usize = 1;
    while (w + 2 <= f_words) : (w += 2) {
        const current: Quad = f[w * 2 ..][0..4].*;
        const previous: Quad = f[(w - 1) * 2 ..][0..4].*;
        const shifted: @Vector(4, i32) = @bitCast(((current << quad_shift) & mask) | (previous >> quad_back));
        const s0: Sums = @shuffle(i32, shifted, undefined, [4]i32{ 0, 0, 2, 2 });
        const s1: Sums = @shuffle(i32, shifted, undefined, [4]i32{ 1, 1, 3, 3 });
        var sum: Sums = @as(Quad, big_f[(sch + w) * 2 ..][0..4].*);
        sum += s0 * r0;
        sum += s1 * r1;
        partial[w * 2 ..][0..4].* = sum;
    }
    return w;
}

pub fn subScaledNtt(logn: u32, big_f: []u32, big_len: usize, f: []const u32, flen: usize, k: []const u32, sc: u32, tmp: []u32) void {
    std.debug.assert(logn >= 3);
    const n = degree(logn);
    const tlen = flen + 1;
    std.debug.assert(tmp.len >= n * (tlen + 3));
    const gm = tmp[0..n];
    const igm = tmp[n .. 2 * n];
    const fk = tmp[2 * n .. 2 * n + tlen * n];
    const t1 = tmp[2 * n + tlen * n ..];
    for (0..tlen) |i| {
        const prime = mp.primes[i];
        const p = prime.p;
        const p0i = prime.p0i;
        makeBothRoots(logn, prime, gm, igm);
        for (k[0..n], t1[0..n]) |kv, *x| x.* = mp.set(@bitCast(kv), p);
        ntt(logn, t1, gm, p, p0i);
        const fs = f[i * n ..][0..n];
        const ff = fk[i * n ..][0..n];
        for (ff, t1[0..n], fs) |*z, x, y| z.* = mp.mmul(mp.mmul(x, y, p, p0i), prime.r2, p, p0i);
        inverseNtt(logn, ff, igm, p, p0i);
    }
    zint.rebuildCrt(fk, tlen, n, 1, true, t1);
    const split = divRem31(sc);
    for (0..n) |i| zint.subScaled(big_f[i..], big_len, fk[i..], tlen, n, split.quotient, split.remainder);
}

fn toRnsDepth1(n: usize, big_f: []u32, big_len: usize) void {
    if (big_len == 1) {
        for (big_f[0..n]) |*x| x.* = mp.set(@bitCast(signExtend31(x.*)), mp.primes[0].p);
        return;
    }
    std.debug.assert(big_len == 2);
    const first = mp.primes[0];
    const second = mp.primes[1];
    const z0 = mp.half(first.r2, first.p);
    const z1 = mp.half(second.r2, second.p);
    for (big_f[0..n], big_f[n .. 2 * n]) |*low, *high| {
        const xl = low.*;
        const xh: i32 = @bitCast(signExtend31(high.*));
        const r0 = mp.add(mp.setUnsigned(xl, first.p), mp.mmul(mp.set(xh, first.p), z0, first.p, first.p0i), first.p);
        const r1 = mp.add(mp.setUnsigned(xl, second.p), mp.mmul(mp.set(xh, second.p), z1, second.p, second.p0i), second.p);
        low.* = r0;
        high.* = r1;
    }
}

fn fromRnsDepth1(n: usize, big_f: []u32, big_len: usize) void {
    if (big_len == 1) {
        const p = mp.primes[0].p;
        for (big_f[0..n]) |*x| x.* = @as(u32, @bitCast(mp.norm(x.*, p))) & 0x7FFFFFFF;
        return;
    }
    const p0 = mp.primes[0].p;
    const second = mp.primes[1];
    const pp = @as(u64, p0) * @as(u64, second.p);
    const hpp = pp >> 1;
    for (big_f[0..n], big_f[n .. 2 * n]) |*low, *high| {
        const x0 = low.*;
        const x1 = high.*;
        const x0m1 = x0 -% (second.p & ~mp.topBitMask(x0 -% second.p));
        const y = mp.mmul(mp.sub(x1, x0m1, second.p), second.s, second.p, second.p0i);
        var z = @as(u64, x0) + @as(u64, p0) * @as(u64, y);
        z -%= pp & (0 -% ((hpp -% z) >> 63));
        low.* = @as(u32, @truncate(z)) & 0x7FFFFFFF;
        high.* = @as(u32, @truncate(z >> 31)) & 0x7FFFFFFF;
    }
}

fn scaleFactor(sc: u32, prime: mp.SmallPrime) u32 {
    var scv = mp.mmul(@as(u32, 1) << @intCast(sc & 31), prime.r2, prime.p, prime.p0i);
    for (0..sc >> 5) |_| scv = mp.mmul(scv, prime.r2, prime.p, prime.p0i);
    return scv;
}

fn unscaleK(logn: u32, k: []u32, sc: u32, prime: mp.SmallPrime) void {
    const shift: u5 = @intCast((0 -% sc) & 31);
    var scv: u32 = @as(u32, 1) << shift;
    for (0..sc >> 5) |_| scv = mp.mmul(scv, 1, prime.p, prime.p0i);
    for (k[0..degree(logn)]) |*x| x.* = @bitCast(mp.norm(mp.mmul(scv, x.*, prime.p, prime.p0i), prime.p));
}

fn subtractFieldNorm(logn: u32, fu: []u32, k: []const u32, f: []const i8, prime: mp.SmallPrime, gm: []const u32, t1: []u32, t2: []u32) void {
    const n = degree(logn);
    const hn = n >> 1;
    const p = prime.p;
    const p0i = prime.p0i;
    const r3 = mp.mmul(prime.r2, prime.r2, p, p0i);
    for (0..n) |j| {
        t1[j] = mp.set(f[2 * j], p);
        t2[j] = mp.set(f[2 * j + 1], p);
    }
    ntt(logn, t1, gm, p, p0i);
    ntt(logn, t2, gm, p, p0i);
    for (0..hn) |j| {
        const xv0 = gm[j + hn];
        const xv1 = p - xv0;
        const xe0 = mp.mmul(t1[2 * j], t1[2 * j], p, p0i);
        const xe1 = mp.mmul(t1[2 * j + 1], t1[2 * j + 1], p, p0i);
        const xo0 = mp.mmul(t2[2 * j], t2[2 * j], p, p0i);
        const xo1 = mp.mmul(t2[2 * j + 1], t2[2 * j + 1], p, p0i);
        const xf0 = mp.sub(xe0, mp.mmul(xo0, xv0, p, p0i), p);
        const xf1 = mp.sub(xe1, mp.mmul(xo1, xv1, p, p0i), p);
        const xkf0 = mp.mmul(mp.mmul(xf0, k[2 * j], p, p0i), r3, p, p0i);
        const xkf1 = mp.mmul(mp.mmul(xf1, k[2 * j + 1], p, p0i), r3, p, p0i);
        fu[2 * j] = mp.sub(fu[2 * j], xkf0, p);
        fu[2 * j + 1] = mp.sub(fu[2 * j + 1], xkf1, p);
    }
}

pub fn subKfScaledDepth1(logn_top: u32, big_f: []u32, big_len: usize, k: []u32, sc: u32, f: []const i8, tmp: []u32) void {
    const logn = logn_top - 1;
    const n = degree(logn);
    std.debug.assert(tmp.len >= 3 * n);
    const gm = tmp[0..n];
    const t1 = tmp[n .. 2 * n];
    const t2 = tmp[2 * n .. 3 * n];
    toRnsDepth1(n, big_f, big_len);
    for (0..big_len) |i| {
        const prime = mp.primes[i];
        const p = prime.p;
        const p0i = prime.p0i;
        makeRoots(logn, prime.g, p, p0i, gm);
        const scv = scaleFactor(sc, prime);
        for (k[0..n]) |*x| x.* = mp.mmul(scv, mp.set(@bitCast(x.*), p), p, p0i);
        ntt(logn, k, gm, p, p0i);
        const fu = big_f[i * n ..][0..n];
        ntt(logn, fu, gm, p, p0i);
        subtractFieldNorm(logn, fu, k, f, prime, gm, t1, t2);
        makeInverseRoots(logn, prime.ig, p, p0i, t1);
        inverseNtt(logn, fu, t1, p, p0i);
        if (i + 1 < big_len) {
            inverseNtt(logn, k, t1, p, p0i);
            unscaleK(logn, k, sc, prime);
        }
    }
    fromRnsDepth1(n, big_f, big_len);
}

test "the root tables hold the powers at bit-reversed positions" {
    var table: [1024]u32 = undefined;
    for (mp.primes[0..3]) |prime| {
        for (0..11) |logn_index| {
            const logn: u32 = @intCast(logn_index);
            const n = degree(logn);
            const root = primitiveRoot(logn, prime.g, prime.p, prime.p0i);
            fillRoots(logn, root, mp.montgomeryOne(prime.p), prime.p, prime.p0i, &table);
            var x = mp.montgomeryOne(prime.p);
            for (0..n) |i| {
                try std.testing.expectEqual(x, table[mp.reverse10[i << @intCast(reverse_bits - logn)]]);
                x = mp.mmul(x, root, prime.p, prime.p0i);
            }
        }
    }
}

test "the convolution subtracts as the rows do" {
    var prng = std.Random.DefaultPrng.init(0x5ca1ed);
    const random = prng.random();
    var expected: [convolution_sums_max + 64]u32 = undefined;
    var actual: [convolution_sums_max + 64]u32 = undefined;
    var f: [convolution_sums_max]u32 = undefined;
    var k: [convolution_degree_max]u32 = undefined;
    for (0..400) |_| {
        const logn = random.intRangeAtMost(u32, 1, 5);
        const n = degree(logn);
        const big_len = random.intRangeAtMost(usize, 1, convolution_sums_max / n);
        const sch = random.uintLessThan(u32, @intCast(big_len));
        const scl = random.uintLessThan(u32, word_bits);
        const flen = random.intRangeAtMost(usize, 1, big_len - sch);
        for (expected[0 .. big_len * n]) |*word| word.* = random.int(u32) & word_mask;
        for (f[0 .. flen * n]) |*word| word.* = random.int(u32) & word_mask;
        const bound: i32 = @intCast(((1 << word_bits) - 1) / n);
        for (k[0..n]) |*x| x.* = @bitCast(random.intRangeAtMost(i32, -bound, bound));
        actual = expected;
        try std.testing.expect(subScaledConvolution(n, &actual, big_len, &f, flen, &k, sch, scl));
        subScaledRows(n, &expected, big_len, &f, flen, &k, sch, scl);
        try std.testing.expectEqualSlices(u32, expected[0 .. big_len * n], actual[0 .. big_len * n]);
    }
}
