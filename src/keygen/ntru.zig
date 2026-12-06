const std = @import("std");
const bezout = @import("bezout.zig").bezout;
const fxp = @import("fxp.zig");
const mp = @import("mp31.zig");
const poly = @import("poly.zig");
const vect = @import("vect.zig");
const zint = @import("zint31.zig");

const Fxr = fxp.Fxr;
const q: u32 = 12289;
const coefficient_limit = 127;

const small_words = [11]usize{ 1, 1, 2, 3, 4, 8, 14, 27, 53, 104, 207 };
const large_words = [10]usize{ 1, 2, 3, 6, 11, 21, 40, 78, 155, 308 };
const min_saved_depth = [11]u32{ 0, 0, 1, 2, 2, 2, 2, 2, 3, 3, 4 };
const min_logn_subtract_ntt: u32 = 6;
/// Highest degree at which the unreduced F is computed from products of integers.
const direct_degree_max = 8;
const word_window = [10]usize{ 1, 1, 2, 2, 2, 3, 3, 4, 5, 7 };
const reduce_bits_by_logn = [11]u32{ 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 8 };
const ortho_norm_bound: u64 = 72107278641426;

inline fn degree(logn: u32) usize {
    return @as(usize, 1) << @intCast(logn);
}

pub fn checkOrthoNorm(logn: u32, f: []const i8, g: []const i8, tmp: []Fxr) bool {
    const n = degree(logn);
    std.debug.assert(tmp.len >= 2 * n + n / 2);
    const fx = tmp[0..n];
    const gx = tmp[n .. 2 * n];
    const rt3 = tmp[2 * n ..];
    vect.fromSmall(logn, fx, f);
    vect.fromSmall(logn, gx, g);
    vect.fft(logn, fx);
    vect.fft(logn, gx);
    vect.inverseNormFft(logn, rt3, fx, gx, 0);
    vect.adjointFft(logn, fx);
    vect.adjointFft(logn, gx);
    vect.mulRealConst(logn, fx, Fxr.fromInt(q));
    vect.mulRealConst(logn, gx, Fxr.fromInt(q));
    vect.mulSelfAdjointFft(logn, fx, rt3);
    vect.mulSelfAdjointFft(logn, gx, rt3);
    vect.inverseFft(logn, fx);
    vect.inverseFft(logn, gx);
    var sn = Fxr.zero;
    for (fx, gx) |x, y| sn = sn.add(x.sqr().add(y.sqr()));
    return sn.lessThan(Fxr.fromScaled32(ortho_norm_bound));
}

pub fn solve(logn: u32, f: []const i8, g: []const i8, big_f: []i8, big_g: []i8, tmp_u32: []u32, tmp_fxr: []Fxr) bool {
    std.debug.assert(logn >= 1 and logn <= 10);
    const n = degree(logn);
    std.debug.assert(f.len == n and g.len == n and big_f.len == n and big_g.len == n);
    std.debug.assert(tmp_u32.len >= 5 * n);
    std.debug.assert(tmp_fxr.len >= 2 * n);
    if (!solveDeepest(logn, f, g, tmp_u32)) return false;
    var depth = logn - 1;
    while (depth > 0) : (depth -= 1) {
        if (!solveIntermediate(logn, f, g, depth, tmp_u32, tmp_fxr)) return false;
    }
    if (!solveDepth0(logn, f, g, tmp_u32, tmp_fxr)) return false;
    for (tmp_u32[0 .. 2 * n]) |word| {
        const z: i32 = @bitCast(word);
        if (z < -coefficient_limit or z > coefficient_limit) return false;
    }
    for (0..n) |i| {
        big_f[i] = @intCast(@as(i32, @bitCast(tmp_u32[i])));
        big_g[i] = @intCast(@as(i32, @bitCast(tmp_u32[i + n])));
    }
    return true;
}

fn solveDeepest(logn: u32, f: []const i8, g: []const i8, tmp: []u32) bool {
    const slen = small_words[logn];
    makeFgDeepest(logn, f, g, tmp);
    std.mem.copyBackwards(u32, tmp[2 * slen .. 4 * slen], tmp[0 .. 2 * slen]);
    const fp_big = tmp[0..slen];
    const gp_big = tmp[slen .. 2 * slen];
    const fgp = tmp[2 * slen .. 4 * slen];
    if (bezout(gp_big, fp_big, fgp[0..slen], fgp[slen..]) != 0xFFFFFFFF) return false;
    return zint.mulSmall(fp_big, q) == 0;
}

fn copyWithin(buffer: []u32, start: usize, end: usize, destination: usize) void {
    const length = end - start;
    if (destination <= start) {
        std.mem.copyForwards(u32, buffer[destination..][0..length], buffer[start..end]);
    } else {
        std.mem.copyBackwards(u32, buffer[destination..][0..length], buffer[start..end]);
    }
}

const Level = struct {
    logn_top: u32,
    depth: u32,
    logn: u32,
    n: usize,
    hn: usize,
    slen: usize,
    llen: usize,
    tlen: usize,

    fn init(logn_top: u32, depth: u32) Level {
        const logn = logn_top - depth;
        const n = degree(logn);
        return .{
            .logn_top = logn_top,
            .depth = depth,
            .logn = logn,
            .n = n,
            .hn = n >> 1,
            .slen = small_words[depth],
            .llen = large_words[depth],
            .tlen = small_words[depth + 1],
        };
    }
};

fn loadFg(level: Level, f: []const i8, g: []const i8, tmp: []u32) void {
    const min_saved = min_saved_depth[level.logn_top];
    const destination = level.tlen * level.hn;
    if (level.depth < min_saved) {
        makeFgIntermediate(level.logn_top, f, g, level.depth, tmp[destination..]);
        return;
    }
    var saved_offset = tmp.len;
    var d = min_saved;
    while (d <= level.depth) : (d += 1) {
        saved_offset -= small_words[d] << @intCast(level.logn_top + 1 - d);
    }
    copyWithin(tmp, saved_offset, saved_offset + 2 * level.slen * level.n, destination);
}

fn deeperFToRns(level: Level, tmp: []u32) void {
    const n = level.n;
    const hn = level.hn;
    const big_ft = tmp[0 .. level.llen * n];
    const fd = tmp[(level.llen + 2 * level.slen) * n ..][0 .. level.tlen * hn];
    for (0..level.llen) |i| {
        const prime = mp.primes[i];
        const rx = mp.rx31(@intCast(level.tlen), prime.p, prime.p0i, prime.r2);
        const kt = i * n + hn;
        zint.modSmallSignedRow(big_ft[kt..][0..hn], fd, level.tlen, hn, prime.p, prime.p0i, prime.r2, rx);
    }
}

fn unreducedFModPrime(level: Level, i: usize, big_ft: []u32, fgt: []u32, work: []u32) void {
    const n = level.n;
    const hn = level.hn;
    const slen = level.slen;
    const logn = level.logn;
    const prime = mp.primes[i];
    const p = prime.p;
    const p0i = prime.p0i;
    const ft = fgt[0 .. slen * n];
    const gt = fgt[slen * n .. 2 * slen * n];
    const gm = work[0..n];
    const igm = work[n .. 2 * n];
    const gx = work[2 * n .. 3 * n];
    poly.makeBothRoots(logn, prime, gm, igm);
    if (i < slen) {
        @memcpy(gx, gt[i * n ..][0..n]);
        poly.inverseNtt(logn, ft[i * n ..][0..n], igm, p, p0i);
        poly.inverseNtt(logn, gt[i * n ..][0..n], igm, p, p0i);
    } else {
        const rx = mp.rx31(@intCast(slen), p, p0i, prime.r2);
        zint.modSmallSignedRow(gx, gt, slen, n, p, p0i, prime.r2, rx);
        poly.ntt(logn, gx, gm, p, p0i);
    }
    const kt = i * n;
    poly.ntt(logn - 1, big_ft[kt + hn ..][0..hn], gm, p, p0i);
    for (0..hn) |j| {
        const ga = gx[2 * j];
        const gb = gx[2 * j + 1];
        const m_fp = mp.mmul(big_ft[kt + hn + j], prime.r2, p, p0i);
        big_ft[kt + 2 * j] = mp.mmul(gb, m_fp, p, p0i);
        big_ft[kt + 2 * j + 1] = mp.mmul(ga, m_fp, p, p0i);
    }
    poly.inverseNtt(logn, big_ft[kt..][0..n], igm, p, p0i);
}

fn computeUnreducedF(level: Level, tmp: []u32) void {
    const n = level.n;
    const big_ft = tmp[0 .. level.llen * n];
    const fgt = tmp[level.llen * n ..][0 .. 2 * level.slen * n];
    const work = tmp[(level.llen + 2 * level.slen) * n ..];
    for (0..level.llen) |i| {
        unreducedFModPrime(level, i, big_ft, fgt, work);
        if (i + 1 == level.slen) zint.rebuildCrt(fgt, level.slen, n, 2, true, work);
    }
    if (level.slen == level.llen) zint.rebuildCrt(fgt[0 .. level.slen * n], level.slen, n, 1, true, work);
    zint.rebuildCrt(big_ft, level.llen, n, 1, true, work);
}

fn solveIntermediate(logn_top: u32, f: []const i8, g: []const i8, depth: u32, tmp_u32: []u32, tmp_fxr: []Fxr) bool {
    const level = Level.init(logn_top, depth);
    const n = level.n;
    loadFg(level, f, g, tmp_u32);
    const fd_size = level.tlen * level.hn;
    copyWithin(tmp_u32, 0, fd_size, (level.llen + 2 * level.slen) * n);
    copyWithin(tmp_u32, fd_size, fd_size + 2 * level.slen * n, level.llen * n);
    if (n <= direct_degree_max) {
        computeUnreducedFDirect(level, tmp_u32);
    } else {
        deeperFToRns(level, tmp_u32);
        computeUnreducedF(level, tmp_u32);
    }
    return reduceF(level, f, tmp_u32, tmp_fxr);
}

/// computeUnreducedF for small degrees, where F(x) = F'(x^2) * g(-x) mod x^n + 1 is cheaper as
/// n * n / 2 products of integers than through llen primes and their reconstruction. The
/// integers are exact, so F is the same.
fn computeUnreducedFDirect(level: Level, tmp: []u32) void {
    const n = level.n;
    const slen = level.slen;
    const tlen = level.tlen;
    const big_ft = tmp[0 .. level.llen * n];
    const fgt = tmp[level.llen * n ..][0 .. 2 * slen * n];
    const fd = tmp[(level.llen + 2 * slen) * n ..][0 .. tlen * level.hn];
    const work = tmp[(level.llen + 2 * slen) * n + tlen * level.hn ..];
    std.debug.assert(work.len >= 2 * (tlen + slen) + n);
    if (level.depth < plainMinDepth(level.logn_top)) fgToPlain(level.logn, slen, fgt, true, work);
    const gt = fgt[slen * n ..];
    const f_magnitude = work[0..tlen];
    const g_magnitude = work[tlen..][0..slen];
    const product = work[tlen + slen ..][0 .. tlen + slen];
    @memset(big_ft, 0);
    for (0..level.hn) |j| {
        const f_negative = zint.magnitude(f_magnitude, fd[j..], level.hn);
        for (0..n) |i| {
            const g_negative = zint.magnitude(g_magnitude, gt[i..], n);
            zint.mulMagnitudes(product, f_magnitude, g_magnitude);
            // The term F'_j * (-1)^i * g_i of x^(2j + i), negated when it wraps around x^n.
            const index = 2 * j + i;
            const wraps = index >= n;
            const negative = (f_negative != g_negative) != ((i % 2 == 1) != wraps);
            zint.addSigned(big_ft[if (wraps) index - n else index..], level.llen, n, product, negative);
        }
    }
}

const Scales = struct { fg: u32, x: u32 };

fn prepareInverseF(level: Level, ft: []const u32, rt3: []Fxr) Scales {
    const logn = level.logn;
    const rlen = word_window[level.depth];
    const blen = level.slen - rlen;
    const top = ft[level.n * blen ..];
    const scale_x = poly.maxBitLength(logn, top, rlen);
    const default_t = 15 - logn;
    const scale_t = default_t ^ ((default_t ^ scale_x) & mp.topBitMask(scale_x -% default_t));
    poly.bigToFixed(logn, top, rlen, scale_x - scale_t, rt3);
    vect.fft(logn, rt3);
    vect.inverseMul2eFft(logn, rt3, scale_t);
    return .{ .fg = 31 * @as(u32, @intCast(blen)), .x = scale_x };
}

fn smallFToNtt(level: Level, slen_adjusted: usize, ft: []u32, t2: []u32) void {
    const n = level.n;
    const gm = t2[0..n];
    const tn = t2[n..];
    for (0..slen_adjusted) |i| {
        const prime = mp.primes[i];
        const rx = mp.rx31(@intCast(level.slen), prime.p, prime.p0i, prime.r2);
        poly.makeRoots(level.logn, prime.g, prime.p, prime.p0i, gm);
        const row = tn[i * n ..][0..n];
        zint.modSmallSignedRow(row, ft, level.slen, n, prime.p, prime.p0i, prime.r2, rx);
        poly.ntt(level.logn, row, gm, prime.p, prime.p0i);
    }
    @memcpy(ft[0 .. slen_adjusted * n], tn[0 .. slen_adjusted * n]);
}

fn shrinkLength(level: Level, big_ft: []const u32, len: *usize, scale_big: u32, scale_fg: u32) bool {
    const n = level.n;
    while (len.* > level.slen and 31 * @as(u32, @intCast(len.* - level.slen)) > scale_big - scale_fg + 30) {
        len.* -= 1;
        const offset = (len.* - 1) * n;
        for (big_ft[offset..][0..n], big_ft[offset + n ..][0..n]) |word, next| {
            const sign_word = (0 -% (word >> 30)) >> 1;
            if (next != sign_word) return false;
        }
    }
    return true;
}

fn reduceF(level: Level, f: []const i8, tmp_u32: []u32, tmp_fxr: []Fxr) bool {
    const n = level.n;
    const logn = level.logn;
    const use_sub_ntt = level.depth > 1 and logn >= min_logn_subtract_ntt;
    const slen_adjusted = if (use_sub_ntt) level.slen + 1 else level.slen;
    const big_ft = tmp_u32[0 .. level.llen * n];
    const ft = tmp_u32[level.llen * n ..][0 .. slen_adjusted * n];
    const k = tmp_u32[(level.llen + slen_adjusted) * n ..][0..n];
    const t2 = tmp_u32[(level.llen + slen_adjusted + 1) * n ..];
    const rt3 = tmp_fxr[0..n];
    const rt1 = tmp_fxr[n .. 2 * n];
    const scales = prepareInverseF(level, ft, rt3);
    if (use_sub_ntt) smallFToNtt(level, slen_adjusted, ft, t2);
    var scale_big: u32 = 31 * @as(u32, @intCast(level.llen));
    var len = level.llen;
    const reduce_bits = reduce_bits_by_logn[level.logn_top];
    while (true) {
        const split = poly.divRem31(scale_big);
        const clen: usize = split.quotient;
        poly.bigToFixed(logn, big_ft[clen * n ..], len - clen, scales.x + split.remainder, rt1);
        vect.fft(logn, rt1);
        vect.mulFft(logn, rt1, rt3);
        vect.inverseFft(logn, rt1);
        for (k, rt1) |*x, y| x.* = @bitCast(y.round());
        const scale_k = scale_big - scales.fg;
        if (level.depth == 1) {
            poly.subKfScaledDepth1(level.logn_top, big_ft, len, k, scale_k, f, t2);
        } else if (use_sub_ntt) {
            poly.subScaledNtt(logn, big_ft, len, ft, level.slen, k, scale_k, t2);
        } else {
            poly.subScaled(logn, big_ft, len, ft, level.slen, k, scale_k);
        }
        if (scale_big <= scales.fg) break;
        if (scale_big <= scales.fg + reduce_bits) {
            scale_big = scales.fg;
        } else {
            scale_big -= reduce_bits;
        }
        if (!shrinkLength(level, big_ft, &len, scale_big, scales.fg)) return false;
    }
    return true;
}

const Modulus = struct {
    p: u32,
    p0i: u32,
    r2: u32,

    inline fn mmul(self: Modulus, a: u32, b: u32) u32 {
        return mp.mmul(a, b, self.p, self.p0i);
    }

    inline fn add(self: Modulus, a: u32, b: u32) u32 {
        return mp.add(a, b, self.p);
    }

    inline fn sub(self: Modulus, a: u32, b: u32) u32 {
        return mp.sub(a, b, self.p);
    }

    inline fn div(self: Modulus, a: u32, b: u32) u32 {
        return mp.div(a, b, self.p);
    }

    inline fn toMontgomery(self: Modulus, a: u32) u32 {
        return self.mmul(a, self.r2);
    }

    /// solveG with f given as R / f, from montgomeryInverses.
    inline fn solveGInverse(self: Modulus, mg: u32, big_f: u32, f_inverse: u32) u32 {
        return self.mmul(self.add(q, self.mmul(mg, big_f)), f_inverse);
    }
};

/// out[k] = R / x[k] modulo the first prime (R = 2^32), for x[k] in [1, p), by Montgomery's
/// batch inversion: prefix products on every lane, one division, then the way back.
fn montgomeryInverses(x: []const u32, out: []u32) void {
    const m = first_modulus;
    std.debug.assert(x.len == out.len and x.len % mp.lanes == 0 and x.len > 0);
    for (x) |word| std.debug.assert(word != 0 and word < m.p);
    const modulus: mp.Lanes = @splat(m.p);
    const inverse: mp.Lanes = @splat(m.p0i);
    const blocks = x.len / mp.lanes;
    var product: mp.Lanes = x[0..mp.lanes].*;
    out[0..mp.lanes].* = product;
    for (1..blocks) |block| {
        product = mp.mmulLanes(product, x[block * mp.lanes ..][0..mp.lanes].*, modulus, inverse);
        out[block * mp.lanes ..][0..mp.lanes].* = product;
    }
    const montgomery_one: mp.Lanes = @splat(m.mmul(m.r2, 1));
    var running = mp.divLanes(montgomery_one, product, modulus);
    var block = blocks - 1;
    while (block > 0) : (block -= 1) {
        const previous: mp.Lanes = out[(block - 1) * mp.lanes ..][0..mp.lanes].*;
        out[block * mp.lanes ..][0..mp.lanes].* = mp.mmulLanes(running, previous, modulus, inverse);
        running = mp.mmulLanes(running, x[block * mp.lanes ..][0..mp.lanes].*, modulus, inverse);
    }
    out[0..mp.lanes].* = running;
}

const first_modulus: Modulus = .{ .p = mp.p0.p, .p0i = mp.p0.p0i, .r2 = mp.p0.r2 };

fn unreducedFDepth0(logn: u32, g: []const i8, t1: []u32, t2: []u32, t3: []u32, t4: []u32) void {
    const m = first_modulus;
    const hn = degree(logn) >> 1;
    poly.makeRoots(logn, mp.p0.g, m.p, m.p0i, t4);
    poly.setSigned(logn - 1, t1, m.p);
    poly.ntt(logn - 1, t1, t4, m.p, m.p0i);
    @memcpy(t3[0..hn], t1[0..hn]);
    poly.setSmall(logn, g, m.p, t2);
    poly.ntt(logn, t2, t4, m.p, m.p0i);
    for (0..hn) |i| {
        const ga = t2[2 * i];
        const gb = t2[2 * i + 1];
        const m_f = m.toMontgomery(t3[i]);
        t1[2 * i] = m.mmul(gb, m_f);
        t1[2 * i + 1] = m.mmul(ga, m_f);
    }
}

const reversed_lanes = blk: {
    var mask: [mp.lanes]i32 = undefined;
    for (&mask, 0..) |*entry, lane| entry.* = mp.lanes - 1 - lane;
    break :blk mask;
};

/// The mp.lanes words ending at index `last`, last first.
inline fn loadReversed(words: []const u32, last: usize) mp.Lanes {
    const forward: mp.Lanes = words[last + 1 - mp.lanes ..][0..mp.lanes].*;
    return @shuffle(u32, forward, undefined, reversed_lanes);
}

inline fn storeReversed(words: []u32, last: usize, values: mp.Lanes) void {
    words[last + 1 - mp.lanes ..][0..mp.lanes].* = @shuffle(u32, values, undefined, reversed_lanes);
}

/// babaiTerms for mp.lanes values of i from `start`, their mirrors j = n - 1 - i read reversed.
fn babaiTermsLanes(n: usize, start: usize, t1: []const u32, t2: []u32, t3: []u32, inverses: []const u32) void {
    const m = first_modulus;
    const modulus: mp.Lanes = @splat(m.p);
    const inverse: mp.Lanes = @splat(m.p0i);
    const r2: mp.Lanes = @splat(m.r2);
    const last = n - 1 - start;
    const tf0: mp.Lanes = t3[start..][0..mp.lanes].*;
    const tf1 = loadReversed(t3, last);
    const tg0: mp.Lanes = t2[start..][0..mp.lanes].*;
    const tg1 = loadReversed(t2, last);
    const tF0: mp.Lanes = t1[start..][0..mp.lanes].*;
    const tF1 = loadReversed(t1, last);
    const mf0 = mp.mmulLanes(tf0, r2, modulus, inverse);
    const mf1 = mp.mmulLanes(tf1, r2, modulus, inverse);
    const mg0 = mp.mmulLanes(tg0, r2, modulus, inverse);
    const mg1 = mp.mmulLanes(tg1, r2, modulus, inverse);
    const q_lanes: mp.Lanes = @splat(q);
    const inverse0: mp.Lanes = inverses[start..][0..mp.lanes].*;
    const inverse1 = loadReversed(inverses, last);
    const tG0 = mp.mmulLanes(mp.addLanes(q_lanes, mp.mmulLanes(mg0, tF0, modulus, inverse), modulus), inverse0, modulus, inverse);
    const tG1 = mp.mmulLanes(mp.addLanes(q_lanes, mp.mmulLanes(mg1, tF1, modulus, inverse), modulus), inverse1, modulus, inverse);
    const kd = mp.addLanes(mp.mmulLanes(mf0, tf1, modulus, inverse), mp.mmulLanes(mg0, tg1, modulus, inverse), modulus);
    t2[start..][0..mp.lanes].* = mp.addLanes(mp.mmulLanes(mf1, tF0, modulus, inverse), mp.mmulLanes(mg1, tG0, modulus, inverse), modulus);
    storeReversed(t2, last, mp.addLanes(mp.mmulLanes(mf0, tF1, modulus, inverse), mp.mmulLanes(mg0, tG1, modulus, inverse), modulus));
    t3[start..][0..mp.lanes].* = kd;
    storeReversed(t3, last, kd);
}

fn babaiTerms(n: usize, t1: []const u32, t2: []u32, t3: []u32, inverses: []const u32) void {
    const m = first_modulus;
    var start: usize = 0;
    while (start + mp.lanes <= n >> 1) : (start += mp.lanes) babaiTermsLanes(n, start, t1, t2, t3, inverses);
    for (start..n >> 1) |i| {
        const j = n - 1 - i;
        const tf0 = t3[i];
        const tf1 = t3[j];
        const tg0 = t2[i];
        const tg1 = t2[j];
        const tF0 = t1[i];
        const tF1 = t1[j];
        const mf0 = m.toMontgomery(tf0);
        const mf1 = m.toMontgomery(tf1);
        const mg0 = m.toMontgomery(tg0);
        const mg1 = m.toMontgomery(tg1);
        const tG0 = m.solveGInverse(mg0, tF0, inverses[i]);
        const tG1 = m.solveGInverse(mg1, tF1, inverses[j]);
        const kd = m.add(m.mmul(mf0, tf1), m.mmul(mg0, tg1));
        t2[i] = m.add(m.mmul(mf1, tF0), m.mmul(mg1, tG0));
        t2[j] = m.add(m.mmul(mf0, tF1), m.mmul(mg0, tG1));
        t3[i] = kd;
        t3[j] = kd;
    }
}

const depth0_scale = 32 - 10;

fn roundedQuotient(logn: u32, t2: []u32, t3: []const u32, tmp_fxr: []Fxr) void {
    const n = degree(logn);
    const hn = n >> 1;
    for (tmp_fxr[0..n], t3[0..n]) |*x, word| x.* = scaledFixed(word);
    vect.fft(logn, tmp_fxr);
    const rt5 = tmp_fxr[0..hn];
    const rt3 = tmp_fxr[hn..][0..n];
    for (rt3, t2[0..n]) |*x, word| x.* = scaledFixed(word);
    vect.fft(logn, rt3);
    vect.divSelfAdjointFft(logn, rt3, rt5);
    vect.inverseFft(logn, rt3);
    for (t2[0..n], rt3) |*word, x| word.* = mp.set(x.round(), first_modulus.p);
}

inline fn scaledFixed(word: u32) Fxr {
    const x = @as(i64, @as(i32, @bitCast(word))) << depth0_scale;
    return Fxr.fromScaled32(@bitCast(x));
}

fn reduceDepth0(n: usize, t1: []u32, t2: []u32, t3: []const u32, t4: []const u32, inverses: []const u32) void {
    const m = first_modulus;
    const modulus: mp.Lanes = @splat(m.p);
    const inverse: mp.Lanes = @splat(m.p0i);
    const r2: mp.Lanes = @splat(m.r2);
    var start: usize = 0;
    while (start + mp.lanes <= n) : (start += mp.lanes) {
        const f: mp.Lanes = t3[start..][0..mp.lanes].*;
        const mf = mp.mmulLanes(f, r2, modulus, inverse);
        const mg = mp.mmulLanes(t4[start..][0..mp.lanes].*, r2, modulus, inverse);
        const tF = mp.subLanes(t1[start..][0..mp.lanes].*, mp.mmulLanes(mf, t2[start..][0..mp.lanes].*, modulus, inverse), modulus);
        const numerator = mp.addLanes(@splat(q), mp.mmulLanes(mg, tF, modulus, inverse), modulus);
        t1[start..][0..mp.lanes].* = tF;
        t2[start..][0..mp.lanes].* = mp.mmulLanes(numerator, inverses[start..][0..mp.lanes].*, modulus, inverse);
    }
    for (start..n) |i| {
        const mf = m.toMontgomery(t3[i]);
        const mg = m.toMontgomery(t4[i]);
        const tF = m.sub(t1[i], m.mmul(mf, t2[i]));
        t1[i] = tF;
        t2[i] = m.solveGInverse(mg, tF, inverses[i]);
    }
}

fn solveDepth0(logn: u32, f: []const i8, g: []const i8, tmp_u32: []u32, tmp_fxr: []Fxr) bool {
    std.debug.assert(small_words[1] == 1);
    const n = degree(logn);
    const m = first_modulus;
    const t1 = tmp_u32[0..n];
    const t2 = tmp_u32[n .. 2 * n];
    const t3 = tmp_u32[2 * n .. 3 * n];
    const t4 = tmp_u32[3 * n .. 4 * n];
    const t5 = tmp_u32[4 * n .. 5 * n];
    unreducedFDepth0(logn, g, t1, t2, t3, t4);
    poly.setSmall(logn, f, m.p, t3);
    poly.ntt(logn, t3, t4, m.p, m.p0i);
    for (t3) |word| if (word == 0) return false;
    inversesOf(t3, t5);
    babaiTerms(n, t1, t2, t3, t5);
    poly.makeInverseRoots(logn, mp.primes[0].ig, m.p, m.p0i, t4);
    poly.inverseNtt(logn, t2, t4, m.p, m.p0i);
    poly.inverseNtt(logn, t3, t4, m.p, m.p0i);
    poly.normalize(logn, t2, m.p);
    poly.normalize(logn, t3, m.p);
    roundedQuotient(logn, t2, t3, tmp_fxr);
    poly.makeRoots(logn, mp.primes[0].g, m.p, m.p0i, t5);
    poly.setSmall(logn, f, m.p, t3);
    poly.setSmall(logn, g, m.p, t4);
    poly.ntt(logn, t2, t5, m.p, m.p0i);
    poly.ntt(logn, t3, t5, m.p, m.p0i);
    poly.ntt(logn, t4, t5, m.p, m.p0i);
    inversesOf(t3, t5);
    reduceDepth0(n, t1, t2, t3, t4, t5);
    poly.makeInverseRoots(logn, mp.primes[0].ig, m.p, m.p0i, t3);
    poly.inverseNtt(logn, t1, t3, m.p, m.p0i);
    poly.inverseNtt(logn, t2, t3, m.p, m.p0i);
    poly.normalize(logn, t1, m.p);
    poly.normalize(logn, t2, m.p);
    return true;
}

/// R / x[k] for every k, by batches on lanes when they fill.
fn inversesOf(x: []const u32, out: []u32) void {
    if (x.len % mp.lanes == 0) return montgomeryInverses(x, out);
    const m = first_modulus;
    for (x, out) |word, *result| result.* = m.div(m.mmul(m.r2, 1), word);
}

fn makeFgDepth0(logn: u32, f: []const i8, g: []const i8, tmp: []u32) void {
    const n = degree(logn);
    const m = first_modulus;
    const ft = tmp[0..n];
    const gt = tmp[n .. 2 * n];
    const gm = tmp[2 * n .. 3 * n];
    poly.setSmall(logn, f, m.p, ft);
    poly.setSmall(logn, g, m.p, gt);
    poly.makeRoots(logn, mp.p0.g, m.p, m.p0i, gm);
    poly.ntt(logn, ft, gm, m.p, m.p0i);
    poly.ntt(logn, gt, gm, m.p, m.p0i);
}

inline fn fieldNormNtt(m: Modulus, source: []const u32, j: usize) u32 {
    return m.toMontgomery(m.mmul(source[2 * j], source[2 * j + 1]));
}

fn makeFgStepRns(level: Level, fd: []u32, gd: []u32, fs: []u32, gs: []u32, igm: []u32) void {
    for (0..level.slen) |i| {
        const prime = mp.primes[i];
        const m: Modulus = .{ .p = prime.p, .p0i = prime.p0i, .r2 = prime.r2 };
        const source_f = fs[i * level.n ..][0..level.n];
        const source_g = gs[i * level.n ..][0..level.n];
        for (0..level.hn) |j| {
            fd[i * level.hn + j] = fieldNormNtt(m, source_f, j);
            gd[i * level.hn + j] = fieldNormNtt(m, source_g, j);
        }
        poly.makeInverseRoots(level.logn, prime.ig, m.p, m.p0i, igm);
        poly.inverseNtt(level.logn, source_f, igm, m.p, m.p0i);
        poly.inverseNtt(level.logn, source_g, igm, m.p, m.p0i);
    }
}

fn fieldNormPlain(level: Level, m: Modulus, rx: u32, source: []const u32, gm: []const u32, t2: []u32, out: []u32) void {
    zint.modSmallSignedRow(t2[0..level.n], source, level.slen, level.n, m.p, m.p0i, m.r2, rx);
    poly.ntt(level.logn, t2, gm, m.p, m.p0i);
    for (out[0..level.hn], 0..) |*x, j| x.* = fieldNormNtt(m, t2, j);
}

fn makeFgStep(logn_top: u32, depth: u32, work: []u32) void {
    const level = Level.init(logn_top, depth);
    const n = level.n;
    const hn = level.hn;
    const slen = level.slen;
    const tlen = level.tlen;
    copyWithin(work, 0, 2 * n * slen, 2 * hn * tlen);
    const fd = work[0 .. hn * tlen];
    const gd = work[hn * tlen .. 2 * hn * tlen];
    const fgs = work[2 * hn * tlen ..][0 .. 2 * n * slen];
    const data = work[2 * hn * tlen + 2 * n * slen ..];
    const fs = fgs[0 .. n * slen];
    const gs = fgs[n * slen ..];
    makeFgStepRns(level, fd, gd, fs, gs, data[0..n]);
    if (tlen <= slen) return;
    zint.rebuildCrt(fgs, slen, n, 2, true, data);
    const gm = data[0..n];
    const t2 = data[n .. 2 * n];
    for (slen..tlen) |i| {
        const prime = mp.primes[i];
        const m: Modulus = .{ .p = prime.p, .p0i = prime.p0i, .r2 = prime.r2 };
        const rx = mp.rx31(@intCast(slen), m.p, m.p0i, m.r2);
        poly.makeRoots(level.logn, prime.g, m.p, m.p0i, gm);
        fieldNormPlain(level, m, rx, fs, gm, t2, fd[i * hn ..]);
        fieldNormPlain(level, m, rx, gs, gm, t2, gd[i * hn ..]);
    }
}

fn makeFgIntermediate(logn_top: u32, f: []const i8, g: []const i8, depth: u32, work: []u32) void {
    makeFgDepth0(logn_top, f, g, work);
    var d: u32 = 0;
    while (d < depth) : (d += 1) makeFgStep(logn_top, d, work);
}

/// First depth at which f and g are kept as integers rather than residues: where the degree is at
/// most direct_degree_max, the level is saved, and below depth 0.
fn plainMinDepth(logn: u32) u32 {
    return @max(logn -| std.math.log2_int(usize, direct_degree_max), min_saved_depth[logn], 1);
}

/// f and g of degree 2^logn from residues modulo `len` primes, in NTT form, to integers of `len`
/// words, signed or not.
fn fgToPlain(logn: u32, len: usize, fg: []u32, signed: bool, data: []u32) void {
    const n = degree(logn);
    if (logn > 0) {
        const igm = data[0..n];
        for (0..len) |i| {
            const prime = mp.primes[i];
            poly.makeInverseRoots(logn, prime.ig, prime.p, prime.p0i, igm);
            poly.inverseNtt(logn, fg[i * n ..][0..n], igm, prime.p, prime.p0i);
            poly.inverseNtt(logn, fg[(len + i) * n ..][0..n], igm, prime.p, prime.p0i);
        }
    }
    zint.rebuildCrt(fg[0 .. 2 * len * n], len, n, 2, signed, data);
}

/// makeFgStep on integers: N(f)(y) = fe(y)^2 - y fo(y)^2 modulo y^hn + 1 for f = fe(x^2) + x fo(x^2),
/// and the same for g, from integers of slen words to integers of tlen words.
fn makeFgStepPlain(logn_top: u32, depth: u32, work: []u32) void {
    const level = Level.init(logn_top, depth);
    const n = level.n;
    const hn = level.hn;
    const slen = level.slen;
    const tlen = level.tlen;
    std.debug.assert(n <= direct_degree_max);
    copyWithin(work, 0, 2 * n * slen, 2 * hn * tlen);
    const out = work[0 .. 2 * hn * tlen];
    const source = work[2 * hn * tlen ..][0 .. 2 * n * slen];
    const data = work[2 * hn * tlen + 2 * n * slen ..];
    std.debug.assert(data.len >= (n + 2) * slen);
    const magnitudes = data[0 .. n * slen];
    const product = data[n * slen ..][0 .. 2 * slen];
    @memset(out, 0);
    for (0..2) |polynomial| {
        const x = source[polynomial * n * slen ..][0 .. n * slen];
        const norm = out[polynomial * hn * tlen ..][0 .. hn * tlen];
        var negative: [direct_degree_max]bool = undefined;
        for (0..n) |c| negative[c] = zint.magnitude(magnitudes[c * slen ..][0..slen], x[c..], n);
        for (0..hn) |i| {
            for (i..hn) |j| {
                inline for (0..2) |odd| {
                    const a = 2 * i + odd;
                    const b = 2 * j + odd;
                    zint.mulMagnitudes(product, magnitudes[a * slen ..][0..slen], magnitudes[b * slen ..][0..slen]);
                    // fe_i fe_j of y^(i + j), and -fo_i fo_j of y^(i + j + 1); negated past y^hn.
                    // The terms (i, j) and (j, i) are equal.
                    const index = i + j + odd;
                    const wraps = index >= hn;
                    const sign = (negative[a] != negative[b]) != ((odd == 1) != wraps);
                    const target = norm[if (wraps) index - hn else index..];
                    zint.addSigned(target, tlen, hn, product, sign);
                    if (j > i) zint.addSigned(target, tlen, hn, product, sign);
                }
            }
        }
    }
}

fn makeFgDeepest(logn: u32, f: []const i8, g: []const i8, tmp: []u32) void {
    var work = tmp;
    makeFgDepth0(logn, f, g, work);
    const plain_min = plainMinDepth(logn);
    var d: u32 = 0;
    while (d < logn) : (d += 1) {
        const next = d + 1;
        if (d < plain_min) {
            makeFgStep(logn, d, work);
            if (next == plain_min) fgToPlain(logn - next, small_words[next], work, next < logn, work[2 * small_words[next] << @intCast(logn - next) ..]);
        } else {
            makeFgStepPlain(logn, d, work);
        }
        if (next < logn and next >= min_saved_depth[logn]) {
            const fg_len = small_words[next] << @intCast(logn + 1 - next);
            const saved_offset = work.len - fg_len;
            copyWithin(work, 0, fg_len, saved_offset);
            work = work[0..saved_offset];
        }
    }
}

test "batch inverses match one division each" {
    const m = first_modulus;
    var prng = std.Random.DefaultPrng.init(29);
    var x: [1024]u32 = undefined;
    var inverses: [1024]u32 = undefined;
    for ([_]usize{ 8, 16, 64, 1024 }) |len| {
        for (x[0..len], 0..) |*word, index| word.* = if (index % 5 == 0) @intCast(m.p - 1 - index) else 1 + prng.random().uintLessThan(u32, m.p - 1);
        inversesOf(x[0..len], inverses[0..len]);
        for (x[0..len], inverses[0..len]) |word, result| try std.testing.expectEqual(m.div(m.mmul(m.r2, 1), word), result);
    }
}
