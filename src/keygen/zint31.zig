const std = @import("std");
const mp = @import("mp31.zig");

const word_mask: u32 = 0x7FFFFFFF;
const word_bits = 31;

/// Longest integer that rebuildCrt reconstructs, in words (large_words of ntru.zig).
const crt_words_max = 308;
/// Widest group of integers whose carries rebuildLanes propagates in a second pass, after the
/// products: one add and one shift per word on each lane instead of the whole multiply-add.
const two_pass_width_max = 4;

pub fn mulSmall(m: []u32, x: u32) u32 {
    std.debug.assert(x < (1 << word_bits));
    var carry: u32 = 0;
    for (m) |*word| {
        const z = @as(u64, word.*) * x + carry;
        word.* = @as(u32, @truncate(z)) & word_mask;
        carry = @truncate(z >> word_bits);
    }
    return carry;
}

/// The integer of `len` 31-bit words at stride `stride`, modulo p: the sum of word j times
/// 2^(31 j). Long integers are summed in `mp.lanes` interleaved Horner chains; every step is
/// exact modulo p with results in [0, p), so the order does not change the value.
pub fn modSmallUnsigned(d: []const u32, len: usize, stride: usize, p: u32, p0i: u32, r2: u32) u32 {
    const z = mp.half(r2, p);
    if (len < 2 * mp.lanes) return hornerWords(0, d, 0, len, stride, z, p, p0i);
    const blocks = len / mp.lanes;
    const modulus: mp.Lanes = @splat(p);
    const inverse: mp.Lanes = @splat(p0i);
    var z_block = z;
    for (0..std.math.log2_int(usize, mp.lanes)) |_| z_block = mp.mmul(z_block, z_block, p, p0i);
    var sums: mp.Lanes = @splat(0);
    sums[0] = hornerWords(0, d, blocks * mp.lanes, len, stride, z, p, p0i);
    var block = blocks;
    while (block > 0) {
        block -= 1;
        var words: mp.Lanes = undefined;
        inline for (0..mp.lanes) |lane| words[lane] = d[(block * mp.lanes + lane) * stride];
        sums = mp.mmulLanes(sums, @splat(z_block), modulus, inverse);
        sums = mp.addLanes(sums, mp.subLanes(words, modulus, modulus), modulus);
    }
    var x: u32 = sums[mp.lanes - 1];
    var lane: usize = mp.lanes - 1;
    while (lane > 0) {
        lane -= 1;
        x = mp.add(mp.mmul(x, z, p, p0i), sums[lane], p);
    }
    return x;
}

/// Lanes for modSmallUnsignedInterleaved: two vectors of mp.lanes.
const interleaved_lanes = 2 * mp.lanes;

/// modSmallUnsigned of the `width` integers whose words are interleaved in d (word j of integer
/// c at d[j * width + c]), for width 2 or 4. Each lane of a 16-lane vector runs its own Horner
/// chain over every (16 / width)-th word of one integer; the chains are then joined per integer.
/// Every step is exact modulo p with results in [0, p), so the value is the one of the scalar
/// form.
pub fn modSmallUnsignedInterleaved(comptime width: usize, d: []const u32, len: usize, p: u32, p0i: u32, r2: u32) @Vector(width, u32) {
    comptime std.debug.assert(width == 2 or width == 4);
    const per_block = interleaved_lanes / width;
    const Lanes = @Vector(interleaved_lanes, u32);
    const z = mp.half(r2, p);
    var z_block = z;
    for (0..std.math.log2_int(usize, per_block)) |_| z_block = mp.mmul(z_block, z_block, p, p0i);
    const blocks = len / per_block;
    var sums: Lanes = @splat(0);
    // The words above the last whole block start the chains of offset 0.
    inline for (0..width) |c| sums[c] = hornerWords(0, d[c..], blocks * per_block, len, width, z, p, p0i);
    const modulus: Lanes = @splat(p);
    const inverse: Lanes = @splat(p0i);
    var block = blocks;
    if (block % 2 == 1) {
        block -= 1;
        const words: Lanes = d[block * interleaved_lanes ..][0..interleaved_lanes].*;
        sums = mp.mmulOf(interleaved_lanes, sums, @splat(z_block), modulus, inverse);
        sums = mp.addOf(interleaved_lanes, sums, mp.subOf(interleaved_lanes, words, modulus, modulus), modulus);
    }
    // Two chains of Horner in z_block^2, odd and even blocks, joined by one more step.
    const z_pair: Lanes = @splat(mp.mmul(z_block, z_block, p, p0i));
    var odd: Lanes = @splat(0);
    while (block > 0) {
        block -= 2;
        const high: Lanes = d[(block + 1) * interleaved_lanes ..][0..interleaved_lanes].*;
        const low: Lanes = d[block * interleaved_lanes ..][0..interleaved_lanes].*;
        odd = mp.mmulOf(interleaved_lanes, odd, z_pair, modulus, inverse);
        odd = mp.addOf(interleaved_lanes, odd, mp.subOf(interleaved_lanes, high, modulus, modulus), modulus);
        sums = mp.mmulOf(interleaved_lanes, sums, z_pair, modulus, inverse);
        sums = mp.addOf(interleaved_lanes, sums, mp.subOf(interleaved_lanes, low, modulus, modulus), modulus);
    }
    sums = mp.addOf(interleaved_lanes, sums, mp.mmulOf(interleaved_lanes, odd, @splat(z_block), modulus, inverse), modulus);
    var result: @Vector(width, u32) = undefined;
    inline for (0..width) |c| {
        var x: u32 = sums[(per_block - 1) * width + c];
        var offset: usize = per_block - 1;
        while (offset > 0) {
            offset -= 1;
            x = mp.add(mp.mmul(x, z, p, p0i), sums[offset * width + c], p);
        }
        result[c] = x;
    }
    return result;
}

/// Horner from word `end - 1` down to word `start`, continuing from x.
fn hornerWords(initial: u32, d: []const u32, start: usize, end: usize, stride: usize, z: u32, p: u32, p0i: u32) u32 {
    var x = initial;
    var j = end;
    while (j > start) {
        j -= 1;
        x = mp.mmul(x, z, p, p0i);
        x = mp.add(x, mp.setUnsigned(d[j * stride], p), p);
    }
    return x;
}

pub fn modSmallSigned(d: []const u32, len: usize, stride: usize, p: u32, p0i: u32, r2: u32, rx: u32) u32 {
    if (len == 0) return 0;
    const r = modSmallUnsigned(d, len, stride, p, p0i, r2);
    return mp.sub(r, rx & (0 -% (d[stride * (len - 1)] >> 30)), p);
}

/// modSmallUnsigned for `mp.lanes` consecutive integers, the first word of each at d[0..lanes].
/// modSmallUnsigned of `width` integers side by side: d[k..] for k < width.
fn modSmallUnsignedLanes(comptime width: usize, d: []const u32, len: usize, stride: usize, p: u32, p0i: u32, r2: u32) @Vector(width, u32) {
    const Words = @Vector(width, u32);
    const modulus: Words = @splat(p);
    const inverse: Words = @splat(p0i);
    const z: Words = @splat(mp.half(r2, p));
    var x: Words = @splat(0);
    var j = len * stride;
    while (j > 0) {
        j -= stride;
        x = mp.mmulOf(width, x, z, modulus, inverse);
        const word: Words = d[j..][0..width].*;
        x = mp.addOf(width, x, mp.subOf(width, word, modulus, modulus), modulus);
    }
    return x;
}

/// out[j] = modSmallSigned(d[j..], len, stride, ...) for every j of out.
pub fn modSmallSignedRow(out: []u32, d: []const u32, len: usize, stride: usize, p: u32, p0i: u32, r2: u32, rx: u32) void {
    var j: usize = 0;
    if (len > 0) {
        while (j + mp.lanes <= out.len) : (j += mp.lanes) {
            const r = modSmallUnsignedLanes(mp.lanes, d[j..], len, stride, p, p0i, r2);
            const top: mp.Lanes = d[j + stride * (len - 1) ..][0..mp.lanes].*;
            const negative = @as(mp.Lanes, @splat(0)) -% (top >> @splat(30));
            out[j..][0..mp.lanes].* = mp.subLanes(r, @as(mp.Lanes, @splat(rx)) & negative, @splat(p));
        }
    }
    if (len > 0 and j == 0 and stride == out.len and (out.len == 2 or out.len == 4)) {
        switch (out.len) {
            inline 2, 4 => |width| {
                const Words = @Vector(width, u32);
                const r = modSmallUnsignedInterleaved(width, d, len, p, p0i, r2);
                const top: Words = d[stride * (len - 1) ..][0..width].*;
                const negative = @as(Words, @splat(0)) -% (top >> @splat(30));
                out[0..width].* = mp.subOf(width, r, @as(Words, @splat(rx)) & negative, @splat(p));
            },
            else => unreachable,
        }
        return;
    }
    while (j < out.len) : (j += 1) out[j] = modSmallSigned(d[j..], len, stride, p, p0i, r2, rx);
}

fn addMulSmall(d: []u32, stride: usize, a: []const u32, s: u32) void {
    var carry: u32 = 0;
    var j: usize = 0;
    for (a) |word| {
        const z = @as(u64, s) * word + d[j] + carry;
        d[j] = @as(u32, @truncate(z)) & word_mask;
        j += stride;
        carry = @truncate(z >> word_bits);
    }
    d[j] = carry;
}

/// normZero for `mp.lanes` integers side by side: x[k..] for k < mp.lanes.
fn normZeroLanes(x: []u32, stride: usize, m: []const u32) void {
    const zero: mp.Lanes = @splat(0);
    const one: mp.Lanes = @splat(1);
    var r: mp.Lanes = zero;
    var bb: u32 = 0;
    var i = m.len;
    while (i > 0) {
        i -= 1;
        const mw = m[i];
        const hmw: mp.Lanes = @splat((mw >> 1) | (bb << 30));
        bb = mw & 1;
        const diff = hmw -% @as(mp.Lanes, x[i * stride ..][0..mp.lanes].*);
        const cc = ((zero -% diff) >> @splat(31)) | mp.topBitMaskLanes(diff);
        r |= cc & ((r & one) -% one);
    }
    var carry: mp.Lanes = zero;
    const mask = mp.topBitMaskLanes(r);
    for (m, 0..) |mw, j| {
        const xw = @as(mp.Lanes, x[j * stride ..][0..mp.lanes].*) -% (@as(mp.Lanes, @splat(mw)) & mask) -% carry;
        x[j * stride ..][0..mp.lanes].* = xw & @as(mp.Lanes, @splat(word_mask));
        carry = xw >> @splat(31);
    }
}

fn normZero(x: []u32, stride: usize, m: []const u32) void {
    var r: u32 = 0;
    var bb: u32 = 0;
    var j = m.len * stride;
    var i = m.len;
    while (i > 0) {
        i -= 1;
        const mw = m[i];
        const hmw = (mw >> 1) | (bb << 30);
        bb = mw & 1;
        j -= stride;
        const diff = hmw -% x[j];
        const cc = ((0 -% diff) >> 31) | mp.topBitMask(diff);
        r |= cc & ((r & 1) -% 1);
    }
    var carry: u32 = 0;
    const mask = mp.topBitMask(r);
    j = 0;
    for (m) |mw| {
        const xw = x[j] -% (mw & mask) -% carry;
        x[j] = xw & word_mask;
        j += stride;
        carry = xw >> 31;
    }
}

/// One CRT step of rebuildCrt for `mp.lanes` consecutive integers, words at stride n.
/// One CRT step for `width` integers side by side: xq[k..] for k < width.
fn rebuildLanes(comptime width: usize, xq: []u32, i: usize, n: usize, prime: mp.SmallPrime, products: []const u32) void {
    const Words = @Vector(width, u32);
    const Wide = @Vector(width, u64);
    const modulus: Words = @splat(prime.p);
    const xp: Words = xq[i * n ..][0..width].*;
    var xr: Words = undefined;
    if (width >= mp.lanes) {
        xr = modSmallUnsignedLanes(width, xq, i, n, prime.p, prime.p0i, prime.r2);
    } else if (width == n) {
        xr = modSmallUnsignedInterleaved(width, xq, i, prime.p, prime.p0i, prime.r2);
    } else {
        inline for (0..width) |lane| xr[lane] = modSmallUnsigned(xq[lane..], i, n, prime.p, prime.p0i, prime.r2);
    }
    const xt = mp.mmulOf(width, @splat(prime.s), mp.subOf(width, xp, xr, modulus), modulus, @splat(prime.p0i));
    if (width <= two_pass_width_max) {
        std.debug.assert(products.len <= crt_words_max);
        var partial: [crt_words_max]Wide = undefined;
        for (products, 0..) |word, j| {
            const current: Words = xq[j * n ..][0..width].*;
            partial[j] = @as(Wide, xt) * @as(Wide, @splat(word)) + @as(Wide, current);
        }
        var carries: [width]u64 = @splat(0);
        for (0..products.len) |j| {
            const target = xq[j * n ..][0..width];
            inline for (0..width) |lane| {
                const z = partial[j][lane] + carries[lane];
                target[lane] = @as(u32, @truncate(z)) & word_mask;
                carries[lane] = z >> word_bits;
            }
        }
        inline for (0..width) |lane| xq[i * n + lane] = @truncate(carries[lane]);
        return;
    }
    var carry: Wide = @splat(0);
    for (products, 0..) |word, j| {
        const current: Words = xq[j * n ..][0..width].*;
        const z = @as(Wide, xt) * @as(Wide, @splat(word)) + @as(Wide, current) + carry;
        xq[j * n ..][0..width].* = @as(Words, @truncate(z)) & @as(Words, @splat(word_mask));
        carry = z >> @splat(word_bits);
    }
    xq[i * n ..][0..width].* = @as(Words, @truncate(carry));
}

pub fn rebuildCrt(xx: []u32, xlen: usize, n: usize, num_sets: usize, normalize_signed: bool, tmp: []u32) void {
    std.debug.assert(xx.len >= num_sets * n * xlen);
    std.debug.assert(tmp.len >= xlen);
    tmp[0] = mp.primes[0].p;
    for (1..xlen) |i| {
        const prime = mp.primes[i];
        for (0..num_sets) |set_index| {
            const set_base = set_index * n * xlen;
            var k: usize = 0;
            while (k + 2 * mp.lanes <= n) : (k += 2 * mp.lanes) rebuildLanes(2 * mp.lanes, xx[set_base + k ..], i, n, prime, tmp[0..i]);
            while (k + mp.lanes <= n) : (k += mp.lanes) rebuildLanes(mp.lanes, xx[set_base + k ..], i, n, prime, tmp[0..i]);
            while (k + 4 <= n) : (k += 4) rebuildLanes(4, xx[set_base + k ..], i, n, prime, tmp[0..i]);
            while (k + 2 <= n) : (k += 2) rebuildLanes(2, xx[set_base + k ..], i, n, prime, tmp[0..i]);
            while (k < n) : (k += 1) {
                const xq = xx[set_base + k ..];
                const xp = xq[i * n];
                const xr = modSmallUnsigned(xq, i, n, prime.p, prime.p0i, prime.r2);
                const xt = mp.mmul(prime.s, mp.sub(xp, xr, prime.p), prime.p, prime.p0i);
                addMulSmall(xq, n, tmp[0..i], xt);
            }
        }
        tmp[i] = mulSmall(tmp[0..i], prime.p);
    }
    if (!normalize_signed) return;
    for (0..num_sets) |set_index| {
        const set = xx[set_index * n * xlen ..];
        var k: usize = 0;
        while (k + mp.lanes <= n) : (k += mp.lanes) normZeroLanes(set[k..], n, tmp[0..xlen]);
        while (k < n) : (k += 1) normZero(set[k..], n, tmp[0..xlen]);
    }
}

/// |x| of `out.len` words at stride `stride` into out, contiguous; true when x is negative.
pub fn magnitude(out: []u32, x: []const u32, stride: usize) bool {
    const sign = x[(out.len - 1) * stride] >> 30;
    const flip = (0 -% sign) >> 1;
    var carry = sign;
    for (out, 0..) |*word, j| {
        const z = (x[j * stride] ^ flip) + carry;
        word.* = z & word_mask;
        carry = z >> word_bits;
    }
    return sign == 1;
}

/// Longest factor of mulMagnitudes, in words.
const product_words_max = 256;

/// out = a * b, of a.len + b.len words, a column of products at a time: with b reversed, a column
/// is a dot product of contiguous words, summed on lanes and in 128 bits, so carries run once
/// per word of the result.
pub fn mulMagnitudes(out: []u32, a: []const u32, b: []const u32) void {
    std.debug.assert(out.len == a.len + b.len and a.len > 0 and b.len > 0);
    std.debug.assert(b.len <= product_words_max);
    var reversed_storage: [product_words_max]u32 = undefined;
    const reversed = reversed_storage[0..b.len];
    for (reversed, 0..) |*word, index| word.* = b[b.len - 1 - index];
    var sum: u128 = 0;
    for (out[0 .. out.len - 1], 0..) |*word, column| {
        const first = column -| (b.len - 1);
        const last = @min(column, a.len - 1);
        if (first <= last) {
            // b[column - i] is reversed[i + b.len - 1 - column].
            const start = first + b.len - 1 - column;
            sum += dot(a[first .. last + 1], reversed[start..][0 .. last + 1 - first]);
        }
        word.* = @as(u32, @truncate(sum)) & word_mask;
        sum >>= word_bits;
    }
    out[out.len - 1] = @truncate(sum);
}

/// The sum of x[i] * y[i] for words below 2^31: four products of 62 bits per lane, then folded.
fn dot(x: []const u32, y: []const u32) u128 {
    std.debug.assert(x.len == y.len);
    const Words = @Vector(4, u32);
    const Wide = @Vector(4, u64);
    const per_fold = 4;
    var total: u128 = 0;
    var index: usize = 0;
    while (index + per_fold * 4 <= x.len) {
        var lanes: Wide = @splat(0);
        inline for (0..per_fold) |_| {
            const xv: Words = x[index..][0..4].*;
            const yv: Words = y[index..][0..4].*;
            lanes += @as(Wide, xv) * @as(Wide, yv);
            index += 4;
        }
        total += @as(u128, lanes[0]) + lanes[1] + lanes[2] + lanes[3];
    }
    while (index + 4 <= x.len) : (index += 4) {
        const xv: Words = x[index..][0..4].*;
        const yv: Words = y[index..][0..4].*;
        const lanes = @as(Wide, xv) * @as(Wide, yv);
        total += @as(u128, lanes[0]) + lanes[1] + lanes[2] + lanes[3];
    }
    for (x[index..], y[index..]) |xw, yw| total += @as(u64, xw) * yw;
    return total;
}

/// x += y, or x -= y when `negative`, modulo 2^(31 len), x of len words at stride `stride`.
pub fn addSigned(x: []u32, len: usize, stride: usize, y: []const u32, negative: bool) void {
    const flip: u32 = if (negative) word_mask else 0;
    var carry: u32 = @intFromBool(negative);
    for (0..len) |j| {
        const yw = if (j < y.len) y[j] else 0;
        const z = x[j * stride] + (yw ^ flip) + carry;
        x[j * stride] = z & word_mask;
        carry = z >> word_bits;
    }
}

fn negate(a: []u32, ctl: u32) void {
    const m = ctl >> 1;
    var carry = ctl;
    for (a) |*word| {
        const z = (word.* ^ m) -% carry;
        carry = z >> 31;
        word.* = z & word_mask;
    }
}

const Factors = struct { xa: i64, xb: i64, ya: i64, yb: i64 };

inline fn linear(aw: u64, bw: u64, x: i64, y: i64) u64 {
    return aw *% @as(u64, @bitCast(x)) +% bw *% @as(u64, @bitCast(y));
}

fn coLinDiv31Abs(a: []u32, b: []u32, f: Factors) [2]u32 {
    std.debug.assert(a.len == b.len);
    var cca: i64 = 0;
    var ccb: i64 = 0;
    for (a, b, 0..) |aw, bw, i| {
        const za = linear(aw, bw, f.xa, f.xb) +% @as(u64, @bitCast(cca));
        const zb = linear(aw, bw, f.ya, f.yb) +% @as(u64, @bitCast(ccb));
        if (i > 0) {
            a[i - 1] = @as(u32, @truncate(za)) & word_mask;
            b[i - 1] = @as(u32, @truncate(zb)) & word_mask;
        }
        cca = @as(i64, @bitCast(za)) >> word_bits;
        ccb = @as(i64, @bitCast(zb)) >> word_bits;
    }
    a[a.len - 1] = @as(u32, @truncate(@as(u64, @bitCast(cca)))) & word_mask;
    b[b.len - 1] = @as(u32, @truncate(@as(u64, @bitCast(ccb)))) & word_mask;
    const nega: u32 = @truncate(@as(u64, @bitCast(cca >> 63)));
    const negb: u32 = @truncate(@as(u64, @bitCast(ccb >> 63)));
    negate(a, nega);
    negate(b, negb);
    return .{ nega, negb };
}

fn finishMod(a: []u32, m: []const u32, neg: u32) void {
    var carry: u32 = 0;
    for (a, m[0..a.len]) |aw, mw| carry = (aw -% mw -% carry) >> 31;
    const xm = neg >> 1;
    const ym = neg | (carry -% 1);
    carry = neg & 1;
    for (a, m[0..a.len]) |*aw, mw| {
        const z = aw.* -% ((mw ^ xm) & ym) -% carry;
        aw.* = z & word_mask;
        carry = z >> 31;
    }
}

fn coLinMod(a: []u32, b: []u32, m: []const u32, m0i: u32, f: Factors) void {
    std.debug.assert(a.len == b.len);
    var cca: i64 = 0;
    var ccb: i64 = 0;
    const xa: u32 = @truncate(@as(u64, @bitCast(f.xa)));
    const xb: u32 = @truncate(@as(u64, @bitCast(f.xb)));
    const ya: u32 = @truncate(@as(u64, @bitCast(f.ya)));
    const yb: u32 = @truncate(@as(u64, @bitCast(f.yb)));
    const fa = ((a[0] *% xa +% b[0] *% xb) *% m0i) & word_mask;
    const fb = ((a[0] *% ya +% b[0] *% yb) *% m0i) & word_mask;
    for (0..a.len) |i| {
        const aw: u64 = a[i];
        const bw: u64 = b[i];
        const mw: u64 = m[i];
        const za = linear(aw, bw, f.xa, f.xb) +% mw *% fa +% @as(u64, @bitCast(cca));
        const zb = linear(aw, bw, f.ya, f.yb) +% mw *% fb +% @as(u64, @bitCast(ccb));
        if (i > 0) {
            a[i - 1] = @as(u32, @truncate(za)) & word_mask;
            b[i - 1] = @as(u32, @truncate(zb)) & word_mask;
        }
        cca = @as(i64, @bitCast(za)) >> word_bits;
        ccb = @as(i64, @bitCast(zb)) >> word_bits;
    }
    a[a.len - 1] = @truncate(@as(u64, @bitCast(cca)));
    b[b.len - 1] = @truncate(@as(u64, @bitCast(ccb)));
    finishMod(a, m, @truncate(@as(u64, @bitCast(cca >> 63))));
    finishMod(b, m, @truncate(@as(u64, @bitCast(ccb >> 63))));
}

fn negInverse31(x: u32) u32 {
    var y = 2 -% x;
    for (0..4) |_| y *%= 2 -% x *% y;
    return (0 -% y) & word_mask;
}

pub inline fn bitLength(x: u32) u32 {
    return 32 - @as(u32, @clz(x));
}

const Approximation = struct { xa: u64, xb: u64 };

fn topApproximation(a: []const u32, b: []const u32) Approximation {
    var c0: u32 = 0xFFFFFFFF;
    var c1: u32 = 0xFFFFFFFF;
    var cp: u32 = 0xFFFFFFFF;
    var a0: u32 = 0;
    var a1: u32 = 0;
    var b0: u32 = 0;
    var b1: u32 = 0;
    var i = a.len;
    while (i > 0) {
        i -= 1;
        const aw = a[i];
        const bw = b[i];
        a1 ^= c1 & (a1 ^ aw);
        a0 ^= c0 & (a0 ^ aw);
        b1 ^= c1 & (b1 ^ bw);
        b0 ^= c0 & (b0 ^ bw);
        cp = c0;
        c0 = c1;
        c1 &= (((aw | bw) + 0x7FFFFFFF) >> 31) -% 1;
    }
    const s: u5 = @intCast(@clz(a1 | b1 | ((cp & c0) >> 1)));
    var ha = (a1 << s) | (a0 >> @intCast(31 - @as(u32, s)));
    var hb = (b1 << s) | (b0 >> @intCast(31 - @as(u32, s)));
    ha ^= cp & (ha ^ a1);
    hb ^= cp & (hb ^ b1);
    ha &= ~c0;
    hb &= ~c0;
    return .{ .xa = (@as(u64, ha) << 31) | a[0], .xb = (@as(u64, hb) << 31) | b[0] };
}

fn reductionFactors(approximation: Approximation) Factors {
    var xa = approximation.xa;
    var xb = approximation.xb;
    var fg0: u64 = 1;
    var fg1: u64 = 1 << 32;
    for (0..31) |_| {
        const a_odd = 0 -% (xa & 1);
        const swap = a_odd & signMask64(xa -% xb);
        const t1 = swap & (xa ^ xb);
        xa ^= t1;
        xb ^= t1;
        const t2 = swap & (fg0 ^ fg1);
        fg0 ^= t2;
        fg1 ^= t2;
        xa -%= a_odd & xb;
        fg0 -%= a_odd & fg1;
        xa >>= 1;
        fg1 <<= 1;
    }
    fg0 +%= 0x7FFFFFFF7FFFFFFF;
    fg1 +%= 0x7FFFFFFF7FFFFFFF;
    return .{
        .xa = @as(i64, @intCast(fg0 & 0xFFFFFFFF)) - 0x7FFFFFFF,
        .xb = @as(i64, @intCast(fg0 >> 32)) - 0x7FFFFFFF,
        .ya = @as(i64, @intCast(fg1 & 0xFFFFFFFF)) - 0x7FFFFFFF,
        .yb = @as(i64, @intCast(fg1 >> 32)) - 0x7FFFFFFF,
    };
}

inline fn signMask64(x: u64) u64 {
    return @bitCast(@as(i64, @bitCast(x)) >> 63);
}

inline fn conditionalNegate(x: i64, neg: u32) i64 {
    const mask: i64 = @as(i64, neg) | (@as(i64, neg) << 32);
    return x - ((x + x) & mask);
}

/// The reference's binary GCD, kept to check `bezout.zig` against in tests.
pub fn bezout(u: []u32, v: []u32, x: []const u32, y: []const u32, tmp: []u32) u32 {
    const len = x.len;
    if (len == 0) return 0;
    std.debug.assert(y.len == len and u.len == len and v.len == len);
    std.debug.assert(tmp.len >= 4 * len);
    const u_second = u;
    const v_second = v;
    const u_first = tmp[0..len];
    const v_first = tmp[len .. 2 * len];
    const a = tmp[2 * len .. 3 * len];
    const b = tmp[3 * len .. 4 * len];
    @memcpy(a, x);
    @memcpy(b, y);
    @memset(u_first, 0);
    u_first[0] = 1;
    @memcpy(u_second, y);
    @memset(v_first, 0);
    @memcpy(v_second, x);
    v_second[0] = x[0] -% 1;
    const x0i = negInverse31(x[0]);
    const y0i = negInverse31(y[0]);
    var num = 62 * len + 31;
    while (num >= 31) {
        num -= 31;
        var f = reductionFactors(topApproximation(a, b));
        const negs = coLinDiv31Abs(a, b, f);
        f.xa = conditionalNegate(f.xa, negs[0]);
        f.xb = conditionalNegate(f.xb, negs[0]);
        f.ya = conditionalNegate(f.ya, negs[1]);
        f.yb = conditionalNegate(f.yb, negs[1]);
        coLinMod(u_first, u_second, y, y0i, f);
        coLinMod(v_first, v_second, x, x0i, f);
    }
    var r = b[0] ^ 1;
    for (b[1..]) |word| r |= word;
    r |= (x[0] & y[0] & 1) ^ 1;
    return ((r | (0 -% r)) >> 31) -% 1;
}

pub fn addScaledMulSmall(x: []u32, xlen: usize, y: []const u32, ylen: usize, stride: usize, k: i32, sch: u32, scl: u32) void {
    if (ylen == 0 or sch >= xlen) return;
    std.debug.assert(scl < word_bits);
    const shift: u5 = @intCast(scl);
    const back_shift: u5 = @intCast(word_bits - scl);
    const ysign = (0 -% (y[(ylen - 1) * stride] >> 30)) >> 1;
    var tw: u32 = 0;
    var carry: i32 = 0;
    const offset = sch * stride;
    var i = offset;
    for (sch..xlen) |u| {
        const wy = if (u < sch + ylen) y[i - offset] else ysign;
        const wys = ((wy << shift) & word_mask) | tw;
        tw = wy >> back_shift;
        const z = @as(i64, wys) * @as(i64, k) + @as(i64, x[i]) + @as(i64, carry);
        x[i] = @as(u32, @truncate(@as(u64, @bitCast(z)))) & word_mask;
        carry = @truncate(z >> word_bits);
        i += stride;
    }
}

/// addScaledMulSmall on `count` consecutive integers x[c..], y[c..] for c < count, which share k.
pub fn addScaledMulSmallRow(x: []u32, xlen: usize, y: []const u32, ylen: usize, stride: usize, count: usize, k: i32, sch: u32, scl: u32) void {
    var c: usize = 0;
    while (c + 4 <= count) : (c += 4) addScaledMulSmallLanes(4, x[c..], xlen, y[c..], ylen, stride, k, sch, scl);
    while (c + 2 <= count) : (c += 2) addScaledMulSmallLanes(2, x[c..], xlen, y[c..], ylen, stride, k, sch, scl);
    while (c < count) : (c += 1) addScaledMulSmall(x[c..], xlen, y[c..], ylen, stride, k, sch, scl);
}

fn addScaledMulSmallLanes(comptime count: usize, x: []u32, xlen: usize, y: []const u32, ylen: usize, stride: usize, k: i32, sch: u32, scl: u32) void {
    if (ylen == 0 or sch >= xlen) return;
    std.debug.assert(scl < word_bits);
    const Words = @Vector(count, u32);
    const Signed = @Vector(count, i64);
    const shift: @Vector(count, u5) = @splat(@intCast(scl));
    const back_shift: @Vector(count, u5) = @splat(@intCast(word_bits - scl));
    const mask: Words = @splat(word_mask);
    const top: Words = y[(ylen - 1) * stride ..][0..count].*;
    const ysign = (@as(Words, @splat(0)) -% (top >> @splat(30))) >> @splat(1);
    const factor: Signed = @splat(k);
    var tw: Words = @splat(0);
    var carry: @Vector(count, i32) = @splat(0);
    const offset = sch * stride;
    var i = offset;
    for (sch..xlen) |u| {
        const wy: Words = if (u < sch + ylen) y[i - offset ..][0..count].* else ysign;
        const wys = ((wy << shift) & mask) | tw;
        tw = wy >> back_shift;
        const current: Words = x[i..][0..count].*;
        const z = @as(Signed, wys) * factor + @as(Signed, current) + @as(Signed, carry);
        x[i..][0..count].* = @as(Words, @truncate(@as(@Vector(count, u64), @bitCast(z)))) & mask;
        carry = @truncate(z >> @splat(word_bits));
        i += stride;
    }
}

pub fn subScaled(x: []u32, xlen: usize, y: []const u32, ylen: usize, stride: usize, sch: u32, scl: u32) void {
    if (ylen == 0 or sch >= xlen) return;
    std.debug.assert(scl < word_bits);
    const shift: u5 = @intCast(scl);
    const back_shift: u5 = @intCast(word_bits - scl);
    const ysign = (0 -% (y[(ylen - 1) * stride] >> 30)) >> 1;
    var tw: u32 = 0;
    var carry: u32 = 0;
    const offset = sch * stride;
    var i = offset;
    for (sch..xlen) |u| {
        const wy = if (u < sch + ylen) y[i - offset] else ysign;
        const wys = ((wy << shift) & word_mask) | tw;
        tw = wy >> back_shift;
        const z = x[i] -% wys -% carry;
        x[i] = z & word_mask;
        carry = z >> 31;
        i += stride;
    }
}

test "bezout of small coprime values" {
    var u: [1]u32 = undefined;
    var v: [1]u32 = undefined;
    var tmp: [4]u32 = undefined;
    const x = [_]u32{35};
    const y = [_]u32{51};
    try std.testing.expectEqual(@as(u32, 0xFFFFFFFF), bezout(&u, &v, &x, &y, &tmp));
    try std.testing.expectEqual(@as(i64, 1), @as(i64, x[0]) * u[0] - @as(i64, y[0]) * v[0]);
}

test "the interleaved residue matches the scalar one for every length" {
    var prng = std.Random.DefaultPrng.init(13);
    const random = prng.random();
    var words: [4 * 320]u32 = undefined;
    for ([_]usize{ 0, 1, 2, 5 }) |prime_index| {
        const prime = mp.primes[prime_index];
        inline for (.{ 2, 4 }) |width| {
            for (0..321) |len| {
                for (words[0 .. width * len], 0..) |*word, index| word.* = switch (index % 7) {
                    0 => word_mask,
                    1 => 0,
                    2 => prime.p + @as(u32, @intCast(index % 3)),
                    else => random.int(u32) & word_mask,
                };
                const got = modSmallUnsignedInterleaved(width, &words, len, prime.p, prime.p0i, prime.r2);
                for (0..width) |c| {
                    const expected = modSmallUnsigned(words[c..], len, width, prime.p, prime.p0i, prime.r2);
                    try std.testing.expectEqual(expected, got[c]);
                }
            }
        }
    }
}

test "signed normalization on lanes matches the scalar one" {
    var prng = std.Random.DefaultPrng.init(31);
    const random = prng.random();
    var modulus: [6]u32 = undefined;
    var words: [6 * mp.lanes]u32 = undefined;
    var expected: [6 * mp.lanes]u32 = undefined;
    for (0..2000) |round_index| {
        const len = 1 + round_index % modulus.len;
        for (modulus[0..len]) |*word| word.* = random.int(u32) & word_mask;
        modulus[len - 1] |= 1 << 30;
        for (words[0 .. len * mp.lanes], 0..) |*word, index| {
            const j = index / mp.lanes;
            word.* = switch (random.uintLessThan(u32, 4)) {
                0 => modulus[j],
                1 => (modulus[j] >> 1) | (if (j + 1 < len) (modulus[j + 1] & 1) << 30 else 0),
                else => random.int(u32) & word_mask,
            };
        }
        @memcpy(expected[0 .. len * mp.lanes], words[0 .. len * mp.lanes]);
        for (0..mp.lanes) |k| normZero(expected[k..], mp.lanes, modulus[0..len]);
        normZeroLanes(&words, mp.lanes, modulus[0..len]);
        try std.testing.expectEqualSlices(u32, expected[0 .. len * mp.lanes], words[0 .. len * mp.lanes]);
    }
}

test "products, magnitudes and signed sums of integers" {
    var prng = std.Random.DefaultPrng.init(0x31);
    const random = prng.random();
    var a: [40]u32 = undefined;
    var b: [40]u32 = undefined;
    var product: [80]u32 = undefined;
    var expected: [80]u32 = undefined;
    var x: [80]u32 = undefined;
    var magnitude_words: [40]u32 = undefined;
    for (0..500) |_| {
        const a_len = random.intRangeAtMost(usize, 1, a.len);
        const b_len = random.intRangeAtMost(usize, 1, b.len);
        for (a[0..a_len]) |*word| word.* = random.int(u32) & word_mask;
        for (b[0..b_len]) |*word| word.* = random.int(u32) & word_mask;
        const len = a_len + b_len;
        mulMagnitudes(product[0..len], a[0..a_len], b[0..b_len]);
        @memset(expected[0..len], 0);
        for (b[0..b_len], 0..) |bw, i| addMulSmall(expected[i..], 1, a[0..a_len], bw);
        try std.testing.expectEqualSlices(u32, expected[0..len], product[0..len]);
        // x + y - y and |x| for x of either sign.
        for (x[0..len]) |*word| word.* = random.int(u32) & word_mask;
        expected = x;
        const negative = random.boolean();
        addSigned(x[0..], len, 1, product[0..len], negative);
        addSigned(x[0..], len, 1, product[0..len], !negative);
        try std.testing.expectEqualSlices(u32, expected[0..len], x[0..len]);
        const x_negative = magnitude(magnitude_words[0..a_len], a[0..], 1);
        try std.testing.expectEqual(a[a_len - 1] >> 30 == 1, x_negative);
        @memset(x[0..a_len], 0);
        addSigned(x[0..], a_len, 1, magnitude_words[0..a_len], x_negative);
        try std.testing.expectEqualSlices(u32, a[0..a_len], x[0..a_len]);
    }
}
