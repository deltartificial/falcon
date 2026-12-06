const std = @import("std");
const Prng = @import("../prng.zig").Prng;
const flr = @import("flr.zig");
const fft = @import("fft.zig");

const scaled = flr.scaled;

/// 1/(2*sigma0^2) with sigma0 = 1.8205.
const inverse_two_sigma0_squared = scaled(5435486223186882, -55);
const log2 = scaled(6243314768165359, -53);
const inverse_log2 = scaled(6497320848556798, -52);
/// A rejection round of `next` accepts with probability about 0.58 (1.7 rounds on average, 17 at
/// most over 672k samples), so an honest basis needs this many with probability below 2^-256. A
/// corrupted basis (NaN or huge centres) could otherwise loop forever.
const rejections_max: u32 = 256;

/// 1/sigma, indexed by logn.
const inverse_sigma = [11]f64{
    0.0,
    scaled(7961475618707097, -60),
    scaled(7851656902127320, -60),
    scaled(7746260754658859, -60),
    scaled(7595833604889141, -60),
    scaled(7453842886538220, -60),
    scaled(7319528409832599, -60),
    scaled(7192222552237877, -60),
    scaled(7071336252758509, -60),
    scaled(6956347512113097, -60),
    scaled(6846791885593314, -60),
};

/// sigma_min, indexed by logn.
const sigma_min = [11]f64{
    0.0,
    scaled(5028307297130123, -52),
    scaled(5098636688852518, -52),
    scaled(5168009084304506, -52),
    scaled(5270355833453349, -52),
    scaled(5370752584786614, -52),
    scaled(5469306724145091, -52),
    scaled(5566116128735780, -52),
    scaled(5661270305715104, -52),
    scaled(5754851361258101, -52),
    scaled(5846934829975396, -52),
};

/// Base sampler cumulative distribution, as 72-bit values in three limbs (31, 24, 24 bits).
const gauss0 = [18][3]u32{
    .{ 1375468055, 6936092, 9176346 },
    .{ 711562636, 1023934, 15582455 },
    .{ 289335016, 4826132, 14746371 },
    .{ 90749601, 12313548, 10843417 },
    .{ 21676598, 5732767, 9419414 },
    .{ 3908963, 11171514, 6206010 },
    .{ 529006, 11146683, 11891888 },
    .{ 53503, 15610582, 11661180 },
    .{ 4032, 7095613, 11671091 },
    .{ 225, 16701698, 407118 },
    .{ 9, 6787688, 1638204 },
    .{ 0, 4870085, 8687822 },
    .{ 0, 111406, 13946073 },
    .{ 0, 1887, 12017202 },
    .{ 0, 23, 11452285 },
    .{ 0, 0, 3689579 },
    .{ 0, 0, 25354 },
    .{ 0, 0, 129 },
};

/// The table padded to whole vectors with zero rows, which never borrow; one lane per row.
const gauss0_lanes = 20;
const Lanes = @Vector(gauss0_lanes, u32);
const gauss0_high = gauss0Limb(0);
const gauss0_middle = gauss0Limb(1);
const gauss0_low = gauss0Limb(2);

fn gauss0Limb(comptime limb: usize) Lanes {
    var lanes = [_]u32{0} ** gauss0_lanes;
    for (gauss0, 0..) |row, index| lanes[index] = row[limb];
    return lanes;
}

/// An attempt reads 10 bytes for gaussian0, then compares up to 8 with the Bernoulli threshold.
const gaussian_bytes = 10;
const bernoulli_bytes = 8;
const attempt_bytes_max = gaussian_bytes + bernoulli_bytes;
/// Bytes of an attempt decided on its first Bernoulli byte (all but 1 in 256).
const attempt_stride = gaussian_bytes + 1;
/// Attempts evaluated together, each where it starts if the ones before take one stride each.
const attempts_per_round = 2;
const window_bytes = (attempts_per_round - 1) * attempt_stride + attempt_bytes_max;

comptime {
    std.debug.assert(window_bytes <= Prng.reserve_max);
}

const Attempt = struct { accepted: bool, z: i32, length: usize };

/// The top limbs of the table's rows that have one, and a zero lane, in vectors of 4: the top
/// limb of the drawn value decides every row unless it equals one of these (it is then also zero
/// for the rest).
const Quad = @Vector(4, u32);
const top_quads = 3;
const gauss0_top: [top_quads]Quad = blk: {
    var lanes = [_]u32{0} ** (4 * top_quads);
    var count = 0;
    for (gauss0) |row| {
        if (row[0] == 0) continue;
        lanes[count] = row[0];
        count += 1;
    }
    std.debug.assert(count < lanes.len);
    var quads: [top_quads]Quad = undefined;
    for (&quads, 0..) |*quad, index| quad.* = lanes[4 * index ..][0..4].*;
    break :blk quads;
};

const Gaussian0 = struct { z0: i32, bit: i32 };

/// Half-Gaussian sample z0 >= 0 and a uniform bit.
inline fn gaussian0(bytes: *const [gaussian_bytes]u8) Gaussian0 {
    const low = std.mem.readInt(u64, bytes[0..8], .little);
    const high = std.mem.readInt(u16, bytes[8..10], .little);
    const bit: i32 = @intCast(low & 1);
    const v2: u32 = @as(u32, @truncate(low >> 49)) | (@as(u32, high) << 15);
    const top: Quad = @splat(v2);
    // Both below 2^31: the difference is zero on a tie and has its top bit set when v2 is below.
    const d0 = top -% gauss0_top[0];
    const d1 = top -% gauss0_top[1];
    const d2 = top -% gauss0_top[2];
    if (@reduce(.Min, @min(d0, @min(d1, d2))) == 0) return gaussian0Exact(low, high);
    const below = (d0 >> @splat(31)) + (d1 >> @splat(31)) + (d2 >> @splat(31));
    return .{ .z0 = @intCast(@reduce(.Add, below)), .bit = bit };
}

/// gaussian0 on all three limbs of every row: 1 in about 2^27.
noinline fn gaussian0Exact(low: u64, high: u16) Gaussian0 {
    @branchHint(.unlikely);
    const bit: i32 = @intCast(low & 1);
    const v0: u32 = (@as(u32, @truncate(low)) >> 1) & 0x00FFFFFF;
    const v1: u32 = @as(u32, @truncate(low >> 25)) & 0x00FFFFFF;
    const v2: u32 = @as(u32, @truncate(low >> 49)) | (@as(u32, high) << 15);
    var carry = (@as(Lanes, @splat(v0)) -% gauss0_low) >> @splat(31);
    carry = (@as(Lanes, @splat(v1)) -% gauss0_middle -% carry) >> @splat(31);
    carry = (@as(Lanes, @splat(v2)) -% gauss0_high -% carry) >> @splat(31);
    return .{ .z0 = @intCast(@reduce(.Add, carry)), .bit = bit };
}

/// x = s*log(2) + r with 0 <= r < log(2) for x >= 0; the Bernoulli threshold is scaled down by
/// 2^shift, shift = min(s, 63).
const Reduced = struct { r: f64, shift: u6 };

inline fn reduce(x: f64) Reduced {
    const y = x * inverse_log2;
    // Below 2^63 in magnitude, the integer part as a double is fromInt(trunc(y)) exactly, without
    // the trip through an integer register; beyond, or for NaN, the saturating conversion.
    if (!(@abs(y) < flr.two_pow_63)) return reduceSaturated(x);
    const r = x - @trunc(y) * log2;
    return .{ .r = r, .shift = shiftOf(flr.trunc(y)) };
}

noinline fn reduceSaturated(x: f64) Reduced {
    @branchHint(.unlikely);
    const s = flr.trunc(x * inverse_log2);
    const r = x - flr.fromInt(s) * log2;
    return .{ .r = r, .shift = shiftOf(s) };
}

/// min(s, 63) for s >= 0, from its low 32 bits.
inline fn shiftOf(s: i64) u6 {
    const sw: u32 = @truncate(@as(u64, @bitCast(s)));
    return @intCast((sw | ((63 -% sw) >> 16)) & 63);
}

/// Threshold for a Bernoulli bit of probability ccs*exp(-x), x >= 0: the bit is set when the
/// next 8 bytes, read big-endian, are below it.
inline fn bernoulliThreshold(reduced: Reduced, ccs: f64) u64 {
    return ((flr.expmP63(reduced.r, ccs) << 1) -% 1) >> reduced.shift;
}

/// A degree-5 polynomial in r within 5.36e-8 (2^-24.1) of exp(-r) on [0, log(2)): Remez, with the
/// bound taken on these rounded coefficients (tools/exp_fit.py).
const exp_coefficients = [_]f64{
    scaled(9007198773355236, -53),
    scaled(-9007148407453531, -53),
    scaled(9005456157384259, -54),
    scaled(-5982835266992542, -55),
    scaled(5751598796555994, -57),
    scaled(-6832606113421187, -60),
};
/// Half-width, in units of the threshold's top byte, of the interval known to hold the exact
/// threshold over 2^56. The estimate is within 2^-16 of the threshold's top-byte value: the
/// polynomial within 2^-24.1 of exp, scaled by at most 256, the reference's own polynomial
/// within 2^-50 of exp, and f64 rounding.
const top_byte_margin: f64 = 1.0 / 16384.0;

/// exp(-r) for 0 <= r < log(2), by Estrin's scheme, within 2^-24.1.
inline fn expNegative(r: f64) f64 {
    const c = exp_coefficients;
    const r2 = r * r;
    const r4 = r2 * r2;
    return (c[0] + c[1] * r) + r2 * (c[2] + c[3] * r) + r4 * (c[4] + c[5] * r);
}

/// The top byte of `bernoulliThreshold`, when an f64 estimate decides it: null when r is out
/// of range (or NaN) or the estimate is within `top_byte_margin` of a byte boundary.
inline fn thresholdTopByte(reduced: Reduced, ccs: f64) ?u64 {
    if (!(reduced.r >= 0 and reduced.r < log2)) return null;
    const scale: f64 = @bitCast(@as(u64, 1023 + 8 - @as(u64, reduced.shift)) << 52);
    // Scaling by a power of two is exact (no overflow or underflow here), so this is
    // (ccs * exp(-r)) * scale, with the product by the scale off the polynomial's path.
    const estimate = expNegative(reduced.r) * (ccs * scale);
    const low = @max(estimate - top_byte_margin, 0);
    const high = estimate + top_byte_margin;
    if (!(estimate >= 0 and high < 256)) return null;
    const top: u64 = @intFromFloat(low);
    if (top != @as(u64, @intFromFloat(high))) return null;
    return top;
}

/// One rejection attempt on the bytes at its offset. The Bernoulli bytes are compared from the
/// first and the attempt ends at the first that differs from the threshold, as a byte-wise read.
/// When the first drawn byte differs from the threshold's top byte, as estimated in f64, that
/// byte decides; otherwise the exact threshold does.
inline fn attempt(bytes: *const [attempt_bytes_max]u8, r: f64, dss: f64, ccs: f64) Attempt {
    const sample = gaussian0(bytes[0..gaussian_bytes]);
    const z = sample.bit + ((sample.bit << 1) - 1) * sample.z0;
    const d = flr.fromInt(z) - r;
    var x = (d * d) * dss;
    x -= flr.fromInt(sample.z0 * sample.z0) * inverse_two_sigma0_squared;
    const reduced = reduce(x);
    const drawn = std.mem.readInt(u64, bytes[gaussian_bytes..attempt_bytes_max], .big);
    const drawn_top = drawn >> 56;
    if (thresholdTopByte(reduced, ccs)) |top| {
        if (drawn_top != top) return .{ .accepted = drawn_top < top, .z = z, .length = gaussian_bytes + 1 };
    }
    return exactAttempt(reduced, ccs, drawn, z);
}

/// The attempt decided by the exact threshold: 1 in about 128.
noinline fn exactAttempt(reduced: Reduced, ccs: f64, drawn: u64, z: i32) Attempt {
    @branchHint(.unlikely);
    const threshold = bernoulliThreshold(reduced, ccs);
    const equal_bytes: usize = @clz(drawn ^ threshold) >> 3;
    return .{
        .accepted = drawn < threshold,
        .z = z,
        .length = gaussian_bytes + @min(equal_bytes + 1, bernoulli_bytes),
    };
}

pub const Sampler = struct {
    prng: Prng,
    logn: u32,
    /// Set when `next` ran out of rejection rounds: the sampled vector is then worthless.
    exhausted: bool,

    pub fn init(logn: u32, seed: []const u8) Sampler {
        std.debug.assert(logn >= 1);
        std.debug.assert(logn <= 10);
        return .{ .prng = Prng.init(seed), .logn = logn, .exhausted = false };
    }

    pub fn nextBytes(self: *Sampler, out: []u8) void {
        self.prng.nextBytes(out);
    }

    /// Integer sample from a discrete Gaussian of centre mu and inverse deviation isigma.
    pub fn next(self: *Sampler, mu: f64, isigma: f64) i32 {
        const s = flr.floor(mu);
        // fromInt(floor(mu)) is @floor(mu) below 2^63 in magnitude.
        const r = if (@abs(mu) < flr.two_pow_63) mu - @floor(mu) else mu - flr.fromInt(s);
        const dss = (isigma * isigma) * 0.5;
        const ccs = isigma * sigma_min[self.logn];
        var round: u32 = 0;
        while (round < rejections_max and !self.exhausted) {
            self.prng.reserve(window_bytes);
            const window = self.prng.peek(window_bytes);
            var results: [attempts_per_round]Attempt = undefined;
            inline for (&results, 0..) |*result, index| {
                result.* = attempt(window[index * attempt_stride ..][0..attempt_bytes_max], r, dss, ccs);
            }
            var whole = round + attempts_per_round <= rejections_max;
            inline for (results) |result| whole = whole and result.length == attempt_stride;
            if (whole) {
                inline for (results) |result| {
                    self.prng.skip(attempt_stride);
                    if (result.accepted) return @as(i32, @truncate(s)) +% result.z;
                }
                round += attempts_per_round;
                continue;
            }
            const first = results[0];
            self.prng.skip(first.length);
            if (first.accepted) return @as(i32, @truncate(s)) +% first.z;
            round += 1;
        }
        self.exhausted = true;
        return 0;
    }

    /// Fast Fourier sampling of (t0, t1) against the Gram matrix [[g00, g01], [adj(g01), g11]].
    /// The result overwrites (t0, t1); the Gram matrix is clobbered; tmp holds 4 polynomials.
    pub fn fastFourierSample(self: *Sampler, t0: []f64, t1: []f64, g00: []f64, g01: []f64, g11: []f64, tmp: []f64) void {
        const n = @as(usize, 1) << @intCast(self.logn);
        std.debug.assert(tmp.len >= 4 * n);
        switch (self.logn) {
            inline 1...10 => |logn| self.sampleLevel(logn, t0, t1, g00, g01, g11, g11, tmp),
            else => unreachable,
        }
    }

    /// The level of the tree of degree 2^logn, for the Gram matrix [[g00, g01], [adj(g01), g11]],
    /// g11 possibly g00 itself; d11 is free space for its LDL, and g00 and g01 are overwritten.
    fn sampleLevel(self: *Sampler, comptime logn: u32, t0: []f64, t1: []f64, g00: []f64, g01: []f64, g11: []const f64, d11: []f64, tmp: []f64) void {
        if (logn == 1) {
            self.sampleLeaf(t0, t1, g00, g01, g11);
        } else {
            self.sampleSplit(logn, t0, t1, g00, g01, g11, d11, tmp);
        }
    }

    fn sampleSplit(self: *Sampler, comptime logn: u32, t0: []f64, t1: []f64, g00: []f64, g01: []f64, g11: []const f64, d11: []f64, tmp: []f64) void {
        const n = @as(usize, 1) << @intCast(logn);
        const hn = n >> 1;

        fft.ldl(logn, g00, g01, g11, tmp[0..n], d11);
        fft.splitSelfAdjointInPlace(logn, g00);
        fft.splitSelfAdjointInPlace(logn, d11);
        // g01 is free from here: the space of the children's LDL. Each child's Gram matrix has
        // f0 of the split on its diagonal, twice, and f1 off it.

        const l10 = tmp[0..n];
        const z1 = tmp[2 * n .. 3 * n];
        {
            const w0 = tmp[n .. n + hn];
            const w1 = tmp[n + hn .. 2 * n];
            fft.split(logn, w0, w1, t1);
            self.sampleLevel(logn - 1, w0, w1, d11[0..hn], d11[hn..n], d11[0..hn], g01[hn..n], tmp[2 * n ..]);
            fft.merge(logn, z1, w0, w1);
        }
        addProductOfDifference(logn, t0, l10, t1, z1);

        const w0 = tmp[0..hn];
        const w1 = tmp[hn..n];
        fft.split(logn, w0, w1, t0);
        self.sampleLevel(logn - 1, w0, w1, g00[0..hn], g00[hn..n], g00[0..hn], g01[0..hn], tmp[n..]);
        fft.merge(logn, t0, w0, w1);
    }

    fn sampleLeaf(self: *Sampler, t0: []f64, t1: []f64, g00: []const f64, g01: []const f64, g11: []const f64) void {
        self.sampleLeafOf(t0, t1, leafOf(self.logn, g00, g01, g11));
    }

    fn sampleLeafOf(self: *Sampler, t0: []f64, t1: []f64, leaf: Leaf) void {
        const w0 = t1[0];
        const w1 = t1[1];
        const y0: f64 = @floatFromInt(self.next(w0, leaf.right_isigma));
        const y1: f64 = @floatFromInt(self.next(w1, leaf.right_isigma));

        const a_re = w0 - y0;
        const a_im = w1 - y1;
        const x0 = t0[0] + (a_re * leaf.l01_re - a_im * leaf.l01_im);
        const x1 = t0[1] + (a_re * leaf.l01_im + a_im * leaf.l01_re);
        t1[0] = y0;
        t1[1] = y1;

        t0[0] = @floatFromInt(self.next(x0, leaf.left_isigma));
        t0[1] = @floatFromInt(self.next(x1, leaf.left_isigma));
    }

    /// Fast Fourier sampling of (t0, t1) along a tree from `buildTree`: the operations, and so
    /// the doubles, of `fastFourierSample` on the Gram matrix the tree was built from, without its
    /// LDL decompositions. tmp holds 2 polynomials.
    pub fn fastFourierSampleTree(self: *Sampler, t0: []f64, t1: []f64, tree: []const f64, tmp: []f64) void {
        const n = @as(usize, 1) << @intCast(self.logn);
        std.debug.assert(tree.len >= treeSize(self.logn));
        std.debug.assert(tmp.len >= 2 * n);
        switch (self.logn) {
            inline 1...10 => |logn| self.sampleTreeLevel(logn, t0, t1, tree, tmp),
            else => unreachable,
        }
    }

    fn sampleTreeLevel(self: *Sampler, comptime logn: u32, t0: []f64, t1: []f64, tree: []const f64, tmp: []f64) void {
        if (logn == 1) {
            self.sampleLeafOf(t0, t1, Leaf.load(tree));
            return;
        }
        const n = @as(usize, 1) << @intCast(logn);
        const hn = n >> 1;
        const child_size = treeSize(logn - 1);
        const l10 = tree[0..n];
        const right = tree[n..][0..child_size];
        const left = tree[n + child_size ..][0..child_size];
        const w0 = tmp[0..hn];
        const w1 = tmp[hn..n];
        const z1 = tmp[n .. 2 * n];

        fft.split(logn, w0, w1, t1);
        self.sampleTreeLevel(logn - 1, w0, w1, right, tmp[n..]);
        fft.merge(logn, z1, w0, w1);
        addProductOfDifference(logn, t0, l10, t1, z1);

        fft.split(logn, w0, w1, t0);
        self.sampleTreeLevel(logn - 1, w0, w1, left, tmp[n..]);
        fft.merge(logn, t0, w0, w1);
    }
};

/// Doubles in the LDL tree of degree 2^logn: l10 at each inner node, a `Leaf` at each leaf.
pub fn treeSize(logn: u32) usize {
    std.debug.assert(logn >= 1 and logn <= 10);
    return @as(usize, logn + 1) << @intCast(logn);
}

/// The LDL tree that `fastFourierSample` computes for the Gram matrix [[g00, g01], [adj(g01), g11]]
/// of degree 2^logn, inner nodes before their right then left subtrees. The Gram matrix is
/// clobbered.
pub fn buildTree(logn: u32, tree: []f64, g00: []f64, g01: []f64, g11: []f64) void {
    std.debug.assert(tree.len >= treeSize(logn));
    switch (logn) {
        inline 1...10 => |degree_log| buildLevel(degree_log, logn, tree, g00, g01, g11, g11),
        else => unreachable,
    }
}

/// The memory of `sampleLevel`: g11 possibly g00 itself, d11 free space for its LDL.
fn buildLevel(comptime logn: u32, logn_top: u32, tree: []f64, g00: []f64, g01: []f64, g11: []const f64, d11: []f64) void {
    if (logn == 1) {
        leafOf(logn_top, g00, g01, g11).store(tree[0..Leaf.size]);
        return;
    }
    const n = @as(usize, 1) << @intCast(logn);
    const hn = n >> 1;
    const child_size = treeSize(logn - 1);
    fft.ldl(logn, g00, g01, g11, tree[0..n], d11);
    fft.splitSelfAdjointInPlace(logn, g00);
    fft.splitSelfAdjointInPlace(logn, d11);
    const right = tree[n..][0..child_size];
    const left = tree[n + child_size ..][0..child_size];
    buildLevel(logn - 1, logn_top, right, d11[0..hn], d11[hn..n], d11[0..hn], g01[hn..n]);
    buildLevel(logn - 1, logn_top, left, g00[0..hn], g00[hn..n], g00[0..hn], g01[0..hn]);
}

/// What a leaf of the tree samples with: l01 of its LDL and the inverse deviations of its two
/// halves.
const Leaf = struct {
    l01_re: f64,
    l01_im: f64,
    right_isigma: f64,
    left_isigma: f64,

    const size = 4;

    fn load(values: []const f64) Leaf {
        return .{ .l01_re = values[0], .l01_im = values[1], .right_isigma = values[2], .left_isigma = values[3] };
    }

    fn store(leaf: Leaf, values: []f64) void {
        values[0..size].* = .{ leaf.l01_re, leaf.l01_im, leaf.right_isigma, leaf.left_isigma };
    }
};

fn leafOf(logn_top: u32, g00: []const f64, g01: []const f64, g11: []const f64) Leaf {
    const g00_re = g00[0];
    const g01_re = g01[0];
    const g01_im = g01[1];
    const inverse_g00 = 1.0 / g00_re;
    const mu_re = g01_re * inverse_g00;
    const mu_im = g01_im * inverse_g00;
    const d11_re = g11[0] - (mu_re * g01_re + mu_im * g01_im);
    return .{
        .l01_re = mu_re,
        .l01_im = -mu_im,
        .right_isigma = @sqrt(d11_re) * inverse_sigma[logn_top],
        .left_isigma = @sqrt(g00_re) * inverse_sigma[logn_top],
    };
}

/// t0 += l10 * (t1 - z1) and then t1 = z1, in one pass: per element the operations, and so the
/// doubles, of fft.sub, fft.mul and fft.add on copies.
fn addProductOfDifference(logn: u32, t0: []f64, l10: []const f64, t1: []f64, z1: []const f64) void {
    const hn = @as(usize, 1) << @intCast(logn - 1);
    for (0..hn) |i| {
        const w_re = t1[i] - z1[i];
        const w_im = t1[i + hn] - z1[i + hn];
        const l_re = l10[i];
        const l_im = l10[i + hn];
        t0[i] += l_re * w_re - l_im * w_im;
        t0[i + hn] += l_im * w_re + l_re * w_im;
        t1[i] = z1[i];
        t1[i + hn] = z1[i + hn];
    }
}

/// The sampler as specified: one attempt at a time, the Bernoulli bytes read one by one.
const ReferenceSampler = struct {
    prng: Prng,
    logn: u32,

    fn next(self: *ReferenceSampler, mu: f64, isigma: f64) i32 {
        const s = flr.floor(mu);
        const r = mu - flr.fromInt(s);
        const dss = (isigma * isigma) * 0.5;
        const ccs = isigma * sigma_min[self.logn];
        while (true) {
            const low = self.prng.nextU64();
            const high = self.prng.nextU16();
            const bit: i32 = @intCast(low & 1);
            const v0: u32 = (@as(u32, @truncate(low)) >> 1) & 0x00FFFFFF;
            const v1: u32 = @as(u32, @truncate(low >> 25)) & 0x00FFFFFF;
            const v2: u32 = @as(u32, @truncate(low >> 49)) | (@as(u32, high) << 15);
            var z0: i32 = 0;
            for (gauss0) |limbs| {
                var carry = (v0 -% limbs[2]) >> 31;
                carry = (v1 -% limbs[1] -% carry) >> 31;
                carry = (v2 -% limbs[0] -% carry) >> 31;
                z0 += @intCast(carry);
            }
            const z = bit + ((bit << 1) - 1) * z0;
            const d = flr.fromInt(z) - r;
            var x = (d * d) * dss;
            x -= flr.fromInt(z0 * z0) * inverse_two_sigma0_squared;
            if (self.bernoulliExp(x, ccs)) return @as(i32, @truncate(s)) +% z;
        }
    }

    fn bernoulliExp(self: *ReferenceSampler, x: f64, ccs: f64) bool {
        const s = flr.trunc(x * inverse_log2);
        const r = x - flr.fromInt(s) * log2;
        const sw: u32 = @truncate(@as(u64, @bitCast(s)));
        const shift: u6 = @intCast((sw | ((63 -% sw) >> 16)) & 63);
        const z = ((flr.expmP63(r, ccs) << 1) -% 1) >> shift;
        var index: u6 = 0;
        while (index < 8) : (index += 1) {
            const w = self.prng.nextU8();
            const expected: u8 = @truncate(z >> (56 - (index << 3)));
            if (w != expected) return w < expected;
        }
        return false;
    }
};

test "the estimated top byte of the threshold is the exact one" {
    var random = std.Random.DefaultPrng.init(206);
    var decided: usize = 0;
    const count = 2_000_000;
    for (0..count) |index| {
        const x = if (index % 4 == 0) random.random().float(f64) * log2 else random.random().float(f64) * 48.0;
        const ccs = 0.5 + random.random().float(f64) * 0.5;
        const reduced = reduce(x);
        const exact = bernoulliThreshold(reduced, ccs) >> 56;
        if (thresholdTopByte(reduced, ccs)) |top| {
            try std.testing.expectEqual(exact, top);
            decided += 1;
        }
    }
    try std.testing.expect(decided > count - count / 1000);
    try std.testing.expect(thresholdTopByte(reduce(-0.25), 1.0) == null);
    try std.testing.expect(thresholdTopByte(reduce(std.math.nan(f64)), 1.0) == null);
}

test "samples and stream use match the one-attempt-at-a-time sampler" {
    var sampler = Sampler.init(9, "sampler");
    var reference: ReferenceSampler = .{ .prng = Prng.init("sampler"), .logn = 9 };
    for (0..200_000) |index| {
        const mu = @as(f64, @floatFromInt(@as(i64, @intCast(index % 97)) - 48)) * 0.731;
        const isigma = 0.55 + @as(f64, @floatFromInt(index % 13)) * 0.015;
        try std.testing.expectEqual(reference.next(mu, isigma), sampler.next(mu, isigma));
    }
    try std.testing.expectEqual(reference.prng.nextU64(), sampler.prng.nextU64());
}

test "gaussian0 on the top limb matches all three limbs, at every row boundary" {
    var stream = Prng.init("gaussian0");
    var bytes: [gaussian_bytes]u8 = undefined;
    for (0..20_000) |index| {
        stream.nextBytes(&bytes);
        const drawn = gaussian0(&bytes);
        const drawn_exact = gaussian0Exact(std.mem.readInt(u64, bytes[0..8], .little), std.mem.readInt(u16, bytes[8..10], .little));
        try std.testing.expectEqual(drawn_exact, drawn);
        // Every row's top limb, its neighbours and zero, under random lower limbs.
        const row = gauss0[index % gauss0.len][0];
        const tops = [_]u32{ row, row +% 1, row -% 1, 0 };
        for (tops) |value| {
            const top = value & 0x7FFFFFFF;
            var low = std.mem.readInt(u64, bytes[0..8], .little);
            low = (low & ((1 << 49) - 1)) | (@as(u64, top & 0x7FFF) << 49);
            std.mem.writeInt(u64, bytes[0..8], low, .little);
            std.mem.writeInt(u16, bytes[8..10], @intCast(top >> 15), .little);
            const fast = gaussian0(&bytes);
            const exact = gaussian0Exact(low, @intCast(top >> 15));
            try std.testing.expectEqual(exact.z0, fast.z0);
            try std.testing.expectEqual(exact.bit, fast.bit);
        }
    }
}

test "the exp polynomial is within its bound on [0, log(2))" {
    const steps = 100_000;
    for (0..steps) |index| {
        const r = log2 * @as(f64, @floatFromInt(index)) / steps;
        try std.testing.expect(@abs(expNegative(r) - @exp(-r)) < 5.4e-8);
    }
}
