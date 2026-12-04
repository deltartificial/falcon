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

    /// Half-Gaussian sample z0 >= 0 and a uniform bit.
    fn gaussian0(self: *Sampler) struct { z0: i32, bit: i32 } {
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
        return .{ .z0 = z0, .bit = bit };
    }

    /// Bernoulli bit with probability ccs*exp(-x), for x >= 0.
    fn bernoulliExp(self: *Sampler, x: f64, ccs: f64) bool {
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

    /// Integer sample from a discrete Gaussian of centre mu and inverse deviation isigma.
    pub fn next(self: *Sampler, mu: f64, isigma: f64) i32 {
        const s = flr.floor(mu);
        const r = mu - flr.fromInt(s);
        const dss = (isigma * isigma) * 0.5;
        const ccs = isigma * sigma_min[self.logn];
        var round: u32 = 0;
        while (round < rejections_max and !self.exhausted) : (round += 1) {
            const sample = self.gaussian0();
            const z = sample.bit + ((sample.bit << 1) - 1) * sample.z0;
            const d = flr.fromInt(z) - r;
            var x = (d * d) * dss;
            x -= flr.fromInt(sample.z0 * sample.z0) * inverse_two_sigma0_squared;
            if (self.bernoulliExp(x, ccs)) return @as(i32, @truncate(s)) +% z;
        }
        self.exhausted = true;
        return 0;
    }

    /// Fast Fourier sampling of (t0, t1) against the Gram matrix [[g00, g01], [adj(g01), g11]].
    /// The result overwrites (t0, t1); the Gram matrix is clobbered; tmp holds 4 polynomials.
    pub fn fastFourierSample(self: *Sampler, t0: []f64, t1: []f64, g00: []f64, g01: []f64, g11: []f64, tmp: []f64) void {
        const n = @as(usize, 1) << @intCast(self.logn);
        std.debug.assert(tmp.len >= 4 * n);
        self.sampleLevel(self.logn, t0, t1, g00, g01, g11, tmp);
    }

    fn sampleLevel(self: *Sampler, logn: u32, t0: []f64, t1: []f64, g00: []f64, g01: []f64, g11: []f64, tmp: []f64) void {
        if (logn == 1) return self.sampleLeaf(t0, t1, g00, g01, g11);
        const n = @as(usize, 1) << @intCast(logn);
        const hn = n >> 1;

        fft.ldl(logn, g00, g01, g11);
        splitSelfAdjointInPlace(logn, g00, tmp);
        splitSelfAdjointInPlace(logn, g11, tmp);
        @memcpy(tmp[0..n], g01[0..n]);
        @memcpy(g01[0..hn], g00[0..hn]);
        @memcpy(g01[hn..n], g11[0..hn]);

        const l10 = tmp[0..n];
        const z1 = tmp[2 * n .. 3 * n];
        {
            const w0 = tmp[n .. n + hn];
            const w1 = tmp[n + hn .. 2 * n];
            fft.split(logn, w0, w1, t1);
            self.sampleLevel(logn - 1, w0, w1, g11[0..hn], g11[hn..n], g01[hn..n], tmp[2 * n ..]);
            fft.merge(logn, z1, w0, w1);
        }
        const w = tmp[n .. 2 * n];
        @memcpy(w, t1[0..n]);
        fft.sub(logn, w, z1);
        @memcpy(t1[0..n], z1);
        fft.mul(logn, l10, w);
        fft.add(logn, t0, l10);

        const w0 = tmp[0..hn];
        const w1 = tmp[hn..n];
        fft.split(logn, w0, w1, t0);
        self.sampleLevel(logn - 1, w0, w1, g00[0..hn], g00[hn..n], g01[0..hn], tmp[n..]);
        fft.merge(logn, t0, w0, w1);
    }

    fn sampleLeaf(self: *Sampler, t0: []f64, t1: []f64, g00: []const f64, g01: []const f64, g11: []const f64) void {
        const g00_re = g00[0];
        const g01_re = g01[0];
        const g01_im = g01[1];
        const inverse_g00 = 1.0 / g00_re;
        const mu_re = g01_re * inverse_g00;
        const mu_im = g01_im * inverse_g00;
        const d11_re = g11[0] - (mu_re * g01_re + mu_im * g01_im);
        const l01_re = mu_re;
        const l01_im = -mu_im;

        const w0 = t1[0];
        const w1 = t1[1];
        const right_leaf = @sqrt(d11_re) * inverse_sigma[self.logn];
        const y0: f64 = @floatFromInt(self.next(w0, right_leaf));
        const y1: f64 = @floatFromInt(self.next(w1, right_leaf));

        const a_re = w0 - y0;
        const a_im = w1 - y1;
        const x0 = t0[0] + (a_re * l01_re - a_im * l01_im);
        const x1 = t0[1] + (a_re * l01_im + a_im * l01_re);
        t1[0] = y0;
        t1[1] = y1;

        const left_leaf = @sqrt(g00_re) * inverse_sigma[self.logn];
        t0[0] = @floatFromInt(self.next(x0, left_leaf));
        t0[1] = @floatFromInt(self.next(x1, left_leaf));
    }
};

fn splitSelfAdjointInPlace(logn: u32, g: []f64, tmp: []f64) void {
    const n = @as(usize, 1) << @intCast(logn);
    const hn = n >> 1;
    fft.splitSelfAdjoint(logn, tmp[0..hn], tmp[hn..n], g);
    @memcpy(g[0..n], tmp[0..n]);
}
