const std = @import("std");
const fxp = @import("fxp.zig");

const Fxr = fxp.Fxr;
const Fxc = fxp.Fxc;

inline fn halfDegree(logn: u32) usize {
    std.debug.assert(logn >= 1);
    return @as(usize, 1) << @intCast(logn - 1);
}

pub fn fft(logn: u32, f: []Fxr) void {
    const hn = halfDegree(logn);
    std.debug.assert(f.len >= 2 * hn);
    const re = f[0..hn];
    const im = f[hn .. 2 * hn];
    var t = hn;
    var m: usize = 2;
    while (m <= hn) : (m <<= 1) {
        const ht = t >> 1;
        switch (ht) {
            // The last stages, whose groups of butterflies are too short for a loop each.
            inline 1, 2 => |width| for (0..m >> 1) |i| {
                inline for (0..width) |offset| forwardButterfly(re, im, i * 2 * width + offset, width, fxp.fftRoot(m + i));
            },
            else => for (0..m >> 1) |i| {
                const s = fxp.fftRoot(m + i);
                for (i * t..i * t + ht) |j| forwardButterfly(re, im, j, ht, s);
            },
        }
        t = ht;
    }
}

inline fn forwardButterfly(re: []Fxr, im: []Fxr, j: usize, ht: usize, s: Fxc) void {
    const x = Fxc{ .re = re[j], .im = im[j] };
    const y = Fxc{ .re = re[j + ht], .im = im[j + ht] };
    const z = s.mul(y);
    const w1 = x.add(z);
    const w2 = x.sub(z);
    re[j] = w1.re;
    im[j] = w1.im;
    re[j + ht] = w2.re;
    im[j + ht] = w2.im;
}

pub fn inverseFft(logn: u32, f: []Fxr) void {
    const hn = halfDegree(logn);
    std.debug.assert(f.len >= 2 * hn);
    const re = f[0..hn];
    const im = f[hn .. 2 * hn];
    var ht: usize = 1;
    var m = hn;
    while (m >= 2) : (m >>= 1) {
        const t = ht << 1;
        switch (ht) {
            inline 1, 2 => |width| for (0..m >> 1) |i| {
                inline for (0..width) |offset| inverseButterfly(re, im, i * 2 * width + offset, width, fxp.fftRoot(m + i).conj());
            },
            else => for (0..m >> 1) |i| {
                const s = fxp.fftRoot(m + i).conj();
                for (i * t..i * t + ht) |j| inverseButterfly(re, im, j, ht, s);
            },
        }
        ht = t;
    }
}

inline fn inverseButterfly(re: []Fxr, im: []Fxr, j: usize, ht: usize, s: Fxc) void {
    const x = Fxc{ .re = re[j], .im = im[j] };
    const y = Fxc{ .re = re[j + ht], .im = im[j + ht] };
    const z1 = x.add(y).half();
    const z2 = s.mul(x.sub(y).half());
    re[j] = z1.re;
    im[j] = z1.im;
    re[j + ht] = z2.re;
    im[j + ht] = z2.im;
}

pub fn fromSmall(logn: u32, d: []Fxr, f: []const i8) void {
    const n = @as(usize, 1) << @intCast(logn);
    for (d[0..n], f[0..n]) |*y, x| y.* = Fxr.fromInt(x);
}

pub fn mulRealConst(logn: u32, a: []Fxr, c: Fxr) void {
    const n = @as(usize, 1) << @intCast(logn);
    for (a[0..n]) |*x| x.* = x.mul(c);
}

pub fn mulFft(logn: u32, a: []Fxr, b: []const Fxr) void {
    const hn = halfDegree(logn);
    for (0..hn) |i| {
        const x = Fxc{ .re = a[i], .im = a[i + hn] };
        const y = Fxc{ .re = b[i], .im = b[i + hn] };
        const z = x.mul(y);
        a[i] = z.re;
        a[i + hn] = z.im;
    }
}

pub fn adjointFft(logn: u32, a: []Fxr) void {
    const hn = halfDegree(logn);
    for (a[hn .. 2 * hn]) |*x| x.* = x.neg();
}

pub fn mulSelfAdjointFft(logn: u32, a: []Fxr, b: []const Fxr) void {
    const hn = halfDegree(logn);
    for (0..hn) |i| {
        a[i] = a[i].mul(b[i]);
        a[i + hn] = a[i + hn].mul(b[i]);
    }
}

fn loadBits(values: []const Fxr) fxp.Words {
    var words: fxp.Words = undefined;
    inline for (0..fxp.division_lanes) |lane| words[lane] = values[lane].bits;
    return words;
}

fn storeBits(values: []Fxr, words: fxp.Words) void {
    inline for (0..fxp.division_lanes) |lane| values[lane] = .{ .bits = words[lane] };
}

pub fn divSelfAdjointFft(logn: u32, a: []Fxr, b: []const Fxr) void {
    const hn = halfDegree(logn);
    var start: usize = 0;
    while (start + fxp.division_lanes <= hn) : (start += fxp.division_lanes) {
        const divisor = loadBits(b[start..]);
        storeBits(a[start..], fxp.divideLanes(loadBits(a[start..]), divisor));
        storeBits(a[start + hn ..], fxp.divideLanes(loadBits(a[start + hn ..]), divisor));
    }
    for (start..hn) |i| {
        a[i] = a[i].div(b[i]);
        a[i + hn] = a[i + hn].div(b[i]);
    }
}

pub fn inverseNormFft(logn: u32, d: []Fxr, a: []const Fxr, b: []const Fxr, e: u32) void {
    const hn = halfDegree(logn);
    std.debug.assert(e < 31);
    const r = Fxr.fromInt(@as(i32, 1) << @intCast(e));
    var start: usize = 0;
    while (start + fxp.division_lanes <= hn) : (start += fxp.division_lanes) {
        var norms: [fxp.division_lanes]Fxr = undefined;
        for (&norms, start..) |*norm, i| {
            const z1 = a[i].sqr().add(a[i + hn].sqr());
            const z2 = b[i].sqr().add(b[i + hn].sqr());
            norm.* = z1.add(z2);
        }
        storeBits(d[start..], fxp.divideLanes(@splat(r.bits), loadBits(&norms)));
    }
    for (start..hn) |i| {
        const z1 = a[i].sqr().add(a[i + hn].sqr());
        const z2 = b[i].sqr().add(b[i + hn].sqr());
        d[i] = r.div(z1.add(z2));
    }
}

pub fn inverseMul2eFft(logn: u32, a: []Fxr, e: u32) void {
    const hn = halfDegree(logn);
    var start: usize = 0;
    while (start + fxp.division_lanes <= hn) : (start += fxp.division_lanes) {
        var norms: [fxp.division_lanes]Fxr = undefined;
        var real: [fxp.division_lanes]Fxr = undefined;
        var imaginary: [fxp.division_lanes]Fxr = undefined;
        for (&norms, &real, &imaginary, start..) |*norm, *re, *im, i| {
            norm.* = a[i].sqr().add(a[i + hn].sqr());
            re.* = a[i].mul2e(e);
            im.* = a[i + hn].neg().mul2e(e);
        }
        const divisor = loadBits(&norms);
        storeBits(a[start..], fxp.divideLanes(loadBits(&real), divisor));
        storeBits(a[start + hn ..], fxp.divideLanes(loadBits(&imaginary), divisor));
    }
    for (start..hn) |i| {
        const re = a[i];
        const im = a[i + hn].neg();
        const z = a[i].sqr().add(a[i + hn].sqr());
        a[i] = re.mul2e(e).div(z);
        a[i + hn] = im.mul2e(e).div(z);
    }
}
