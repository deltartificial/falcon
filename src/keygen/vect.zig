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
        var j0: usize = 0;
        for (0..m >> 1) |i| {
            const s = fxp.fftRoot(m + i);
            for (j0..j0 + ht) |j| {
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
            j0 += t;
        }
        t = ht;
    }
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
        var j0: usize = 0;
        for (0..m >> 1) |i| {
            const s = fxp.fftRoot(m + i).conj();
            for (j0..j0 + ht) |j| {
                const x = Fxc{ .re = re[j], .im = im[j] };
                const y = Fxc{ .re = re[j + ht], .im = im[j + ht] };
                const z1 = x.add(y).half();
                const z2 = s.mul(x.sub(y).half());
                re[j] = z1.re;
                im[j] = z1.im;
                re[j + ht] = z2.re;
                im[j + ht] = z2.im;
            }
            j0 += t;
        }
        ht = t;
    }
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

pub fn divSelfAdjointFft(logn: u32, a: []Fxr, b: []const Fxr) void {
    const hn = halfDegree(logn);
    for (0..hn) |i| {
        a[i] = a[i].div(b[i]);
        a[i + hn] = a[i + hn].div(b[i]);
    }
}

pub fn inverseNormFft(logn: u32, d: []Fxr, a: []const Fxr, b: []const Fxr, e: u32) void {
    const hn = halfDegree(logn);
    std.debug.assert(e < 31);
    const r = Fxr.fromInt(@as(i32, 1) << @intCast(e));
    for (0..hn) |i| {
        const z1 = a[i].sqr().add(a[i + hn].sqr());
        const z2 = b[i].sqr().add(b[i + hn].sqr());
        d[i] = r.div(z1.add(z2));
    }
}

pub fn inverseMul2eFft(logn: u32, a: []Fxr, e: u32) void {
    const hn = halfDegree(logn);
    for (0..hn) |i| {
        const re = a[i];
        const im = a[i + hn].neg();
        const z = a[i].sqr().add(a[i + hn].sqr());
        a[i] = re.mul2e(e).div(z);
        a[i + hn] = im.mul2e(e).div(z);
    }
}
