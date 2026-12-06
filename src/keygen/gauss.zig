const std = @import("std");
const Prng = @import("../prng.zig").Prng;

const distribution_512 = [_]u16{
    29543, 23286, 17574, 12669, 8706, 5692, 3535, 2083, 1164,
    615,   308,   146,   65,    28,   11,   4,    1,
};

const distribution_1024 = [_]u16{
    28207, 19623, 12472, 7198, 3753, 1761,
    742,   280,   94,    28,   8,    2,
};

const coefficient_limit = 127;

comptime {
    // A sample is at most the table length in absolute value.
    std.debug.assert(distribution_512.len <= coefficient_limit and distribution_1024.len <= coefficient_limit);
}

fn sampleOne(rng: *Prng, table: []const u16) u32 {
    const u: u32 = rng.nextU16();
    const v = u >> 1;
    var a: u32 = 0;
    for (table) |entry| a -%= (v -% entry) & 0xFFFF0000;
    return a -% ((a << 1) & (0 -% (u & 1)));
}

/// Samples drawn together from consecutive 16-bit words of the stream.
const sample_lanes = 8;
const SampleLanes = @Vector(sample_lanes, u32);

/// sampleOne on the next `sample_lanes` 16-bit words, left unread.
fn peekSamples(rng: *Prng, table: []const u16) SampleLanes {
    rng.reserve(2 * sample_lanes);
    const words: @Vector(sample_lanes, u16) = @bitCast(rng.peek(2 * sample_lanes).*);
    const u: SampleLanes = std.mem.littleToNative(@Vector(sample_lanes, u16), words);
    const v = u >> @splat(1);
    const high: SampleLanes = @splat(0xFFFF0000);
    var a: SampleLanes = @splat(0);
    for (table) |entry| a -%= (v -% @as(SampleLanes, @splat(entry))) & high;
    const odd = @as(SampleLanes, @splat(0)) -% (u & @as(SampleLanes, @splat(1)));
    return a -% ((a << @splat(1)) & odd);
}

pub fn sampleF(logn: u32, rng: *Prng, f: []i8) void {
    std.debug.assert(logn >= 1 and logn <= 10);
    const n = @as(usize, 1) << @intCast(logn);
    std.debug.assert(f.len == n);
    const table: []const u16 = if (logn == 10) &distribution_1024 else &distribution_512;
    const repeat: usize = if (logn == 10) 1 else @as(usize, 1) << @intCast(9 - logn);
    var parity: u32 = 0;
    var i: usize = 0;
    // Every sample is within the limit, so only the last coefficient can be rejected: whole
    // blocks before it are kept as drawn.
    while (repeat == 1 and i + sample_lanes < n) {
        const samples = peekSamples(rng, table);
        const values: @Vector(sample_lanes, i32) = @as(@Vector(sample_lanes, i32), @bitCast(samples)) >> @splat(16);
        f[i..][0..sample_lanes].* = @as(@Vector(sample_lanes, i8), @intCast(values));
        parity ^= @reduce(.Xor, @as(SampleLanes, @bitCast(values)));
        rng.skip(2 * sample_lanes);
        i += sample_lanes;
    }
    // One word per attempt: samples drawn in lanes, then accepted in stream order.
    while (repeat == 1 and i < n) {
        const samples = peekSamples(rng, table);
        var used: usize = 0;
        for (0..sample_lanes) |lane| {
            if (i == n) break;
            used += 1;
            const value = @as(i32, @bitCast(samples[lane])) >> 16;
            if (value < -coefficient_limit or value > coefficient_limit) continue;
            const bits: u32 = @bitCast(value);
            if (i == n - 1) {
                if ((parity ^ bits) & 1 != 1) continue;
            } else {
                parity ^= bits;
            }
            f[i] = @intCast(value);
            i += 1;
        }
        rng.skip(2 * used);
    }
    while (i < n) {
        var aa: u32 = 0;
        for (0..repeat) |_| aa +%= sampleOne(rng, table);
        const value = @as(i32, @bitCast(aa)) >> 16;
        if (value < -coefficient_limit or value > coefficient_limit) continue;
        const bits: u32 = @bitCast(value);
        if (i == n - 1) {
            if ((parity ^ bits) & 1 != 1) continue;
        } else {
            parity ^= bits;
        }
        f[i] = @intCast(value);
        i += 1;
    }
}
