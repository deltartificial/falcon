//! Norm walk: from an honest signature (s1, s2), step along the lattice by ±x^i·(g, -f), which keeps
//! s1 + s2·h = c mod q, until the norm crosses the bound. At every step verify must agree with the
//! acceptance rule computed here in plain integers: |s1| <= 840 and ||(s1, s2)||^2 <= bound.
//! Moves that would make s2 too long to encode are undone, so s2 stays near the encoding limit
//! while the norm climbs through s1.
const std = @import("std");
const falcon = @import("fn_dsa");
const report = @import("report.zig");
const case = @import("case.zig");

const params = falcon.params;
const codec = falcon.codec;
const n_max = params.n_max;
const q: i64 = params.q;
const body_offset = 1 + params.nonce_size;
const steps_max: usize = 16384;
/// floor(β²) per degree, written out here so that the oracle does not share the library's table.
const squared_norm_bound = [_]u64{
    0,       101498,  208714,   428865,   892039,   1852696,
    3842630, 7959734, 16468416, 34034726, 70265242,
};
/// Moves whose s2 no longer fits the signature are undone; this many in a row end the walk.
const skips_max: usize = 256;
/// The walk stops once the norm is this fraction (1/16) above the bound.
const overshoot_shift: u5 = 4;

const Pair = struct {
    s1: [n_max]i32,
    s2: [n_max]i16,
};

pub fn run(state: *const case.State) report.PropertyError!void {
    const logn = state.input.logn;
    const n = params.degree(logn);
    const signature = state.signature();
    const key = falcon.VerifyingKey.decode(state.verifyingKey()) catch return report.fail("verifying key", .{});
    var mu: [params.mu_size]u8 = undefined;
    computeMu(state.input, &key, &mu);
    var pair: Pair = undefined;
    try report.expect(codec.compressedDecode(signature[body_offset..], pair.s2[0..n]), "honest s2 does not decode", .{});
    computeS1(state, signature, &mu, &pair);
    const bound = squared_norm_bound[logn];
    const honest = squaredNorm(&pair, n);
    try report.expect(honest <= bound and smallS1(&pair, n), "honest signature at squared norm {d}, bound {d}", .{ honest, bound });
    const altered = state.buffers.scratch_signature[0..signature.len];
    @memcpy(altered, signature);
    var step: usize = 0;
    var skipped: usize = 0;
    while (step < steps_max and skipped < skips_max) : (step += 1) {
        const index = case.below(state.prng, n);
        const sign: i32 = if (state.prng.nextU8() & 1 == 0) 1 else -1;
        if (!move(state, &pair, index, sign)) {
            skipped += 1;
            continue;
        }
        if (!codec.compressedEncode(pair.s2[0..n], altered[body_offset..])) {
            const undone = move(state, &pair, index, -sign);
            std.debug.assert(undone);
            skipped += 1;
            continue;
        }
        skipped = 0;
        const norm = squaredNorm(&pair, n);
        const expected = norm <= bound and smallS1(&pair, n);
        const accepted = key.verifyMu(altered, &mu);
        try report.expect(accepted == expected, "verify {s} at squared norm {d}, bound {d}, step {d}", .{
            if (accepted) "accepted" else "rejected", norm, bound, step,
        });
        state.stats.walk_steps += 1;
        if (norm > bound) state.stats.walk_crossings += 1;
        if (norm > bound + (bound >> overshoot_shift)) break;
    }
}

fn computeMu(input: *const case.Input, key: *const falcon.VerifyingKey, mu: *[params.mu_size]u8) void {
    if (input.id().isExternalMu()) {
        @memcpy(mu, input.message());
    } else {
        falcon.hash.computeMu(&key.hashed_key, input.context(), input.id(), input.message(), mu);
    }
}

/// s1 = c - s2·h mod q, centred, by schoolbook negacyclic multiplication. The verifying key
/// carries h in NTT form.
fn computeS1(state: *const case.State, signature: []const u8, mu: *const [params.mu_size]u8, pair: *Pair) void {
    const logn = state.input.logn;
    const n = params.degree(logn);
    var h: [n_max]u16 = undefined;
    _ = codec.modqDecode(state.verifyingKey()[1..], h[0..n]).?;
    falcon.mq.externalToInternal(logn, h[0..n]);
    falcon.mq.fromNtt(logn, h[0..n]);
    falcon.mq.internalToExternal(logn, h[0..n]);
    var c: [n_max]u16 = undefined;
    falcon.hash.hashToPoint(signature[1..body_offset], mu, c[0..n]);
    for (0..n) |row| {
        var sum: i64 = c[row];
        for (0..n) |column| {
            const product = @as(i64, pair.s2[column]) * h[(row + n - column) % n];
            sum += if (column <= row) -product else product;
        }
        var centred = @mod(sum, q);
        if (centred > (q - 1) / 2) centred -= q;
        pair.s1[row] = @intCast(centred);
    }
}

/// (s1, s2) += sign·x^index·(g, -f); false when an s2 coefficient would leave the encodable range.
fn move(state: *const case.State, pair: *Pair, index: usize, sign: i32) bool {
    const n = params.degree(state.input.logn);
    const f = state.key.f[0..n];
    const g = state.key.g[0..n];
    for (0..n) |source| {
        const target = (source + index) % n;
        const wrapped: i32 = if (source + index >= n) -sign else sign;
        const s2 = @as(i32, pair.s2[target]) - wrapped * f[source];
        if (@abs(s2) > codec.coefficient_bound) return false;
    }
    for (0..n) |source| {
        const target = (source + index) % n;
        const wrapped: i32 = if (source + index >= n) -sign else sign;
        pair.s1[target] += wrapped * g[source];
        pair.s2[target] = @intCast(@as(i32, pair.s2[target]) - wrapped * f[source]);
    }
    return true;
}

fn squaredNorm(pair: *const Pair, n: usize) u64 {
    var sum: u64 = 0;
    for (pair.s1[0..n], pair.s2[0..n]) |a, b| {
        sum += @as(u64, @intCast(@as(i64, a) * a)) + @as(u64, @intCast(@as(i32, b) * b));
    }
    return sum;
}

fn smallS1(pair: *const Pair, n: usize) bool {
    for (pair.s1[0..n]) |value| {
        if (@abs(value) > codec.coefficient_bound) return false;
    }
    return true;
}
