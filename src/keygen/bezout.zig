//! Bezout coefficients of two odd integers of 31-bit words (zint31), computed on 62-bit limbs
//! with 62 steps of the binary GCD per pass (Pornin, "Optimized Binary GCD for Modular
//! Inversion", 2020): half the passes over half the limbs of the 31-bit version. The result,
//! 0 <= u < y and 0 <= v < x with x*u - y*v = 1, is unique, so it is the 31-bit version's.
const std = @import("std");

const word_bits = 31;
const word_mask: u32 = (1 << word_bits) - 1;
const limb_bits = 62;
const limb_mask: u64 = (1 << limb_bits) - 1;
/// Steps of the binary GCD per pass over the limbs.
const steps = limb_bits;
/// Longest operand, in 31-bit words: the resultants of Falcon-1024.
pub const words_max = 207;
const limbs_max = (words_max + 1) / 2;

const Factors = struct { xa: i64, xb: i64, ya: i64, yb: i64 };

fn limbCount(words: usize) usize {
    return (words + 1) / 2;
}

fn toLimbs(limbs: []u64, words: []const u32) void {
    std.debug.assert(limbs.len == limbCount(words.len));
    for (limbs, 0..) |*limb, index| {
        const low: u64 = words[2 * index];
        const high: u64 = if (2 * index + 1 < words.len) words[2 * index + 1] else 0;
        limb.* = low | (high << word_bits);
    }
}

fn toWords(words: []u32, limbs: []const u64) void {
    std.debug.assert(limbs.len == limbCount(words.len));
    for (words, 0..) |*word, index| {
        word.* = @as(u32, @truncate(limbs[index / 2] >> @intCast(word_bits * (index % 2)))) & word_mask;
    }
}

/// -1/m mod 2^62 for odd m.
fn negInverse(m: u64) u64 {
    std.debug.assert(m & 1 == 1);
    var y = 2 -% m;
    for (0..5) |_| y *%= 2 -% m *% y;
    return (0 -% y) & limb_mask;
}

inline fn signMask(x: i64) u64 {
    return @bitCast(x >> 63);
}

/// Two's complement negation of the limbs of a and of b when their masks are all ones, as two
/// independent chains.
fn negate(a: []u64, b: []u64, negative_a: u64, negative_b: u64) void {
    var carry_a = negative_a & 1;
    var carry_b = negative_b & 1;
    for (a, b) |*aw, *bw| {
        const za = (aw.* ^ (negative_a & limb_mask)) + carry_a;
        const zb = (bw.* ^ (negative_b & limb_mask)) + carry_b;
        aw.* = za & limb_mask;
        bw.* = zb & limb_mask;
        carry_a = za >> limb_bits;
        carry_b = zb >> limb_bits;
    }
}

/// (a*xa + b*xb) / 2^62 and (a*ya + b*yb) / 2^62, both exact, into a and b; negative results are
/// negated. Returns the masks of the negated ones.
fn linearDivide(a: []u64, b: []u64, f: Factors) [2]u64 {
    std.debug.assert(a.len == b.len);
    var carry_a: i128 = 0;
    var carry_b: i128 = 0;
    for (a, b, 0..) |aw, bw, index| {
        const sa: i128 = @as(i64, @bitCast(aw));
        const sb: i128 = @as(i64, @bitCast(bw));
        const za = settled(sa * f.xa + sb * f.xb) + carry_a;
        const zb = settled(sa * f.ya + sb * f.yb) + carry_b;
        if (index > 0) {
            a[index - 1] = @as(u64, @truncate(@as(u128, @bitCast(za)))) & limb_mask;
            b[index - 1] = @as(u64, @truncate(@as(u128, @bitCast(zb)))) & limb_mask;
        }
        carry_a = za >> limb_bits;
        carry_b = zb >> limb_bits;
    }
    const top_a: i64 = @intCast(carry_a);
    const top_b: i64 = @intCast(carry_b);
    a[a.len - 1] = @as(u64, @bitCast(top_a)) & limb_mask;
    b[b.len - 1] = @as(u64, @bitCast(top_b)) & limb_mask;
    const negative_a = signMask(top_a);
    const negative_b = signMask(top_b);
    negate(a, b, negative_a, negative_b);
    return .{ negative_a, negative_b };
}

/// Bring values of (-m, 2m), whose top limbs hold the full signed high parts, back into [0, m):
/// a and b together, two independent chains of borrows and carries.
/// borrow_a and borrow_b are those of a - m and b - m below the top limb.
fn finishModular(a: []u64, b: []u64, m: []const u64, borrow_a: u64, borrow_b: u64) void {
    const top = a.len - 1;
    const negative_a = signMask(@bitCast(a[top]));
    const negative_b = signMask(@bitCast(b[top]));
    const subtract_a = ~negative_a & (0 -% @as(u64, @intFromBool(a[top] >= m[top] + borrow_a)));
    const subtract_b = ~negative_b & (0 -% @as(u64, @intFromBool(b[top] >= m[top] + borrow_b)));
    var carry_a: i64 = 0;
    var carry_b: i64 = 0;
    for (a[0..top], b[0..top], m[0..top]) |*aw, *bw, mw| {
        const delta_a: i64 = @as(i64, @bitCast(mw & negative_a)) - @as(i64, @bitCast(mw & subtract_a));
        const delta_b: i64 = @as(i64, @bitCast(mw & negative_b)) - @as(i64, @bitCast(mw & subtract_b));
        const za = @as(i64, @bitCast(aw.*)) + delta_a + carry_a;
        const zb = @as(i64, @bitCast(bw.*)) + delta_b + carry_b;
        aw.* = @as(u64, @bitCast(za)) & limb_mask;
        bw.* = @as(u64, @bitCast(zb)) & limb_mask;
        carry_a = za >> limb_bits;
        carry_b = zb >> limb_bits;
    }
    a[top] = a[top] +% ((m[top] & negative_a) -% (m[top] & subtract_a)) +% @as(u64, @bitCast(carry_a));
    b[top] = b[top] +% ((m[top] & negative_b) -% (m[top] & subtract_b)) +% @as(u64, @bitCast(carry_b));
}

/// (a*xa + b*xb) / 2^62 and (a*ya + b*yb) / 2^62 modulo m, into a and b, for a, b in [0, m).
fn linearModular(a: []u64, b: []u64, m: []const u64, m_inverse: u64, f: Factors) void {
    std.debug.assert(a.len == b.len and m.len == a.len);
    const xa: u64 = @bitCast(f.xa);
    const xb: u64 = @bitCast(f.xb);
    const ya: u64 = @bitCast(f.ya);
    const yb: u64 = @bitCast(f.yb);
    const fa: u64 = ((a[0] *% xa +% b[0] *% xb) *% m_inverse) & limb_mask;
    const fb: u64 = ((a[0] *% ya +% b[0] *% yb) *% m_inverse) & limb_mask;
    var carry_a: i128 = 0;
    var carry_b: i128 = 0;
    // The borrows of a - m and b - m below the top limb, as the limbs come out.
    var borrow_a: u64 = 0;
    var borrow_b: u64 = 0;
    for (0..a.len) |index| {
        // Limbs below 2^62, as i64: the products are the signed 64 x 64 -> 128-bit ones.
        const aw: i128 = @as(i64, @bitCast(a[index]));
        const bw: i128 = @as(i64, @bitCast(b[index]));
        const mw: i128 = @as(i64, @bitCast(m[index]));
        const za = settled(aw * f.xa + bw * f.xb + mw * @as(i64, @bitCast(fa))) + carry_a;
        const zb = settled(aw * f.ya + bw * f.yb + mw * @as(i64, @bitCast(fb))) + carry_b;
        if (index > 0) {
            const low_a = @as(u64, @truncate(@as(u128, @bitCast(za)))) & limb_mask;
            const low_b = @as(u64, @truncate(@as(u128, @bitCast(zb)))) & limb_mask;
            a[index - 1] = low_a;
            b[index - 1] = low_b;
            borrow_a = (low_a -% m[index - 1] -% borrow_a) >> 63;
            borrow_b = (low_b -% m[index - 1] -% borrow_b) >> 63;
        }
        carry_a = za >> limb_bits;
        carry_b = zb >> limb_bits;
    }
    a[a.len - 1] = @truncate(@as(u128, @bitCast(carry_a)));
    b[b.len - 1] = @truncate(@as(u128, @bitCast(carry_b)));
    finishModular(a, b, m, borrow_a, borrow_b);
}

/// x, as computed: LLVM would otherwise add the carry to the first product, which puts every
/// 128-bit addition of the sum between one limb's carry and the next.
inline fn settled(x: i128) i128 {
    if (comptime @import("builtin").cpu.arch != .aarch64) return x;
    const bits: u128 = @bitCast(x);
    const low = asm (""
        : [r] "=r" (-> u64),
        : [x] "0" (@as(u64, @truncate(bits))),
    );
    const high = asm (""
        : [r] "=r" (-> u64),
        : [x] "0" (@as(u64, @truncate(bits >> 64))),
    );
    return @bitCast((@as(u128, high) << 64) | low);
}

const Approximation = struct { a: u128, b: u128 };

/// a and b exactly when both fit in two limbs; otherwise their top 63 bits, aligned on the
/// larger, above their low 62 bits. Without branches on the values.
fn approximate(a: []const u64, b: []const u64) Approximation {
    std.debug.assert(a.len == b.len and a.len >= 2);
    var a_window: u128 = 0;
    var b_window: u128 = 0;
    var found: u64 = 0;
    var top_is_one: u64 = 0;
    var index = a.len;
    while (index > 1) {
        index -= 1;
        const nonzero = 0 -% @as(u64, @intFromBool((a[index] | b[index]) != 0));
        const take = ~found & nonzero;
        const take_wide = (@as(u128, take) << 64) | take;
        a_window |= take_wide & ((@as(u128, a[index]) << limb_bits) | a[index - 1]);
        b_window |= take_wide & ((@as(u128, b[index]) << limb_bits) | b[index - 1]);
        top_is_one |= take & (0 -% @as(u64, @intFromBool(index == 1)));
        found |= take;
    }
    const exact = ~found | top_is_one;
    const exact_wide = (@as(u128, exact) << 64) | exact;
    const length: u32 = 128 - @as(u32, @clz(a_window | b_window));
    const shift: u7 = @intCast((length -% (limb_bits + 1)) & (0 -% @as(u32, @intFromBool(length > limb_bits))));
    const low_a: u128 = a[0];
    const low_b: u128 = b[0];
    const exact_a = (@as(u128, a[1]) << limb_bits) | low_a;
    const exact_b = (@as(u128, b[1]) << limb_bits) | low_b;
    const approximate_a = ((a_window >> shift) << limb_bits) | low_a;
    const approximate_b = ((b_window >> shift) << limb_bits) | low_b;
    return .{
        .a = approximate_a ^ (exact_wide & (approximate_a ^ exact_a)),
        .b = approximate_b ^ (exact_wide & (approximate_b ^ exact_b)),
    };
}

/// The update factors of `steps` steps of the binary GCD on the approximations, scaled by
/// 2^steps: each is at most 2^62 in absolute value.
fn reductionFactors(approximation: Approximation) Factors {
    var a = approximation.a;
    var b = approximation.b;
    var f0a: i64 = 1;
    var f0b: i64 = 0;
    var f1a: i64 = 0;
    var f1b: i64 = 1;
    for (0..steps) |_| {
        const odd: u64 = 0 -% @as(u64, @truncate(a & 1));
        const below: u64 = @truncate(@as(u128, @bitCast(@as(i128, @bitCast(a -% b)) >> 127)));
        const swap = odd & below;
        const swap_wide: u128 = (@as(u128, swap) << 64) | swap;
        const t = swap_wide & (a ^ b);
        a ^= t;
        b ^= t;
        const sa: i64 = @bitCast(swap & @as(u64, @bitCast(f0a ^ f1a)));
        const sb: i64 = @bitCast(swap & @as(u64, @bitCast(f0b ^ f1b)));
        f0a ^= sa;
        f1a ^= sa;
        f0b ^= sb;
        f1b ^= sb;
        const odd_wide: u128 = (@as(u128, odd) << 64) | odd;
        a -%= odd_wide & b;
        f0a -%= @bitCast(odd & @as(u64, @bitCast(f1a)));
        f0b -%= @bitCast(odd & @as(u64, @bitCast(f1b)));
        a >>= 1;
        f1a *%= 2;
        f1b *%= 2;
    }
    return .{ .xa = f0a, .xb = f0b, .ya = f1a, .yb = f1b };
}

/// v = (x*u - 1) / y, exact and below 2^(62 * v.len): Hensel's division of the low limbs of
/// x*u - 1 by y, with y_inverse = -1/y mod 2^62.
fn quotientOfProduct(v: []u64, x: []const u64, u: []const u64, y: []const u64, y_inverse: u64) void {
    const limbs = v.len;
    std.debug.assert(x.len == limbs and u.len == limbs and y.len == limbs);
    @memset(v, 0);
    for (0..limbs) |i| {
        var carry: u128 = 0;
        for (v[i..], u[0 .. limbs - i]) |*limb, uw| {
            const z = @as(u128, x[i]) * uw + limb.* + carry;
            limb.* = @as(u64, @truncate(z)) & limb_mask;
            carry = z >> limb_bits;
        }
    }
    var borrow: u64 = 1;
    for (v) |*limb| {
        const z = limb.* -% borrow;
        limb.* = z & limb_mask;
        borrow = z >> 63;
    }
    for (0..limbs) |i| {
        const digit = (0 -% (v[i] *% y_inverse)) & limb_mask;
        var carry: i128 = 0;
        for (v[i..], y[0 .. limbs - i]) |*limb, yw| {
            const z = @as(i128, limb.*) - @as(i128, digit) * yw + carry;
            limb.* = @as(u64, @truncate(@as(u128, @bitCast(z)))) & limb_mask;
            carry = z >> limb_bits;
        }
        std.debug.assert(v[i] == 0);
        v[i] = digit;
    }
}

/// Bits above 2*len*31 - 62*pass that a and b were seen to reach: 74 at most, over every length.
const shrink_margin_bits = 3 * limb_bits;

/// Limbs a and b need after `pass` passes on operands of `len` words, with a margin: each pass of
/// 62 steps takes about 62 bits off their lengths together, so off the larger. The bound
/// depends on the length and the pass only.
fn activeLimbsBound(len: usize, pass: usize) usize {
    const total = 2 * word_bits * len + shrink_margin_bits;
    const taken = steps * pass;
    if (taken >= total) return 2;
    return @max(2, (total - taken + limb_bits - 1) / limb_bits);
}

/// The limbs of a and b kept for the next pass: down to `bound`, while the dropped limbs are
/// zero, so that a and b are exact on any input.
inline fn shrunkLimbs(a: []const u64, b: []const u64, active: usize, bound: usize) usize {
    var kept = active;
    while (kept > bound and (a[kept - 1] | b[kept - 1]) == 0) kept -= 1;
    return kept;
}

inline fn conditionalNegate(x: i64, negative: u64) i64 {
    const mask: i64 = @bitCast(negative);
    return (x ^ mask) - mask;
}

/// u and v with x*u - y*v = 1, 0 <= u < y and 0 <= v < x, for x and y of `x.len` 31-bit words.
/// Returns 0xFFFFFFFF on success, 0 when x or y is even or gcd(x, y) != 1.
pub fn bezout(u: []u32, v: []u32, x: []const u32, y: []const u32) u32 {
    const len = x.len;
    std.debug.assert(len >= 1 and len <= words_max);
    std.debug.assert(y.len == len and u.len == len and v.len == len);
    const limbs = @max(limbCount(len), 2);
    var storage: [7][limbs_max + 1]u64 = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&storage));
    const x_limbs = storage[0][0..limbs];
    const y_limbs = storage[1][0..limbs];
    const a = storage[2][0..limbs];
    const b = storage[3][0..limbs];
    const u_first = storage[4][0..limbs];
    const u_second = storage[5][0..limbs];
    const v_limbs = storage[6][0..limbs];
    @memset(x_limbs, 0);
    @memset(y_limbs, 0);
    toLimbs(x_limbs[0..limbCount(len)], x);
    toLimbs(y_limbs[0..limbCount(len)], y);
    if ((x_limbs[0] & y_limbs[0] & 1) == 0) return 0;
    @memcpy(a, x_limbs);
    @memcpy(b, y_limbs);
    @memset(u_first, 0);
    u_first[0] = 1;
    @memcpy(u_second, y_limbs);
    const y_inverse = negInverse(y_limbs[0]);
    var remaining = 2 * word_bits * len + word_bits;
    var active = limbs;
    var pass: usize = 0;
    while (true) : (pass += 1) {
        active = shrunkLimbs(a, b, active, activeLimbsBound(len, pass));
        var f = reductionFactors(approximate(a[0..active], b[0..active]));
        const negatives = linearDivide(a[0..active], b[0..active], f);
        f.xa = conditionalNegate(f.xa, negatives[0]);
        f.xb = conditionalNegate(f.xb, negatives[0]);
        f.ya = conditionalNegate(f.ya, negatives[1]);
        f.yb = conditionalNegate(f.yb, negatives[1]);
        linearModular(u_first, u_second, y_limbs, y_inverse, f);
        if (remaining <= steps) break;
        remaining -= steps;
    }
    var r = b[0] ^ 1;
    for (b[1..]) |limb| r |= limb;
    if (r != 0) return 0;
    quotientOfProduct(v_limbs, x_limbs, u_second, y_limbs, y_inverse);
    toWords(u, u_second[0..limbCount(len)]);
    toWords(v, v_limbs[0..limbCount(len)]);
    return 0xFFFFFFFF;
}

const zint = @import("zint31.zig");

fn randomOdd(random: std.Random, words: []u32) void {
    for (words) |*word| word.* = random.int(u32) & word_mask;
    words[0] |= 1;
    words[words.len - 1] |= @as(u32, 1) << @intCast(random.uintLessThan(u5, word_bits));
}

test "62-bit bezout matches the 31-bit one" {
    var prng = std.Random.DefaultPrng.init(31);
    const random = prng.random();
    var x: [words_max]u32 = undefined;
    var y: [words_max]u32 = undefined;
    var u: [words_max]u32 = undefined;
    var v: [words_max]u32 = undefined;
    var u_reference: [words_max]u32 = undefined;
    var v_reference: [words_max]u32 = undefined;
    var tmp: [4 * words_max]u32 = undefined;
    const lengths = [_]usize{ 1, 2, 3, 4, 5, 8, 13, 27, 53, 104, 207 };
    var successes: usize = 0;
    for (lengths) |len| {
        for (0..if (len > 100) 8 else 40) |round| {
            randomOdd(random, x[0..len]);
            randomOdd(random, y[0..len]);
            if (round % 5 == 1) x[0] &= ~@as(u32, 1);
            if (round % 7 == 2) @memcpy(y[0..len], x[0..len]);
            const expected = zint.bezout(u_reference[0..len], v_reference[0..len], x[0..len], y[0..len], tmp[0 .. 4 * len]);
            const actual = bezout(u[0..len], v[0..len], x[0..len], y[0..len]);
            try std.testing.expectEqual(expected, actual);
            if (expected == 0xFFFFFFFF) {
                try std.testing.expectEqualSlices(u32, u_reference[0..len], u[0..len]);
                try std.testing.expectEqualSlices(u32, v_reference[0..len], v[0..len]);
                successes += 1;
            }
        }
    }
    try std.testing.expect(successes > 100);
}
