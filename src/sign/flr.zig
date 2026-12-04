const std = @import("std");

const two_pow_52: f64 = 4503599627370496.0;
const two_pow_63: f64 = 9223372036854775808.0;

pub fn scaled(comptime mantissa: i64, comptime exponent: i32) f64 {
    const power: f64 = @bitCast(@as(u64, @intCast(1023 + exponent)) << 52);
    return @as(f64, @floatFromInt(mantissa)) * power;
}

pub fn fromInt(value: anytype) f64 {
    return @floatFromInt(value);
}

/// Saturating conversion with truncation toward zero; NaN maps to zero.
pub fn trunc(x: f64) i64 {
    if (x != x) return 0;
    if (x >= two_pow_63) return std.math.maxInt(i64);
    if (x < -two_pow_63) return std.math.minInt(i64);
    return @intFromFloat(x);
}

/// Round to the nearest integer, ties to even.
pub fn rint(x: f64) i64 {
    const magnitude = @abs(x);
    const rounded = if (magnitude < two_pow_52) (magnitude + two_pow_52) - two_pow_52 else magnitude;
    return trunc(std.math.copysign(rounded, x));
}

/// Round toward minus infinity.
pub fn floor(x: f64) i64 {
    return trunc(@floor(x));
}

const expm_coefficients = [_]u64{
    0x00000004741183A3, 0x00000036548CFC06, 0x0000024FDCBF140A,
    0x0000171D939DE045, 0x0000D00CF58F6F84, 0x000680681CF796E3,
    0x002D82D8305B0FEA, 0x011111110E066FD0, 0x0555555555070F00,
    0x155555555581FF00, 0x400000000002B400, 0x7FFFFFFFFFFF4800,
    0x8000000000000000,
};

inline fn multiplyHigh(x: u64, y: u64) u64 {
    return @truncate((@as(u128, x) * @as(u128, y)) >> 64);
}

inline fn scaleToU64(x: f64) u64 {
    const word: u64 = @bitCast(trunc(x * two_pow_63));
    return word << 1;
}

/// Approximation of ccs*exp(-x), scaled by 2^63, for x in [0, log(2)).
pub inline fn expmP63(x: f64, ccs: f64) u64 {
    const z = scaleToU64(x);
    var y: u64 = expm_coefficients[0];
    for (expm_coefficients[1..]) |coefficient| {
        y = coefficient -% multiplyHigh(z, y);
    }
    return multiplyHigh(scaleToU64(ccs), y);
}

test "rint rounds half to even" {
    try std.testing.expectEqual(@as(i64, 2), rint(2.5));
    try std.testing.expectEqual(@as(i64, 4), rint(3.5));
    try std.testing.expectEqual(@as(i64, -2), rint(-2.5));
    try std.testing.expectEqual(@as(i64, -4), rint(-3.5));
    try std.testing.expectEqual(@as(i64, 0), rint(-0.5));
    try std.testing.expectEqual(@as(i64, 1), rint(0.5000000000000001));
    try std.testing.expectEqual(@as(i64, 1 << 53), rint(9007199254740992.0));
    try std.testing.expectEqual(@as(i64, -3), floor(-2.25));
    try std.testing.expectEqual(@as(i64, -2), trunc(-2.75));
}
