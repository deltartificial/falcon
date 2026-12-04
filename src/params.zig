const std = @import("std");

pub const q: u32 = 12289;
pub const logn_512: u32 = 9;
pub const logn_1024: u32 = 10;
pub const logn_min: u32 = 2;
pub const logn_max: u32 = 10;
pub const nonce_size: usize = 40;
pub const hashed_key_size: usize = 64;
pub const mu_size: usize = 64;
pub const seed_size: usize = 32;
pub const context_size_max: usize = 255;
pub const n_max: usize = 1 << logn_max;

pub fn degree(logn: u32) usize {
    std.debug.assert(logn >= logn_min);
    std.debug.assert(logn <= logn_max);
    return @as(usize, 1) << @intCast(logn);
}

pub fn fgBits(logn: u32) u32 {
    std.debug.assert(logn >= logn_min);
    std.debug.assert(logn <= logn_max);
    return switch (logn) {
        2...5 => 8,
        6...7 => 7,
        8...9 => 6,
        else => 5,
    };
}

pub fn signingKeySize(logn: u32) usize {
    const bits: usize = fgBits(logn);
    return 1 + hashed_key_size + (bits << @intCast(logn - 2)) + degree(logn);
}

pub fn verifyingKeySize(logn: u32) usize {
    std.debug.assert(logn >= logn_min);
    return 1 + (@as(usize, 7) << @intCast(logn - 2));
}

pub fn signatureSize(logn: u32) usize {
    std.debug.assert(logn >= logn_min);
    std.debug.assert(logn <= logn_max);
    const shift: u5 = @intCast(logn_max - logn);
    return 44 + 3 * (@as(usize, 256) >> shift) + 2 * (@as(usize, 128) >> shift) +
        3 * (@as(usize, 64) >> shift) + 2 * (@as(usize, 16) >> shift) -
        2 * (@as(usize, 2) >> shift) - 8 * (@as(usize, 1) >> shift);
}

test "sizes of the standard degrees" {
    try std.testing.expectEqual(@as(usize, 1345), signingKeySize(logn_512));
    try std.testing.expectEqual(@as(usize, 2369), signingKeySize(logn_1024));
    try std.testing.expectEqual(@as(usize, 897), verifyingKeySize(logn_512));
    try std.testing.expectEqual(@as(usize, 1793), verifyingKeySize(logn_1024));
    try std.testing.expectEqual(@as(usize, 666), signatureSize(logn_512));
    try std.testing.expectEqual(@as(usize, 1280), signatureSize(logn_1024));
    try std.testing.expectEqual(@as(usize, 77), signingKeySize(2));
    try std.testing.expectEqual(@as(usize, 47), signatureSize(2));
}
