//! Decoder properties shared by the simulation and the fuzz tests: every decoder either rejects
//! its input or accepts a canonical encoding, one that re-encodes to the same bytes, of values in
//! range.
const std = @import("std");
const falcon = @import("falcon");
const report = @import("report.zig");

const params = falcon.params;
const codec = falcon.codec;
const n_max = params.n_max;
const expect = report.expect;

pub const signing_key_header: u8 = 0x50;
pub const capital_f_bits: u32 = 8;
const trim_bits_min: u32 = 2;
const trim_bits_max: u32 = 8;

/// The decoders' verdict on one input.
pub const Verdict = enum { rejected, accepted };

var decoded_key: falcon.SigningKey = undefined;

pub fn verifyingKey(bytes: []const u8) report.PropertyError!Verdict {
    const key = falcon.VerifyingKey.decode(bytes) catch return .rejected;
    const n = params.degree(key.logn);
    try expect(bytes.len == params.verifyingKeySize(key.logn), "verifying key of wrong length accepted", .{});
    try expect(bytes[0] == key.logn, "verifying key header 0x{x:0>2} accepted for logn {d}", .{ bytes[0], key.logn });
    var h: [n_max]u16 = undefined;
    const size = codec.modqDecode(bytes[1..], h[0..n]) orelse
        return report.fail("verifying key accepted with an invalid h", .{});
    try expect(size + 1 == bytes.len, "verifying key size mismatch", .{});
    var hashed: [params.hashed_key_size]u8 = undefined;
    falcon.hash.hashVerifyingKey(bytes, &hashed);
    try expect(std.mem.eql(u8, &hashed, &key.hashed_key), "verifying key hashed wrongly", .{});
    return .accepted;
}

pub fn signingKey(bytes: []const u8) report.PropertyError!Verdict {
    decoded_key.init(bytes) catch return .rejected;
    const logn = decoded_key.logn;
    const n = params.degree(logn);
    try expect(bytes.len == params.signingKeySize(logn), "signing key of wrong length accepted", .{});
    try expect(bytes[0] == signing_key_header + logn, "signing key header 0x{x:0>2} accepted", .{bytes[0]});
    const bits = params.fgBits(logn);
    try expectSmall(decoded_key.f[0..n], bits);
    try expectSmall(decoded_key.g[0..n], bits);
    try expectSmall(decoded_key.capital_f[0..n], capital_f_bits);
    var encoded: [params.signingKeySize(params.logn_max)]u8 = undefined;
    encoded[0] = bytes[0];
    var written: usize = 1;
    written += codec.trimEncode(decoded_key.f[0..n], bits, encoded[written..]);
    written += codec.trimEncode(decoded_key.g[0..n], bits, encoded[written..]);
    written += codec.trimEncode(decoded_key.capital_f[0..n], capital_f_bits, encoded[written..]);
    @memcpy(encoded[written..][0..params.hashed_key_size], &decoded_key.hashed_verifying_key);
    written += params.hashed_key_size;
    try expect(std.mem.eql(u8, encoded[0..written], bytes), "signing key does not re-encode to its bytes", .{});
    var verifying_key: [params.verifyingKeySize(params.logn_max)]u8 = undefined;
    const vk = verifying_key[0..params.verifyingKeySize(logn)];
    decoded_key.toVerifyingKey(vk) catch return report.fail("toVerifyingKey refused its own length", .{});
    var hashed: [params.hashed_key_size]u8 = undefined;
    falcon.hash.hashVerifyingKey(vk, &hashed);
    try expect(std.mem.eql(u8, &hashed, bytes[bytes.len - params.hashed_key_size ..]), "signing key accepted with a foreign hashed verifying key", .{});
    try expect(try verifyingKey(vk) == .accepted, "signing key gives an undecodable verifying key", .{});
    return .accepted;
}

fn expectSmall(values: []const i8, bits: u32) report.PropertyError!void {
    const limit: i32 = @as(i32, 1) << @intCast(bits - 1);
    for (values) |value| {
        try expect(value > -limit and value < limit, "decoded {d} outside {d} bits", .{ value, bits });
    }
}

pub fn compressed(bytes: []const u8, logn: u32) report.PropertyError!Verdict {
    const n = params.degree(logn);
    var values: [n_max]i16 = undefined;
    if (!codec.compressedDecode(bytes, values[0..n])) return .rejected;
    for (values[0..n]) |value| {
        try expect(@abs(value) <= codec.coefficient_bound, "compressed coefficient {d} out of bound", .{value});
    }
    var encoded: [2 * params.signatureSize(params.logn_max)]u8 = undefined;
    try expect(bytes.len <= encoded.len, "compressed input longer than the test buffer", .{});
    try expect(codec.compressedEncode(values[0..n], encoded[0..bytes.len]), "compressed decode accepted what encode cannot write", .{});
    try expect(std.mem.eql(u8, encoded[0..bytes.len], bytes), "compressed encoding not canonical", .{});
    return .accepted;
}

pub fn modq(bytes: []const u8, logn: u32) report.PropertyError!Verdict {
    const n = params.degree(logn);
    var values: [n_max]u16 = undefined;
    const size = codec.modqDecode(bytes, values[0..n]) orelse return .rejected;
    try expect(size == bytes.len, "modq decode size {d} for {d} bytes", .{ size, bytes.len });
    for (values[0..n]) |value| try expect(value < params.q, "modq decoded {d}", .{value});
    var encoded: [params.verifyingKeySize(params.logn_max)]u8 = undefined;
    const written = codec.modqEncode(values[0..n], &encoded);
    try expect(std.mem.eql(u8, encoded[0..written], bytes), "modq encoding not canonical", .{});
    return .accepted;
}

pub fn trim(bytes: []const u8, logn: u32, bits: u32) report.PropertyError!Verdict {
    std.debug.assert(bits >= trim_bits_min and bits <= trim_bits_max);
    std.debug.assert(params.degree(logn) * bits % 8 == 0);
    const n = params.degree(logn);
    var values: [n_max]i8 = undefined;
    const size = codec.trimDecode(bytes, values[0..n], bits) orelse return .rejected;
    try expect(size == n * bits / 8, "trim decode size {d}", .{size});
    try expectSmall(values[0..n], bits);
    var encoded: [n_max]u8 = undefined;
    const written = codec.trimEncode(values[0..n], bits, &encoded);
    try expect(std.mem.eql(u8, encoded[0..written], bytes[0..size]), "trim encoding not canonical", .{});
    return .accepted;
}

/// A trim width from 2 to 8 that packs n coefficients into whole bytes.
pub fn trimBits(selector: u8, logn: u32) u32 {
    const bits = trim_bits_min + selector % (trim_bits_max - trim_bits_min + 1);
    return if (params.degree(logn) * bits % 8 == 0) bits else bits + 1;
}

pub fn lognFrom(selector: u8) u32 {
    return params.logn_min + selector % (params.logn_max - params.logn_min + 1);
}
