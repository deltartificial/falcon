//! Fuzz tests of the decoders and of verify. `zig build test` runs them over their corpus;
//! `zig build test --fuzz` hands them to the built-in fuzzer.
const std = @import("std");
const falcon = @import("fn_dsa");
const report = @import("report.zig");
const decoders = @import("decoders.zig");

const params = falcon.params;
/// Verify is fuzzed from logn 4 up, where an accepted forgery would be a bug and not luck.
const verify_logn_min: u32 = report.weak_logn_max + 1;
const message = "fuzz";

const Pair = struct {
    signing_key: [params.signingKeySize(params.logn_max)]u8,
    verifying_key: [params.verifyingKeySize(params.logn_max)]u8,
    signature: [params.signatureSize(params.logn_max)]u8,
    ready: bool,
};

var pairs: [params.logn_max + 1]Pair = @splat(.{ .signing_key = undefined, .verifying_key = undefined, .signature = undefined, .ready = false });
var scratch: falcon.KeygenScratch = undefined;
var signing_key: falcon.SigningKey = undefined;

/// A key pair and a signature of `message` per degree, from fixed seeds.
fn pair(logn: u32) !*const Pair {
    const entry = &pairs[logn];
    if (entry.ready) return entry;
    const seed: [params.seed_size]u8 = @splat(@intCast(logn));
    const randomness: [falcon.randomness_size]u8 = @splat(@intCast(logn));
    const sk = entry.signing_key[0..params.signingKeySize(logn)];
    falcon.generate(logn, &seed, sk, entry.verifying_key[0..params.verifyingKeySize(logn)], &scratch);
    try signing_key.init(sk);
    try signing_key.sign(&randomness, "", .raw, message, entry.signature[0..params.signatureSize(logn)]);
    entry.ready = true;
    return entry;
}

fn explain(err: anyerror) anyerror {
    if (err == error.PropertyFailed) std.debug.print("property failed: {s}\n", .{report.failure});
    return err;
}

fn verifyingKeyOne(_: void, input: []const u8) anyerror!void {
    _ = decoders.verifyingKey(input) catch |err| return explain(err);
}

fn signingKeyOne(_: void, input: []const u8) anyerror!void {
    _ = decoders.signingKey(input) catch |err| return explain(err);
}

/// input[0] picks the degree, input[1] the trim width; the rest goes to every codec decoder.
fn codecOne(_: void, input: []const u8) anyerror!void {
    if (input.len < 2) return;
    const logn = decoders.lognFrom(input[0]);
    const bytes = input[2..];
    _ = decoders.compressed(bytes, logn) catch |err| return explain(err);
    _ = decoders.modq(bytes, logn) catch |err| return explain(err);
    _ = decoders.trim(bytes, logn, decoders.trimBits(input[1], logn)) catch |err| return explain(err);
}

/// input[0] picks the degree; the rest is a signature of `message`, accepted only if it is the
/// honest one.
fn verifyOne(_: void, input: []const u8) anyerror!void {
    if (input.len < 1) return;
    const logn = verify_logn_min + input[0] % (params.logn_max - verify_logn_min + 1);
    const entry = try pair(logn);
    const key = try falcon.VerifyingKey.decode(entry.verifying_key[0..params.verifyingKeySize(logn)]);
    const signature = input[1..];
    if (try key.verify(signature, "", .raw, message)) {
        try std.testing.expectEqualSlices(u8, entry.signature[0..params.signatureSize(logn)], signature);
    }
}

fn withPrefix(comptime prefix: []const u8, bytes: []const u8, out: []u8) []const u8 {
    @memcpy(out[0..prefix.len], prefix);
    @memcpy(out[prefix.len..][0..bytes.len], bytes);
    return out[0 .. prefix.len + bytes.len];
}

test "fuzz VerifyingKey.decode" {
    const small = try pair(2);
    const standard = try pair(9);
    try std.testing.fuzz({}, verifyingKeyOne, .{ .corpus = &.{
        small.verifying_key[0..params.verifyingKeySize(2)],
        standard.verifying_key[0..params.verifyingKeySize(9)],
        &.{0x09},
        &.{ 0x19, 0x00 },
    } });
}

test "fuzz SigningKey.init and decode" {
    const small = try pair(2);
    const medium = try pair(5);
    try std.testing.fuzz({}, signingKeyOne, .{ .corpus = &.{
        small.signing_key[0..params.signingKeySize(2)],
        medium.signing_key[0..params.signingKeySize(5)],
        &.{0x52},
    } });
}

test "fuzz codec decoders" {
    const small = try pair(2);
    var buffers: [3][params.signingKeySize(params.logn_max) + 2]u8 = undefined;
    const sk = small.signing_key[0..params.signingKeySize(2)];
    try std.testing.fuzz({}, codecOne, .{ .corpus = &.{
        withPrefix(&.{ 0, 6 }, small.signature[1 + params.nonce_size .. params.signatureSize(2)], &buffers[0]),
        withPrefix(&.{ 0, 0 }, small.verifying_key[1..params.verifyingKeySize(2)], &buffers[1]),
        withPrefix(&.{ 0, 6 }, sk[1..], &buffers[2]),
        &.{ 0, 0, 0x01, 0x80, 0x00, 0x00 },
    } });
}

test "fuzz verify on arbitrary signatures" {
    const entry = try pair(verify_logn_min);
    var buffers: [2][params.signatureSize(params.logn_max) + 1]u8 = undefined;
    const signature = entry.signature[0..params.signatureSize(verify_logn_min)];
    var flipped: [params.signatureSize(params.logn_max)]u8 = undefined;
    @memcpy(flipped[0..signature.len], signature);
    flipped[signature.len / 2] ^= 1;
    try std.testing.fuzz({}, verifyOne, .{ .corpus = &.{
        withPrefix(&.{0}, signature, &buffers[0]),
        withPrefix(&.{0}, flipped[0..signature.len], &buffers[1]),
        &.{ 0, 0x34 },
    } });
}
