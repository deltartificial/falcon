const std = @import("std");
const params = @import("params.zig");
const codec = @import("codec.zig");
const mq = @import("mq.zig");
const hash = @import("hash.zig");
const Prng = @import("prng.zig").Prng;
const fxp = @import("keygen/fxp.zig");
const gauss = @import("keygen/gauss.zig");
const ntru = @import("keygen/ntru.zig");
const vectors = @import("keygen/vectors.zig");

const n_max = params.n_max;
const squared_norm_limit: i32 = 16823;
const verifying_key_header: u8 = 0x00;
const signing_key_header: u8 = 0x50;
const big_f_bits: u32 = 8;

pub const Scratch = struct {
    f: [n_max]i8,
    g: [n_max]i8,
    big_f: [n_max]i8,
    big_g: [n_max]i8,
    h: [n_max]u16,
    t16: [n_max]u16,
    tmp_u32: [5 * n_max]u32,
    tmp_fxr: [5 * n_max / 2]fxp.Fxr,
};

pub fn generate(
    logn: u32,
    seed: *const [params.seed_size]u8,
    signing_key: []u8,
    verifying_key: []u8,
    scratch: *Scratch,
) void {
    std.debug.assert(logn >= params.logn_min and logn <= params.logn_max);
    std.debug.assert(signing_key.len == params.signingKeySize(logn));
    std.debug.assert(verifying_key.len == params.verifyingKeySize(logn));
    const n = params.degree(logn);
    generateFromSeed(logn, seed, scratch);
    const f = scratch.f[0..n];
    const g = scratch.g[0..n];
    mq.divideSmallToExternal(logn, f, g, scratch.h[0..n], scratch.t16[0..n]);
    verifying_key[0] = verifying_key_header + @as(u8, @intCast(logn));
    const vk_written = 1 + codec.modqEncode(scratch.h[0..n], verifying_key[1..]);
    std.debug.assert(vk_written == verifying_key.len);
    const fg_bits = params.fgBits(logn);
    signing_key[0] = signing_key_header + @as(u8, @intCast(logn));
    var written: usize = 1;
    written += codec.trimEncode(f, fg_bits, signing_key[written..]);
    written += codec.trimEncode(g, fg_bits, signing_key[written..]);
    written += codec.trimEncode(scratch.big_f[0..n], big_f_bits, signing_key[written..]);
    std.debug.assert(written + params.hashed_key_size == signing_key.len);
    hash.hashVerifyingKey(verifying_key, signing_key[written..][0..params.hashed_key_size]);
}

pub fn generateFromSeed(logn: u32, seed: []const u8, scratch: *Scratch) void {
    std.debug.assert(logn >= params.logn_min and logn <= params.logn_max);
    const n = params.degree(logn);
    const f = scratch.f[0..n];
    const g = scratch.g[0..n];
    var rng = Prng.init(seed);
    while (true) {
        gauss.sampleF(logn, &rng, f);
        if (!mq.smallIsInvertible(logn, f, scratch.t16[0..n])) continue;
        gauss.sampleF(logn, &rng, g);
        if (squaredNorm(f, g) >= squared_norm_limit) continue;
        if (!ntru.checkOrthoNorm(logn, f, g, &scratch.tmp_fxr)) continue;
        if (ntru.solve(logn, f, g, scratch.big_f[0..n], scratch.big_g[0..n], &scratch.tmp_u32, &scratch.tmp_fxr)) return;
    }
}

fn squaredNorm(f: []const i8, g: []const i8) i32 {
    var sum: i32 = 0;
    for (f, g) |x, y| sum += @as(i32, x) * x + @as(i32, y) * y;
    return sum;
}

fn sha256Hex(expected: []const u8, bytes: []const []const u8) !void {
    var sha = std.crypto.hash.sha2.Sha256.init(.{});
    for (bytes) |part| sha.update(part);
    var digest: [32]u8 = undefined;
    sha.final(&digest);
    var wanted: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&wanted, expected);
    try std.testing.expectEqualSlices(u8, &wanted, &digest);
}

fn expectSolutionDigest(scratch: *Scratch, logn: u32, index: usize, expected: []const u8) !void {
    var seed_buffer: [6]u8 = undefined;
    const seed = try std.fmt.bufPrint(&seed_buffer, "test{d}", .{index});
    generateFromSeed(logn, seed, scratch);
    const n = params.degree(logn);
    try sha256Hex(expected, &.{
        std.mem.sliceAsBytes(scratch.f[0..n]),
        std.mem.sliceAsBytes(scratch.g[0..n]),
        std.mem.sliceAsBytes(scratch.big_f[0..n]),
        std.mem.sliceAsBytes(scratch.big_g[0..n]),
    });
}

test "(f, g, F, G) from fixed seeds" {
    var scratch_storage: Scratch = undefined;
    const scratch = &scratch_storage;
    const kat_256 = [_][]const u8{
        "35439d2efbd2ac0715c3aa998e96afb3c4759bd5fec237fd173efda4fdc7c0e1",
        "ea672aee22de008fbf5b437321fc5ce43ea5068045a2e1909d6fac5f3942e096",
        "639d51cf297c3c457a2d0a34495fc37a66fa8b1cf6e3005e11403e0bcf8c4cd4",
    };
    const kat_512 = [_][]const u8{
        "986c56eb85223849ec226e7bee9407eba4e0d648c5d1774ea53e22cf9311db5a",
        "03056bc154032e313eec34c6363cdb52856d8a2d0c6043134983f35c53b3e783",
    };
    const kat_1024 = [_][]const u8{
        "32b65a96d2111ab4c21fa02335d7290afaee8f1316f8d2a85388b57174a6b71c",
    };
    for (kat_256, 0..) |expected, i| try expectSolutionDigest(scratch, 8, i, expected);
    for (kat_512, 0..) |expected, i| try expectSolutionDigest(scratch, 9, i, expected);
    for (kat_1024, 0..) |expected, i| try expectSolutionDigest(scratch, 10, i, expected);
}

fn katSeed(logn: u32, index: u32) [params.seed_size]u8 {
    var input: [5]u8 = undefined;
    input[0] = @intCast(logn);
    std.mem.writeInt(u32, input[1..5], index, .little);
    var shake = hash.Shake256.init(.{});
    shake.update(&input);
    var seed: [params.seed_size]u8 = undefined;
    shake.squeeze(&seed);
    return seed;
}

const KeyPairBuffers = struct {
    signing_key: [params.signingKeySize(params.logn_max)]u8 = undefined,
    verifying_key: [params.verifyingKeySize(params.logn_max)]u8 = undefined,
};

test "key pairs match the reference digests for every degree" {
    var scratch: Scratch = undefined;
    var buffers: KeyPairBuffers = .{};
    for (vectors.digests) |vector| {
        const signing_key = buffers.signing_key[0..params.signingKeySize(vector.logn)];
        const verifying_key = buffers.verifying_key[0..params.verifyingKeySize(vector.logn)];
        generate(vector.logn, &katSeed(vector.logn, vector.index), signing_key, verifying_key, &scratch);
        var sha3 = std.crypto.hash.sha3.Sha3_256.init(.{});
        sha3.update(signing_key);
        sha3.update(verifying_key);
        var digest: [32]u8 = undefined;
        sha3.final(&digest);
        var expected: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected, vector.sha3_256);
        try std.testing.expectEqualSlices(u8, &expected, &digest);
    }
}

test "key pairs match the reference bytes" {
    var scratch: Scratch = undefined;
    var buffers: KeyPairBuffers = .{};
    var expected: KeyPairBuffers = .{};
    for (vectors.full) |vector| {
        const signing_key = buffers.signing_key[0..params.signingKeySize(vector.logn)];
        const verifying_key = buffers.verifying_key[0..params.verifyingKeySize(vector.logn)];
        generate(vector.logn, &katSeed(vector.logn, vector.index), signing_key, verifying_key, &scratch);
        const expected_signing_key = try std.fmt.hexToBytes(&expected.signing_key, vector.signing_key);
        const expected_verifying_key = try std.fmt.hexToBytes(&expected.verifying_key, vector.verifying_key);
        try std.testing.expectEqualSlices(u8, expected_signing_key, signing_key);
        try std.testing.expectEqualSlices(u8, expected_verifying_key, verifying_key);
    }
}

test "the solution satisfies f*G - g*F = q" {
    var scratch: Scratch = undefined;
    var logn: u32 = params.logn_min;
    while (logn <= 7) : (logn += 1) {
        const n = params.degree(logn);
        generateFromSeed(logn, &.{ @intCast(logn), 0 }, &scratch);
        var product = [_]i32{0} ** (2 * 128);
        for (0..n) |i| {
            for (0..n) |j| {
                product[i + j] += @as(i32, scratch.f[i]) * scratch.big_g[j] - @as(i32, scratch.g[i]) * scratch.big_f[j];
            }
        }
        try std.testing.expectEqual(@as(i32, params.q), product[0] - product[n]);
        for (1..n) |i| try std.testing.expectEqual(@as(i32, 0), product[i] - product[i + n]);
    }
}

test {
    _ = @import("keygen/fxp.zig");
    _ = @import("keygen/mp31.zig");
    _ = @import("keygen/zint31.zig");
}
