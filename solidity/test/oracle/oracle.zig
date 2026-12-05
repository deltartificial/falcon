//! Test oracle for the Solidity verifier: builds Falcon-512 cases with the Zig library and prints
//! them with the Zig verdict, ABI-encoded as (bytes key, bytes signature, bytes context,
//! bytes hash identifier, bytes message, uint256 verdict), in hex.
//!
//!   oracle kat INDEX      INDEX 0..9: known answer signature; 10..19: extra signature
//!   oracle fuzz SEED      SEED: 32 bytes in hex; a signed case, then one mutation
//!
//! Verdicts: 0 rejected, 1 accepted, 2 InvalidKey (any degree but 512 too), 3 ContextTooLong,
//! 4 InvalidExternalMu.
const std = @import("std");
const falcon = @import("falcon");

const Shake256 = std.crypto.hash.sha3.Shake256;
const Sha3_256 = std.crypto.hash.sha3.Sha3_256;
const logn = falcon.logn_512;
const key_size = falcon.verifyingKeySize(logn);
const signature_size = falcon.signatureSize(logn);
const signing_key_size = falcon.signingKeySize(logn);
const sha3_256_oid = falcon.HashIdentifier.sha3_256.oid;
const capacity = 4096;

const Verdict = enum(u8) { rejected, accepted, invalid_key, context_too_long, invalid_external_mu };

const Case = struct {
    key: [key_size + 8]u8 = undefined,
    key_len: usize = key_size,
    signature: [signature_size + 8]u8 = undefined,
    signature_len: usize = signature_size,
    context: [capacity]u8 = undefined,
    context_len: usize = 0,
    oid: [16]u8 = undefined,
    oid_len: usize = 1,
    message: [capacity]u8 = undefined,
    message_len: usize = 0,

    fn hashIdentifier(self: *const Case) falcon.HashIdentifier {
        return .{ .oid = self.oid[0..self.oid_len] };
    }

    fn setOid(self: *Case, oid: []const u8) void {
        @memcpy(self.oid[0..oid.len], oid);
        self.oid_len = oid.len;
    }
};

var scratch: falcon.KeygenScratch = undefined;
var signing_key: falcon.SigningKey = undefined;
var case: Case = .{};

fn verdictOf(c: *const Case) Verdict {
    const key_bytes = c.key[0..c.key_len];
    const key = falcon.VerifyingKey.decode(key_bytes) catch return .invalid_key;
    if (key.logn != logn) return .invalid_key;
    const accepted = key.verify(
        c.signature[0..c.signature_len],
        c.context[0..c.context_len],
        c.hashIdentifier(),
        c.message[0..c.message_len],
    ) catch |err| return switch (err) {
        error.InvalidKey => .invalid_key,
        error.ContextTooLong => .context_too_long,
        error.InvalidExternalMu => .invalid_external_mu,
    };
    return if (accepted) .accepted else .rejected;
}

fn generate(c: *Case, seed: *const [falcon.seed_size]u8) !void {
    var signing_key_bytes: [signing_key_size]u8 = undefined;
    falcon.generate(logn, seed, &signing_key_bytes, c.key[0..key_size], &scratch);
    c.key_len = key_size;
    try signing_key.init(&signing_key_bytes);
}

fn sign(c: *Case, randomness: *const [falcon.randomness_size]u8) !void {
    c.signature_len = signature_size;
    try signing_key.sign(
        randomness,
        c.context[0..c.context_len],
        c.hashIdentifier(),
        c.message[0..c.message_len],
        c.signature[0..signature_size],
    );
}

fn vectorFile(name: []const u8) ![]u8 {
    var path: [64]u8 = undefined;
    const full = try std.fmt.bufPrint(&path, "../vectors/{s}", .{name});
    return std.fs.cwd().readFileAlloc(std.heap.page_allocator, full, 1 << 20);
}

/// Offset of (logn 9, index) in the files concatenated in known answer order (logn 2..10).
fn knownAnswerOffset(comptime size: fn (u32) usize, index: usize) usize {
    var offset: usize = 0;
    var degree: u32 = falcon.params.logn_min;
    while (degree < logn) : (degree += 1) offset += 10 * size(degree);
    return offset + index * size(logn);
}

fn knownAnswer(index: usize) !void {
    const kat = index % 10;
    const keys = try vectorFile("signing_keys.bin");
    const signing_key_bytes = keys[knownAnswerOffset(falcon.signingKeySize, kat)..][0..signing_key_size];
    try signing_key.init(signing_key_bytes);
    try signing_key.toVerifyingKey(case.key[0..key_size]);
    case.key_len = key_size;
    const signatures = try vectorFile(if (index < 10) "kat_signatures.bin" else "extra_signatures.bin");
    @memcpy(case.signature[0..signature_size], signatures[knownAnswerOffset(falcon.signatureSize, kat)..][0..signature_size]);
    case.signature_len = signature_size;
    var prehashed: [32]u8 = undefined;
    if (index < 10) {
        case.context_len = 6;
        @memcpy(case.context[0..6], "domain");
        const raw = kat % 2 == 0;
        case.setOid(if (raw) &.{0} else sha3_256_oid);
        if (raw) {
            case.message_len = 7;
            @memcpy(case.message[0..7], "message");
        } else {
            Sha3_256.hash("message", &prehashed, .{});
            case.message_len = 32;
            @memcpy(case.message[0..32], &prehashed);
        }
        return;
    }
    var shake = Shake256.init(.{});
    shake.update(&.{ 'e', 'x', 't', 'r', 'a', @intCast(logn), @intCast(kat) });
    var randomness: [falcon.randomness_size]u8 = undefined;
    shake.squeeze(&randomness);
    case.context_len = kat * 28;
    shake.squeeze(case.context[0..case.context_len]);
    const message_len = 1 + kat * 100 + logn;
    shake.squeeze(case.message[0..message_len]);
    if (kat % 3 == 1) {
        Sha3_256.hash(case.message[0..message_len], &prehashed, .{});
        case.message_len = 32;
        @memcpy(case.message[0..32], &prehashed);
        case.setOid(sha3_256_oid);
    } else {
        case.message_len = message_len;
        case.setOid(&.{0});
    }
}

fn takeInt(shake: *Shake256, bound: usize) usize {
    var bytes: [4]u8 = undefined;
    shake.squeeze(&bytes);
    return std.mem.readInt(u32, &bytes, .little) % bound;
}

fn flipBit(bytes: []u8, shake: *Shake256) void {
    const bit = takeInt(shake, bytes.len * 8);
    bytes[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
}

/// Re-encodes s2 with `coefficients` of its values set by `shake`; false if it does not fit.
fn reencode(c: *Case, shake: *Shake256, coefficients: usize, magnitude_max: usize) bool {
    var s2: [512]i16 = undefined;
    if (!falcon.codec.compressedDecode(c.signature[41..signature_size], &s2)) return false;
    for (0..coefficients) |_| {
        const position = takeInt(shake, 512);
        const magnitude: i16 = @intCast(takeInt(shake, magnitude_max + 1));
        s2[position] = if (takeInt(shake, 2) == 0) magnitude else -magnitude;
    }
    return falcon.codec.compressedEncode(&s2, c.signature[41..signature_size]);
}

fn fuzz(seed: *const [32]u8) !void {
    var shake = Shake256.init(.{});
    shake.update("solidity oracle");
    shake.update(seed);
    var keygen_seed: [falcon.seed_size]u8 = undefined;
    var randomness: [falcon.randomness_size]u8 = undefined;
    shake.squeeze(&keygen_seed);
    shake.squeeze(&randomness);
    case.context_len = takeInt(&shake, 4) * takeInt(&shake, 64);
    shake.squeeze(case.context[0..case.context_len]);
    case.message_len = takeInt(&shake, 3) * takeInt(&shake, 300);
    shake.squeeze(case.message[0..case.message_len]);
    switch (takeInt(&shake, 3)) {
        0 => case.setOid(&.{0}),
        1 => {
            var prehashed: [32]u8 = undefined;
            Sha3_256.hash(case.message[0..case.message_len], &prehashed, .{});
            @memcpy(case.message[0..32], &prehashed);
            case.message_len = 32;
            case.setOid(sha3_256_oid);
        },
        else => {
            case.setOid(&.{0xFE});
            case.message_len = 64;
            shake.squeeze(case.message[0..64]);
        },
    }
    try generate(&case, &keygen_seed);
    try sign(&case, &randomness);
    switch (takeInt(&shake, 16)) {
        0 => {},
        1 => flipBit(case.signature[0..case.signature_len], &shake),
        2 => flipBit(case.key[1..case.key_len], &shake),
        3 => if (case.context_len > 0 and takeInt(&shake, 2) == 0) flipBit(case.context[0..case.context_len], &shake) else {
            case.context[case.context_len] = @truncate(takeInt(&shake, 256));
            case.context_len += 1;
        },
        4 => if (case.message_len > 0 and takeInt(&shake, 2) == 0) flipBit(case.message[0..case.message_len], &shake) else {
            case.message[case.message_len] = @truncate(takeInt(&shake, 256));
            case.message_len += 1;
        },
        5 => {
            var other_seed: [falcon.seed_size]u8 = undefined;
            shake.squeeze(&other_seed);
            var signing_key_bytes: [signing_key_size]u8 = undefined;
            falcon.generate(logn, &other_seed, &signing_key_bytes, case.key[0..key_size], &scratch);
        },
        6 => case.signature[0] = @truncate(takeInt(&shake, 256)),
        7 => case.key[0] = @truncate(takeInt(&shake, 256)),
        8 => _ = reencode(&case, &shake, 1 + takeInt(&shake, 200), 840),
        9 => shake.squeeze(case.signature[41 + takeInt(&shake, 600) .. signature_size]),
        10 => if (takeInt(&shake, 2) == 0) {
            case.signature_len -= 1 + takeInt(&shake, 8);
        } else {
            case.signature_len += 1 + takeInt(&shake, 8);
        },
        11 => {
            const zeros = [_]i16{0} ** 512;
            _ = falcon.codec.compressedEncode(&zeros, case.signature[41..signature_size]);
        },
        12 => if (takeInt(&shake, 2) == 0) {
            const key = try falcon.VerifyingKey.decode(case.key[0..key_size]);
            var mu: [64]u8 = undefined;
            if (case.hashIdentifier().isExternalMu()) {
                @memcpy(&mu, case.message[0..64]);
            } else {
                falcon.hash.computeMu(&key.hashed_key, case.context[0..case.context_len], case.hashIdentifier(), case.message[0..case.message_len], &mu);
            }
            @memcpy(case.message[0..64], &mu);
            case.message_len = 64;
            case.setOid(&.{0xFE});
        } else {
            case.setOid(&.{0xFE});
            case.message_len = takeInt(&shake, 130);
        },
        13 => {
            case.context_len = 256 + takeInt(&shake, 200);
            shake.squeeze(case.context[0..case.context_len]);
        },
        14 => case.signature[signature_size - 1 - takeInt(&shake, 4)] |= @as(u8, 1) << @intCast(takeInt(&shake, 8)),
        else => switch (takeInt(&shake, 3)) {
            0 => case.setOid(&.{0}),
            1 => case.setOid(sha3_256_oid),
            else => {
                case.oid_len = 1 + takeInt(&shake, 15);
                shake.squeeze(case.oid[0..case.oid_len]);
            },
        },
    }
}

fn writeBytes(out: *std.ArrayList(u8), bytes: []const u8) !void {
    var length: [32]u8 = [_]u8{0} ** 32;
    std.mem.writeInt(u64, length[24..32], bytes.len, .big);
    try out.appendSlice(std.heap.page_allocator, &length);
    try out.appendSlice(std.heap.page_allocator, bytes);
    const padding = (32 - bytes.len % 32) % 32;
    try out.appendNTimes(std.heap.page_allocator, 0, padding);
}

fn word(value: usize) [32]u8 {
    var bytes: [32]u8 = [_]u8{0} ** 32;
    std.mem.writeInt(u64, bytes[24..32], value, .big);
    return bytes;
}

fn emit(c: *const Case, verdict: Verdict) !void {
    const allocator = std.heap.page_allocator;
    const fields = [_][]const u8{
        c.key[0..c.key_len],
        c.signature[0..c.signature_len],
        c.context[0..c.context_len],
        c.oid[0..c.oid_len],
        c.message[0..c.message_len],
    };
    var tails: std.ArrayList(u8) = .empty;
    var head: std.ArrayList(u8) = .empty;
    const head_size = 32 * (fields.len + 1);
    for (fields) |field| {
        try head.appendSlice(allocator, &word(head_size + tails.items.len));
        try writeBytes(&tails, field);
    }
    try head.appendSlice(allocator, &word(@intFromEnum(verdict)));
    try head.appendSlice(allocator, tails.items);
    const text = try allocator.alloc(u8, 2 + 2 * head.items.len);
    text[0] = '0';
    text[1] = 'x';
    const digits = "0123456789abcdef";
    for (head.items, 0..) |byte, i| {
        text[2 + 2 * i] = digits[byte >> 4];
        text[3 + 2 * i] = digits[byte & 15];
    }
    try std.fs.File.stdout().writeAll(text);
}

pub fn main() !void {
    const args = try std.process.argsAlloc(std.heap.page_allocator);
    if (args.len != 3) return error.Usage;
    if (std.mem.eql(u8, args[1], "kat")) {
        try knownAnswer(try std.fmt.parseInt(usize, args[2], 10));
    } else if (std.mem.eql(u8, args[1], "fuzz")) {
        var seed: [32]u8 = undefined;
        const text = if (std.mem.startsWith(u8, args[2], "0x")) args[2][2..] else args[2];
        _ = try std.fmt.hexToBytes(&seed, text);
        try fuzz(&seed);
    } else return error.Usage;
    try emit(&case, verdictOf(&case));
}
