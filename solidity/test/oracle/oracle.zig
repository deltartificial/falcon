//! Test oracle for the Solidity verifier: builds FN-DSA cases with the Zig library and gives the
//! Zig verdict on them, ABI-encoded, in hex.
//!
//!   oracle fuzz LOGN SEED                  a signed case, then one mutation; SEED: 32 bytes
//!   oracle check LOGN KEY SIG CTX OID MSG  the verdict on these (hex; "0x" when empty)
//!   oracle sign LOGN SEED CTX OID MSG      a key from SEED and its signature over MSG
//!
//! fuzz prints (bytes key, bytes signature, bytes context, bytes hash identifier, bytes message,
//! bytes preimage, uint256 verdict, bool prehashed): the message is SHA-256(preimage) when
//! prehashed. check prints (uint256 verdict), sign (bytes key, bytes signature). LOGN: 9 or 10.
//!
//! Verdicts: 0 rejected, 1 accepted, 2 InvalidKey (a key of another degree too), 3 ContextTooLong,
//! 4 InvalidExternalMu.
const std = @import("std");
const falcon = @import("fn_dsa");

const Shake256 = std.crypto.hash.sha3.Shake256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha3_256 = std.crypto.hash.sha3.Sha3_256;
const HashIdentifier = falcon.HashIdentifier;
const key_capacity = falcon.verifyingKeySize(falcon.logn_1024) + 8;
const signature_capacity = falcon.signatureSize(falcon.logn_1024) + 8;
const capacity = 4096;

const Verdict = enum(u8) { rejected, accepted, invalid_key, context_too_long, invalid_external_mu };

/// The pre-hashes of `HashIdentifier`, with their digest lengths.
const prehashes = [_]struct { id: HashIdentifier, digest_size: usize }{
    .{ .id = HashIdentifier.sha256, .digest_size = 32 },
    .{ .id = HashIdentifier.sha384, .digest_size = 48 },
    .{ .id = HashIdentifier.sha512, .digest_size = 64 },
    .{ .id = HashIdentifier.sha512_256, .digest_size = 32 },
    .{ .id = HashIdentifier.sha3_256, .digest_size = 32 },
    .{ .id = HashIdentifier.sha3_384, .digest_size = 48 },
    .{ .id = HashIdentifier.sha3_512, .digest_size = 64 },
    .{ .id = HashIdentifier.shake128, .digest_size = 32 },
    .{ .id = HashIdentifier.shake256, .digest_size = 64 },
};

const Case = struct {
    logn: u32 = falcon.logn_512,
    key: [key_capacity]u8 = undefined,
    key_len: usize = 0,
    signature: [signature_capacity]u8 = undefined,
    signature_len: usize = 0,
    context: [capacity]u8 = undefined,
    context_len: usize = 0,
    oid: [16]u8 = undefined,
    oid_len: usize = 1,
    message: [capacity]u8 = undefined,
    message_len: usize = 0,
    preimage: [capacity]u8 = undefined,
    preimage_len: usize = 0,
    has_preimage: bool = false,

    fn hashIdentifier(self: *const Case) HashIdentifier {
        return .{ .oid = self.oid[0..self.oid_len] };
    }

    fn setOid(self: *Case, oid: []const u8) void {
        @memcpy(self.oid[0..oid.len], oid);
        self.oid_len = oid.len;
    }

    fn keySize(self: *const Case) usize {
        return falcon.verifyingKeySize(self.logn);
    }

    fn signatureSize(self: *const Case) usize {
        return falcon.signatureSize(self.logn);
    }

    /// message = SHA-256(preimage).
    fn hashPreimage(self: *Case) void {
        Sha256.hash(self.preimage[0..self.preimage_len], self.message[0..32], .{});
        self.message_len = 32;
    }
};

var scratch: falcon.KeygenScratch = undefined;
var signing_key: falcon.SigningKey = undefined;
var case: Case = .{};

fn verdictOf(c: *const Case) Verdict {
    const key = falcon.VerifyingKey.decode(c.key[0..c.key_len]) catch return .invalid_key;
    if (key.logn != c.logn) return .invalid_key;
    if (c.oid_len == 0) return .rejected;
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

/// A key pair of degree `logn` from `seed` into `key`; the signing key in `signing_key`.
fn generate(logn: u32, seed: *const [falcon.seed_size]u8, key: []u8) !void {
    var signing_key_bytes: [falcon.signingKeySize(falcon.logn_1024)]u8 = undefined;
    const signing_key_size = falcon.signingKeySize(logn);
    falcon.generate(logn, seed, signing_key_bytes[0..signing_key_size], key, &scratch);
    try signing_key.init(signing_key_bytes[0..signing_key_size]);
}

fn sign(c: *Case, randomness: *const [falcon.randomness_size]u8) !void {
    c.signature_len = c.signatureSize();
    try signing_key.sign(
        randomness,
        c.context[0..c.context_len],
        c.hashIdentifier(),
        c.message[0..c.message_len],
        c.signature[0..c.signature_len],
    );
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
    const n = @as(usize, 1) << @intCast(c.logn);
    var s2: [1024]i16 = undefined;
    const body = c.signature[41..c.signatureSize()];
    if (!falcon.codec.compressedDecode(body, s2[0..n])) return false;
    for (0..coefficients) |_| {
        const position = takeInt(shake, n);
        const magnitude: i16 = @intCast(takeInt(shake, magnitude_max + 1));
        s2[position] = if (takeInt(shake, 2) == 0) magnitude else -magnitude;
    }
    return falcon.codec.compressedEncode(s2[0..n], body);
}

/// Sets the 14-bit key value `index` (little-endian bit stream after the header) to `value`.
fn setKeyValue(c: *Case, index: usize, value: u16) void {
    for (0..14) |bit| {
        const position = 8 + 14 * index + bit;
        const mask = @as(u8, 1) << @intCast(position % 8);
        if ((value >> @intCast(bit)) & 1 == 1) c.key[position / 8] |= mask else c.key[position / 8] &= ~mask;
    }
}

fn fuzz(logn: u32, seed: *const [32]u8) !void {
    case.logn = logn;
    var shake = Shake256.init(.{});
    shake.update("solidity oracle");
    shake.update(&.{@intCast(logn)});
    shake.update(seed);
    var keygen_seed: [falcon.seed_size]u8 = undefined;
    var randomness: [falcon.randomness_size]u8 = undefined;
    shake.squeeze(&keygen_seed);
    shake.squeeze(&randomness);
    case.context_len = takeInt(&shake, 4) * takeInt(&shake, 64);
    shake.squeeze(case.context[0..case.context_len]);
    case.message_len = takeInt(&shake, 3) * takeInt(&shake, 300);
    shake.squeeze(case.message[0..case.message_len]);
    case.preimage_len = 0;
    case.has_preimage = false;
    switch (takeInt(&shake, 4)) {
        // Raw; a quarter of them in the ERC-7913 shape (empty context, 32-byte message).
        0 => {
            case.setOid(&.{0});
            if (takeInt(&shake, 4) == 0) {
                case.context_len = 0;
                case.message_len = 32;
                shake.squeeze(case.message[0..32]);
            }
        },
        // SHA-256 of a preimage, computed here.
        1 => {
            case.has_preimage = true;
            case.preimage_len = case.message_len;
            @memcpy(case.preimage[0..case.preimage_len], case.message[0..case.message_len]);
            case.hashPreimage();
            case.setOid(HashIdentifier.sha256.oid);
        },
        // Any pre-hash: a digest of its length (its value does not matter here).
        2 => {
            const prehash = prehashes[takeInt(&shake, prehashes.len)];
            case.setOid(prehash.id.oid);
            case.message_len = prehash.digest_size;
            shake.squeeze(case.message[0..case.message_len]);
        },
        else => {
            case.setOid(&.{0xFE});
            case.message_len = 64;
            shake.squeeze(case.message[0..64]);
        },
    }
    case.key_len = case.keySize();
    try generate(logn, &keygen_seed, case.key[0..case.key_len]);
    try sign(&case, &randomness);
    const signature_size = case.signatureSize();
    switch (takeInt(&shake, 22)) {
        0 => {},
        1 => flipBit(case.signature[0..case.signature_len], &shake),
        2 => flipBit(case.key[1..case.key_len], &shake),
        3 => if (case.context_len > 0 and takeInt(&shake, 2) == 0) flipBit(case.context[0..case.context_len], &shake) else {
            case.context[case.context_len] = @truncate(takeInt(&shake, 256));
            case.context_len += 1;
        },
        4 => if (case.has_preimage) {
            // The preimage changes, its digest with it.
            if (case.preimage_len > 0 and takeInt(&shake, 2) == 0) flipBit(case.preimage[0..case.preimage_len], &shake) else {
                case.preimage[case.preimage_len] = @truncate(takeInt(&shake, 256));
                case.preimage_len += 1;
            }
            case.hashPreimage();
        } else if (case.message_len > 0 and takeInt(&shake, 2) == 0) flipBit(case.message[0..case.message_len], &shake) else {
            case.message[case.message_len] = @truncate(takeInt(&shake, 256));
            case.message_len += 1;
        },
        5 => {
            var other_seed: [falcon.seed_size]u8 = undefined;
            shake.squeeze(&other_seed);
            try generate(logn, &other_seed, case.key[0..case.key_len]);
        },
        6 => case.signature[0] = @truncate(takeInt(&shake, 256)),
        7 => case.key[0] = @truncate(takeInt(&shake, 256)),
        8 => _ = reencode(&case, &shake, 1 + takeInt(&shake, 200), 840),
        9 => shake.squeeze(case.signature[41 + takeInt(&shake, signature_size - 41) .. signature_size]),
        10 => if (takeInt(&shake, 2) == 0) {
            case.signature_len -= 1 + takeInt(&shake, 8);
        } else {
            case.signature_len += 1 + takeInt(&shake, 8);
        },
        11 => {
            const zeros = [_]i16{0} ** 1024;
            const n = @as(usize, 1) << @intCast(logn);
            _ = falcon.codec.compressedEncode(zeros[0..n], case.signature[41..signature_size]);
        },
        12 => if (takeInt(&shake, 2) == 0) {
            const key = try falcon.VerifyingKey.decode(case.key[0..case.key_len]);
            var mu: [64]u8 = undefined;
            if (case.hashIdentifier().isExternalMu()) {
                @memcpy(&mu, case.message[0..64]);
            } else {
                falcon.hash.computeMu(&key.hashed_key, case.context[0..case.context_len], case.hashIdentifier(), case.message[0..case.message_len], &mu);
            }
            @memcpy(case.message[0..64], &mu);
            case.message_len = 64;
            case.setOid(&.{0xFE});
            case.has_preimage = false;
        } else {
            case.setOid(&.{0xFE});
            case.message_len = takeInt(&shake, 130);
            case.has_preimage = false;
        },
        13 => {
            case.context_len = 256 + takeInt(&shake, 200);
            shake.squeeze(case.context[0..case.context_len]);
        },
        14 => case.signature[signature_size - 1 - takeInt(&shake, 4)] |= @as(u8, 1) << @intCast(takeInt(&shake, 8)),
        15 => {
            case.has_preimage = false;
            switch (takeInt(&shake, 3)) {
                0 => case.setOid(&.{0}),
                1 => case.setOid(prehashes[takeInt(&shake, prehashes.len)].id.oid),
                else => {
                    case.oid_len = 1 + takeInt(&shake, 15);
                    shake.squeeze(case.oid[0..case.oid_len]);
                },
            }
        },
        // The key's length.
        16 => if (takeInt(&shake, 2) == 0) {
            case.key_len -= 1 + takeInt(&shake, 8);
        } else {
            case.key_len += 1 + takeInt(&shake, 8);
        },
        // A value of h at or above q.
        17 => setKeyValue(&case, takeInt(&shake, @as(usize, 1) << @intCast(logn)), @intCast(12289 + takeInt(&shake, 16384 - 12289))),
        // A key, or a signature, of the other degree.
        18 => {
            const other: u32 = if (logn == falcon.logn_512) falcon.logn_1024 else falcon.logn_512;
            var other_seed: [falcon.seed_size]u8 = undefined;
            shake.squeeze(&other_seed);
            var other_key: [key_capacity]u8 = undefined;
            const other_key_len = falcon.verifyingKeySize(other);
            try generate(other, &other_seed, other_key[0..other_key_len]);
            if (takeInt(&shake, 2) == 0) {
                @memcpy(case.key[0..other_key_len], other_key[0..other_key_len]);
                case.key_len = other_key_len;
            } else {
                case.signature_len = falcon.signatureSize(other);
                try signing_key.sign(&randomness, case.context[0..case.context_len], case.hashIdentifier(), case.message[0..case.message_len], case.signature[0..case.signature_len]);
            }
        },
        // A pre-hash digest of another length, signed: Zig accepts it, verifyPrehashed does not.
        19 => {
            const prehash = prehashes[takeInt(&shake, prehashes.len)];
            case.setOid(prehash.id.oid);
            case.has_preimage = false;
            case.message_len = prehash.digest_size + 1 + takeInt(&shake, 8);
            if (takeInt(&shake, 2) == 0) case.message_len = prehash.digest_size - 1 - takeInt(&shake, 8);
            shake.squeeze(case.message[0..case.message_len]);
            try sign(&case, &randomness);
        },
        // An empty or a 255-byte context, signed.
        20 => {
            case.context_len = if (takeInt(&shake, 2) == 0) 0 else 255;
            shake.squeeze(case.context[0..case.context_len]);
            if (!case.hashIdentifier().isExternalMu()) try sign(&case, &randomness);
        },
        // The signature's s2 with large coefficients near the bound, re-encoded.
        else => _ = reencode(&case, &shake, 1 + takeInt(&shake, 8), 840),
    }
}

fn writeBytes(out: *std.ArrayList(u8), bytes: []const u8) !void {
    try out.appendSlice(std.heap.page_allocator, &word(bytes.len));
    try out.appendSlice(std.heap.page_allocator, bytes);
    const padding = (32 - bytes.len % 32) % 32;
    try out.appendNTimes(std.heap.page_allocator, 0, padding);
}

fn word(value: usize) [32]u8 {
    var bytes: [32]u8 = [_]u8{0} ** 32;
    std.mem.writeInt(u64, bytes[24..32], value, .big);
    return bytes;
}

/// ABI encoding of a tuple of `fields` (bytes) followed by `words` (uint256), printed in hex.
fn emit(fields: []const []const u8, words: []const usize) !void {
    const allocator = std.heap.page_allocator;
    var tails: std.ArrayList(u8) = .empty;
    var head: std.ArrayList(u8) = .empty;
    const head_size = 32 * (fields.len + words.len);
    for (fields) |field| {
        try head.appendSlice(allocator, &word(head_size + tails.items.len));
        try writeBytes(&tails, field);
    }
    for (words) |value| try head.appendSlice(allocator, &word(value));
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

fn hexInto(out: []u8, text: []const u8) !usize {
    const digits = if (std.mem.startsWith(u8, text, "0x")) text[2..] else text;
    if (digits.len / 2 > out.len) return error.TooLong;
    const decoded = try std.fmt.hexToBytes(out, digits);
    return decoded.len;
}

fn parseLogn(text: []const u8) !u32 {
    const logn = try std.fmt.parseInt(u32, text, 10);
    if (logn != falcon.logn_512 and logn != falcon.logn_1024) return error.Usage;
    return logn;
}

pub fn main() !void {
    const args = try std.process.argsAlloc(std.heap.page_allocator);
    if (args.len < 4) return error.Usage;
    const logn = try parseLogn(args[2]);
    if (std.mem.eql(u8, args[1], "fuzz")) {
        var seed: [32]u8 = undefined;
        if (try hexInto(&seed, args[3]) != 32) return error.Usage;
        try fuzz(logn, &seed);
        try emit(&.{
            case.key[0..case.key_len],
            case.signature[0..case.signature_len],
            case.context[0..case.context_len],
            case.oid[0..case.oid_len],
            case.message[0..case.message_len],
            case.preimage[0..case.preimage_len],
        }, &.{ @intFromEnum(verdictOf(&case)), @intFromBool(case.has_preimage) });
    } else if (std.mem.eql(u8, args[1], "check")) {
        if (args.len != 8) return error.Usage;
        case.logn = logn;
        case.key_len = try hexInto(&case.key, args[3]);
        case.signature_len = try hexInto(&case.signature, args[4]);
        case.context_len = try hexInto(&case.context, args[5]);
        case.oid_len = try hexInto(&case.oid, args[6]);
        case.message_len = try hexInto(&case.message, args[7]);
        try emit(&.{}, &.{@intFromEnum(verdictOf(&case))});
    } else if (std.mem.eql(u8, args[1], "sign")) {
        if (args.len != 7) return error.Usage;
        case.logn = logn;
        var seed: [32]u8 = undefined;
        if (try hexInto(&seed, args[3]) != 32) return error.Usage;
        case.context_len = try hexInto(&case.context, args[4]);
        case.oid_len = try hexInto(&case.oid, args[5]);
        case.message_len = try hexInto(&case.message, args[6]);
        var shake = Shake256.init(.{});
        shake.update("solidity oracle sign");
        shake.update(&seed);
        var keygen_seed: [falcon.seed_size]u8 = undefined;
        var randomness: [falcon.randomness_size]u8 = undefined;
        shake.squeeze(&keygen_seed);
        shake.squeeze(&randomness);
        case.key_len = case.keySize();
        try generate(logn, &keygen_seed, case.key[0..case.key_len]);
        try sign(&case, &randomness);
        try emit(&.{ case.key[0..case.key_len], case.signature[0..case.signature_len] }, &.{});
    } else return error.Usage;
}
