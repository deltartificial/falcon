//! One simulated case: inputs drawn from the case stream, then the key, signing and rejection
//! properties.
const std = @import("std");
const falcon = @import("fn_dsa");
const report = @import("report.zig");
const decoders = @import("decoders.zig");

const params = falcon.params;
const Prng = falcon.prng.Prng;
const HashIdentifier = falcon.HashIdentifier;
const expect = report.expect;

pub const message_size_max: usize = 1024;
const signature_flips: usize = 16;
const key_flips: usize = 8;
const decoder_inputs_per_kind: usize = 8;
const round_trips_per_kind: usize = 4;

pub const Identifier = struct { id: HashIdentifier, size: ?usize };

/// The raw identifier takes a message of any size, the others a digest (or μ) of fixed size.
pub const identifiers = [_]Identifier{
    .{ .id = .raw, .size = null },
    .{ .id = .external_mu, .size = params.mu_size },
    .{ .id = .sha256, .size = 32 },
    .{ .id = .sha384, .size = 48 },
    .{ .id = .sha512, .size = 64 },
    .{ .id = .sha512_256, .size = 32 },
    .{ .id = .sha3_256, .size = 32 },
    .{ .id = .sha3_384, .size = 48 },
    .{ .id = .sha3_512, .size = 64 },
    .{ .id = .shake128, .size = 32 },
    .{ .id = .shake256, .size = 64 },
};

pub const Input = struct {
    logn: u32,
    keygen_seed: [params.seed_size]u8,
    randomness: [falcon.randomness_size]u8,
    other_randomness: [falcon.randomness_size]u8,
    context_buffer: [params.context_size_max]u8,
    context_size: usize,
    identifier: usize,
    message_buffer: [message_size_max]u8,
    message_size: usize,

    pub fn context(self: *const Input) []const u8 {
        return self.context_buffer[0..self.context_size];
    }

    pub fn message(self: *const Input) []const u8 {
        return self.message_buffer[0..self.message_size];
    }

    pub fn id(self: *const Input) HashIdentifier {
        return identifiers[self.identifier].id;
    }
};

/// The stream of case `index` under `seed`: SHAKE256("falcon-dst" || seed u64 LE || index u32 LE).
pub fn stream(seed: u64, index: u32) Prng {
    var bytes: [10 + 8 + 4]u8 = undefined;
    @memcpy(bytes[0..10], "falcon-dst");
    std.mem.writeInt(u64, bytes[10..18], seed, .little);
    std.mem.writeInt(u32, bytes[18..22], index, .little);
    return Prng.init(&bytes);
}

/// Consecutive cases walk through every degree, from an offset given by the seed.
pub fn lognOf(seed: u64, index: u32) u32 {
    const degrees = params.logn_max - params.logn_min + 1;
    return params.logn_min + @as(u32, @intCast((seed % degrees + index % degrees) % degrees));
}

pub fn below(prng: *Prng, bound: usize) usize {
    std.debug.assert(bound > 0);
    return @intCast(prng.nextU64() % bound);
}

pub fn draw(prng: *Prng, logn: u32, input: *Input) void {
    input.logn = logn;
    prng.nextBytes(&input.keygen_seed);
    prng.nextBytes(&input.randomness);
    prng.nextBytes(&input.other_randomness);
    input.context_size = below(prng, params.context_size_max + 1);
    prng.nextBytes(input.context_buffer[0..input.context_size]);
    input.identifier = below(prng, identifiers.len);
    input.message_size = identifiers[input.identifier].size orelse below(prng, message_size_max + 1);
    prng.nextBytes(input.message_buffer[0..input.message_size]);
}

pub const Buffers = struct {
    signing_key: [params.signingKeySize(params.logn_max)]u8,
    verifying_key: [params.verifyingKeySize(params.logn_max)]u8,
    signature: [params.signatureSize(params.logn_max)]u8,
    other_signature: [params.signatureSize(params.logn_max)]u8,
    scratch_signature: [params.signatureSize(params.logn_max) + 1]u8,
    scratch_key: [params.verifyingKeySize(params.logn_max) + 1]u8,
};

pub const State = struct {
    prng: *Prng,
    input: *const Input,
    stats: *report.Stats,
    key: *falcon.SigningKey,
    copy: *falcon.SigningKey,
    scratch: *falcon.KeygenScratch,
    buffers: *Buffers,

    pub fn signingKey(self: *const State) []u8 {
        return self.buffers.signing_key[0..params.signingKeySize(self.input.logn)];
    }

    pub fn verifyingKey(self: *const State) []u8 {
        return self.buffers.verifying_key[0..params.verifyingKeySize(self.input.logn)];
    }

    pub fn signature(self: *const State) []u8 {
        return self.buffers.signature[0..params.signatureSize(self.input.logn)];
    }

    /// An altered input was accepted: tolerated (and counted) only at the weak degrees.
    pub fn rejected(self: *const State, accepted: bool, comptime what: []const u8) report.PropertyError!void {
        if (!accepted) {
            self.stats.rejections += 1;
            return;
        }
        if (self.input.logn <= report.weak_logn_max) {
            self.stats.weak_acceptances += 1;
            return;
        }
        return report.fail("verify accepted " ++ what, .{});
    }

    /// An altered input that no degree may accept.
    pub fn rejectedAlways(self: *const State, accepted: bool, comptime what: []const u8) report.PropertyError!void {
        try expect(!accepted, "verify accepted " ++ what, .{});
        self.stats.rejections += 1;
    }
};

pub fn keys(state: *const State) report.PropertyError!void {
    const input = state.input;
    const signing_key = state.signingKey();
    const verifying_key = state.verifyingKey();
    falcon.generate(input.logn, &input.keygen_seed, signing_key, verifying_key, state.scratch);
    state.key.init(signing_key) catch |err| return report.fail("init of a generated key: {s}", .{@errorName(err)});
    try expect(state.key.degreeLog() == input.logn, "degreeLog", .{});
    try expect(state.key.signatureLength() == params.signatureSize(input.logn), "signatureLength", .{});
    try expect(state.key.verifyingKeyLength() == verifying_key.len, "verifyingKeyLength", .{});
    var derived: [params.verifyingKeySize(params.logn_max)]u8 = undefined;
    state.key.toVerifyingKey(derived[0..verifying_key.len]) catch return report.fail("toVerifyingKey", .{});
    try expect(std.mem.eql(u8, derived[0..verifying_key.len], verifying_key), "toVerifyingKey differs from keygen", .{});
    try expect(state.key.toVerifyingKey(derived[0 .. verifying_key.len - 1]) == error.InvalidVerifyingKeyLength, "toVerifyingKey took a short buffer", .{});
    try expect(try decoders.signingKey(signing_key) == .accepted, "generated signing key rejected", .{});
    try expect(try decoders.verifyingKey(verifying_key) == .accepted, "generated verifying key rejected", .{});
    state.copy.* = falcon.SigningKey.decode(signing_key) catch return report.fail("decode of a generated key", .{});
}

fn verifies(verifying_key: []const u8, signature: []const u8, context: []const u8, id: HashIdentifier, message: []const u8) bool {
    const key = falcon.VerifyingKey.decode(verifying_key) catch return false;
    return key.verify(signature, context, id, message) catch false;
}

pub fn signatures(state: *const State) report.PropertyError!void {
    const input = state.input;
    const signature = state.signature();
    const other = state.buffers.other_signature[0..signature.len];
    const vk = state.verifyingKey();
    try sign(state.key, &input.randomness, input, signature);
    try expect(verifies(vk, signature, input.context(), input.id(), input.message()), "signature does not verify", .{});
    try sign(state.key, &input.randomness, input, other);
    try expect(std.mem.eql(u8, signature, other), "signing is not deterministic", .{});
    try sign(state.copy, &input.randomness, input, other);
    try expect(std.mem.eql(u8, signature, other), "decoded key signs differently", .{});
    try sign(state.key, &input.other_randomness, input, other);
    try expect(!std.mem.eql(u8, signature, other), "other randomness gives the same signature", .{});
    try expect(verifies(vk, other, input.context(), input.id(), input.message()), "second signature does not verify", .{});
    state.stats.signatures += 4;
    const scratch = state.buffers.scratch_signature[0 .. signature.len + 1];
    try expect(state.key.sign(&input.randomness, input.context(), input.id(), input.message(), scratch) == error.InvalidSignatureLength, "sign took a long buffer", .{});
    var long_context: [params.context_size_max + 1]u8 = @splat(0);
    try expect(state.key.sign(&input.randomness, &long_context, input.id(), input.message(), other) == error.ContextTooLong, "sign took a long context", .{});
}

fn sign(key: *falcon.SigningKey, randomness: *const [falcon.randomness_size]u8, input: *const Input, out: []u8) report.PropertyError!void {
    key.sign(randomness, input.context(), input.id(), input.message(), out) catch |err|
        return report.fail("sign: {s}", .{@errorName(err)});
}

pub fn rejections(state: *const State) report.PropertyError!void {
    try signatureFlips(state);
    try keyFlips(state);
    try lengthsAndHeaders(state);
    try otherInputs(state);
}

fn signatureFlips(state: *const State) report.PropertyError!void {
    const input = state.input;
    const signature = state.signature();
    const altered = state.buffers.scratch_signature[0..signature.len];
    const vk = state.verifyingKey();
    for (0..signature_flips) |_| {
        @memcpy(altered, signature);
        const bit = below(state.prng, signature.len * 8);
        altered[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        try state.rejected(verifies(vk, altered, input.context(), input.id(), input.message()), "a signature with a flipped bit");
    }
}

fn keyFlips(state: *const State) report.PropertyError!void {
    const input = state.input;
    const vk = state.verifyingKey();
    const altered = state.buffers.scratch_key[0..vk.len];
    for (0..key_flips) |_| {
        @memcpy(altered, vk);
        const bit = below(state.prng, vk.len * 8);
        altered[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        if (bit < 8) {
            try expect(std.meta.isError(falcon.VerifyingKey.decode(altered)), "verifying key with a flipped header bit decoded", .{});
        }
        const accepted = verifies(altered, state.signature(), input.context(), input.id(), input.message());
        if (accepted and equivalentKey(state, altered)) {
            state.stats.equivalent_keys += 1;
            continue;
        }
        try state.rejected(accepted, "under a verifying key with a flipped bit");
    }
}

/// With external μ the key's hash does not enter verification, and the verifying key holds h in
/// NTT form: a changed slot j where NTT(s2) is zero leaves s2·h, so the signature, unchanged.
fn equivalentKey(state: *const State, altered: []const u8) bool {
    if (!state.input.id().isExternalMu()) return false;
    const logn = state.input.logn;
    const n = params.degree(logn);
    const mq = falcon.mq;
    var h: [params.n_max]u16 = undefined;
    var other: [params.n_max]u16 = undefined;
    _ = falcon.codec.modqDecode(state.verifyingKey()[1..], h[0..n]) orelse return false;
    _ = falcon.codec.modqDecode(altered[1..], other[0..n]) orelse return false;
    var s2: [params.n_max]i16 = undefined;
    if (!falcon.codec.compressedDecode(state.signature()[1 + params.nonce_size ..], s2[0..n])) return false;
    var transformed: [params.n_max]u16 = undefined;
    mq.signedToExternal(logn, s2[0..n], transformed[0..n]);
    mq.externalToInternal(logn, transformed[0..n]);
    mq.toNtt(logn, transformed[0..n]);
    mq.internalToExternal(logn, transformed[0..n]);
    for (h[0..n], other[0..n], transformed[0..n]) |x, y, slot| {
        if (x != y and slot != 0) return false;
    }
    return true;
}

fn lengthsAndHeaders(state: *const State) report.PropertyError!void {
    const input = state.input;
    const signature = state.signature();
    const vk = state.verifyingKey();
    const altered = state.buffers.scratch_signature[0 .. signature.len + 1];
    const context = input.context();
    const id = input.id();
    const message = input.message();
    const short = below(state.prng, signature.len);
    try state.rejectedAlways(verifies(vk, signature[0..short], context, id, message), "a truncated signature");
    @memcpy(altered[0..signature.len], signature);
    altered[signature.len] = 0;
    try state.rejectedAlways(verifies(vk, altered, context, id, message), "a signature extended by a zero byte");
    altered[0] = state.prng.nextU8();
    if (altered[0] == signature[0]) altered[0] +%= 1;
    try state.rejectedAlways(verifies(vk, altered[0..signature.len], context, id, message), "a signature with a wrong header");
    const key_altered = state.buffers.scratch_key[0 .. vk.len + 1];
    @memcpy(key_altered[0..vk.len], vk);
    key_altered[0] = state.prng.nextU8();
    if (key_altered[0] == vk[0]) key_altered[0] +%= 1;
    try expect(std.meta.isError(falcon.VerifyingKey.decode(key_altered[0..vk.len])), "verifying key with a wrong header decoded", .{});
    key_altered[0] = vk[0] ^ headerKindBit(state.prng);
    try expect(std.meta.isError(falcon.VerifyingKey.decode(key_altered[0..vk.len])), "verifying key with a wrong kind decoded", .{});
    @memcpy(key_altered[0..vk.len], vk);
    try expect(std.meta.isError(falcon.VerifyingKey.decode(key_altered[0..vk.len -| 1])), "truncated verifying key decoded", .{});
    try expect(std.meta.isError(falcon.VerifyingKey.decode(key_altered)), "extended verifying key decoded", .{});
    const sk = state.signingKey();
    const header = sk[0];
    defer sk[0] = header;
    sk[0] = state.prng.nextU8();
    if (sk[0] == header) sk[0] +%= 1;
    try expect(std.meta.isError(state.copy.init(sk)), "signing key with a wrong header decoded", .{});
    sk[0] = header ^ headerKindBit(state.prng);
    try expect(std.meta.isError(state.copy.init(sk)), "signing key with a wrong kind decoded", .{});
    state.stats.rejections += 6;
}

/// One bit of the key kind, the high nibble of a header byte.
fn headerKindBit(prng: *Prng) u8 {
    return @as(u8, 0x10) << @intCast(prng.nextU8() % 4);
}

fn otherInputs(state: *const State) report.PropertyError!void {
    const input = state.input;
    const signature = state.signature();
    const vk = state.verifyingKey();
    const id = input.id();
    var context: [params.context_size_max + 1]u8 = undefined;
    var message: [message_size_max + 1]u8 = undefined;
    @memcpy(message[0..input.message_size], input.message());
    message[input.message_size] = state.prng.nextU8();
    try state.rejected(verifies(vk, signature, input.context(), id, message[0 .. input.message_size + 1]), "a longer message");
    if (input.message_size > 0) {
        const bit = below(state.prng, input.message_size * 8);
        message[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        try state.rejected(verifies(vk, signature, input.context(), id, message[0..input.message_size]), "another message");
    }
    if (!id.isExternalMu()) {
        @memcpy(context[0..input.context_size], input.context());
        if (input.context_size > 0) {
            const bit = below(state.prng, input.context_size * 8);
            context[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
            try state.rejected(verifies(vk, signature, context[0..input.context_size], id, input.message()), "another context");
        }
        const size = if (input.context_size < params.context_size_max) input.context_size + 1 else input.context_size - 1;
        @memcpy(context[0..input.context_size], input.context());
        context[input.context_size] = 0;
        try state.rejected(verifies(vk, signature, context[0..size], id, input.message()), "a context of another length");
    }
    const other = (input.identifier + 1 + below(state.prng, identifiers.len - 1)) % identifiers.len;
    try state.rejected(verifies(vk, signature, input.context(), identifiers[other].id, input.message()), "another hash identifier");
    const key = falcon.VerifyingKey.decode(vk) catch return report.fail("verifying key", .{});
    @memset(&context, 0);
    try expect(key.verify(signature, &context, id, input.message()) == error.ContextTooLong, "verify took a long context", .{});
}

pub fn decoderInputs(state: *const State) report.PropertyError!void {
    const logn = state.input.logn;
    const prng = state.prng;
    var bytes: [2 * params.signingKeySize(params.logn_max)]u8 = undefined;
    const sk = state.signingKey();
    const vk = state.verifyingKey();
    const body = state.signature()[1 + params.nonce_size ..];
    const fg_size = params.degree(logn) * params.fgBits(logn) / 8;
    const sources = [_][]const u8{ vk, sk, body, vk[1..], sk[1..][0..fg_size] };
    for (0..decoder_inputs_per_kind) |_| {
        for (sources, 0..) |source, kind| {
            const size = if (prng.nextU8() & 1 == 0) mutate(prng, source, &bytes) else randomBytes(prng, source.len, &bytes);
            const verdict = switch (kind) {
                0 => try decoders.verifyingKey(bytes[0..size]),
                1 => try decoders.signingKey(bytes[0..size]),
                2 => try decoders.compressed(bytes[0..size], logn),
                3 => try decoders.modq(bytes[0..size], logn),
                else => try decoders.trim(bytes[0..size], logn, decoders.trimBits(prng.nextU8(), logn)),
            };
            state.stats.decoder_inputs += 1;
            state.stats.decoder_acceptances += @intFromEnum(verdict);
        }
    }
}

/// Up to four edits of `source` into `out`: bit flips, random bytes, truncation, extension.
pub fn mutate(prng: *Prng, source: []const u8, out: []u8) usize {
    std.debug.assert(out.len >= source.len + 8);
    @memcpy(out[0..source.len], source);
    var size = source.len;
    const edits = 1 + below(prng, 4);
    for (0..edits) |_| {
        switch (prng.nextU8() % 4) {
            0 => if (size > 0) {
                const bit = below(prng, size * 8);
                out[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
            },
            1 => if (size > 0) {
                out[below(prng, size)] = prng.nextU8();
            },
            2 => size -= below(prng, @as(usize, @min(size, 3)) + 1),
            else => if (size < source.len + 4) {
                out[size] = prng.nextU8();
                size += 1;
            },
        }
    }
    return size;
}

fn randomBytes(prng: *Prng, size: usize, out: []u8) usize {
    std.debug.assert(out.len >= size);
    prng.nextBytes(out[0..size]);
    return size;
}

pub fn roundTrips(state: *const State) report.PropertyError!void {
    for (0..round_trips_per_kind) |_| {
        try compressedRoundTrip(state);
        try trimRoundTrip(state);
        try modqRoundTrip(state);
        state.stats.round_trips += 3;
    }
}

/// Coefficients in [-840, 840], the bound itself drawn often, must round trip; -0 (sign bit set on
/// a zero, the low bit of the first byte for coefficient 0) must not decode; 841 must not encode.
fn compressedRoundTrip(state: *const State) report.PropertyError!void {
    const logn = state.input.logn;
    const n = params.degree(logn);
    const bound: i16 = falcon.codec.coefficient_bound;
    var values: [params.n_max]i16 = undefined;
    for (values[0..n]) |*value| {
        value.* = switch (state.prng.nextU8() % 4) {
            0 => if (state.prng.nextU8() & 1 == 0) bound else -bound,
            1 => @as(i16, @intCast(below(state.prng, 2 * @as(usize, bound) + 1))) - bound,
            else => @as(i16, @intCast(below(state.prng, 33))) - 16,
        };
    }
    var bytes: [4 * params.n_max]u8 = undefined;
    try expect(falcon.codec.compressedEncode(values[0..n], &bytes), "compressed encode of in-bound coefficients", .{});
    var decoded: [params.n_max]i16 = undefined;
    try expect(falcon.codec.compressedDecode(&bytes, decoded[0..n]), "compressed decode of an encoding", .{});
    try expect(std.mem.eql(i16, values[0..n], decoded[0..n]), "compressed round trip", .{});
    values[0] = 0;
    try expect(falcon.codec.compressedEncode(values[0..n], &bytes), "compressed encode with a zero", .{});
    bytes[0] |= 1;
    try expect(!falcon.codec.compressedDecode(&bytes, decoded[0..n]), "compressed decode accepted -0", .{});
    const index = below(state.prng, n);
    values[index] = if (state.prng.nextU8() & 1 == 0) bound + 1 else -bound - 1;
    try expect(!falcon.codec.compressedEncode(values[0..n], &bytes), "compressed encode of {d}", .{values[index]});
}

/// Values in (-2^(bits-1), 2^(bits-1)) round trip; -2^(bits-1) must not decode.
fn trimRoundTrip(state: *const State) report.PropertyError!void {
    const n = params.degree(state.input.logn);
    const bits = decoders.trimBits(state.prng.nextU8(), state.input.logn);
    const limit: i16 = @as(i16, 1) << @intCast(bits - 1);
    var values: [params.n_max]i8 = undefined;
    for (values[0..n]) |*value| {
        const extreme = state.prng.nextU8() % 4 == 0;
        const magnitude: i16 = if (extreme) limit - 1 else @intCast(below(state.prng, @intCast(limit)));
        value.* = @intCast(if (state.prng.nextU8() & 1 == 0) magnitude else -magnitude);
    }
    var bytes: [params.n_max]u8 = undefined;
    const written = falcon.codec.trimEncode(values[0..n], bits, &bytes);
    var decoded: [params.n_max]i8 = undefined;
    try expect(falcon.codec.trimDecode(bytes[0..written], decoded[0..n], bits) == written, "trim decode of an encoding", .{});
    try expect(std.mem.eql(i8, values[0..n], decoded[0..n]), "trim round trip", .{});
    values[below(state.prng, n)] = @intCast(-limit);
    _ = falcon.codec.trimEncode(values[0..n], bits, &bytes);
    try expect(falcon.codec.trimDecode(bytes[0..written], decoded[0..n], bits) == null, "trim decoded -2^{d}", .{bits - 1});
}

fn modqRoundTrip(state: *const State) report.PropertyError!void {
    const n = params.degree(state.input.logn);
    var values: [params.n_max]u16 = undefined;
    for (values[0..n]) |*value| {
        value.* = if (state.prng.nextU8() % 4 == 0) params.q - 1 else @intCast(below(state.prng, params.q));
    }
    var bytes: [params.verifyingKeySize(params.logn_max)]u8 = undefined;
    const written = falcon.codec.modqEncode(values[0..n], &bytes);
    var decoded: [params.n_max]u16 = undefined;
    try expect(falcon.codec.modqDecode(bytes[0..written], decoded[0..n]) == written, "modq decode of an encoding", .{});
    try expect(std.mem.eql(u16, values[0..n], decoded[0..n]), "modq round trip", .{});
}
