const std = @import("std");
const params = @import("params.zig");
const codec = @import("codec.zig");
const mq = @import("mq.zig");
const hash = @import("hash.zig");
const fault = @import("fault.zig");
const VerifyingKey = @import("verify.zig").VerifyingKey;
const flr = @import("sign/flr.zig");
const fft = @import("sign/fft.zig");
const sampler_module = @import("sign/sampler.zig");
const Sampler = sampler_module.Sampler;

const Shake256 = @import("shake.zig").Shake256;

pub const randomness_size: usize = 40;
const hashed_signing_key_size: usize = 40;
const signing_key_header: u8 = 0x50;
const verifying_key_header: u8 = 0x00;
const signature_header: u8 = 0x30;
const capital_f_bits: u32 = 8;
const external_mu_oid: u8 = 0xFE;
/// Each attempt fails with probability below 2^-9.5; 27 failures in a row mean the key is invalid.
const attempts_max: u8 = 27;
const inverse_q = flr.scaled(6004310871091074, -66);
const n_max = params.n_max;

pub const Error = error{
    InvalidSigningKey,
    InvalidSignatureLength,
    InvalidVerifyingKeyLength,
    ContextTooLong,
    InvalidMessageRepresentative,
    SigningFailed,
    FaultDetected,
};

/// Decoded signing key with its precomputed FFT basis and signing scratch space.
/// Sized for any degree up to 1024; about 120 kB, so prefer `init` on caller storage.
pub const SigningKey = struct {
    logn: u32,
    f: [n_max]i8,
    g: [n_max]i8,
    capital_f: [n_max]i8,
    capital_g: [n_max]i8,
    verifying_key: [params.verifyingKeySize(params.logn_max)]u8,
    hashed_verifying_key: [params.hashed_key_size]u8,
    hashed_signing_key: [hashed_signing_key_size]u8,
    /// Expected public key, decoded once; every signature is verified against it before release.
    public_key: VerifyingKey,
    /// Basis [[g, -f], [G, -F]] in FFT representation: b00, b01, b10, b11.
    basis: [4 * n_max]f64,
    scratch_i16: [n_max]i16,
    scratch_u16: [2 * n_max]u16,
    scratch: [9 * n_max]f64,

    pub fn decode(bytes: []const u8) Error!SigningKey {
        var key: SigningKey = undefined;
        try key.init(bytes);
        return key;
    }

    /// Decode an encoded signing key in place.
    pub fn init(self: *SigningKey, bytes: []const u8) Error!void {
        if (bytes.len < 1) return error.InvalidSigningKey;
        if (bytes[0] & 0xF0 != signing_key_header) return error.InvalidSigningKey;
        const logn: u32 = bytes[0] & 0x0F;
        if (logn < params.logn_min or logn > params.logn_max) return error.InvalidSigningKey;
        if (bytes.len != params.signingKeySize(logn)) return error.InvalidSigningKey;
        errdefer self.clear();
        self.logn = logn;
        try self.decodeSmallPolynomials(bytes);
        try self.recomputePublicParts();
        try self.decodePublicKey();
        self.computeBasis();
    }

    /// Overwrite the key, its basis and its scratch space with zeros.
    pub fn clear(self: *SigningKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    fn decodeSmallPolynomials(self: *SigningKey, bytes: []const u8) Error!void {
        const n = params.degree(self.logn);
        const bits = params.fgBits(self.logn);
        var offset: usize = 1;
        offset += codec.trimDecode(bytes[offset..], self.f[0..n], bits) orelse return error.InvalidSigningKey;
        offset += codec.trimDecode(bytes[offset..], self.g[0..n], bits) orelse return error.InvalidSigningKey;
        var shake = Shake256.init(.{});
        shake.update(bytes[1..offset]);
        shake.squeeze(&self.hashed_signing_key);
        offset += codec.trimDecode(bytes[offset..], self.capital_f[0..n], capital_f_bits) orelse
            return error.InvalidSigningKey;
        std.debug.assert(offset + params.hashed_key_size == bytes.len);
        @memcpy(&self.hashed_verifying_key, bytes[offset..]);
    }

    /// Decode h from the recomputed verifying key; its hash must match the one carried by the signing key.
    fn decodePublicKey(self: *SigningKey) Error!void {
        const verifying_key = self.verifying_key[0..params.verifyingKeySize(self.logn)];
        self.public_key = VerifyingKey.decode(verifying_key) catch return error.InvalidSigningKey;
        std.debug.assert(self.public_key.logn == self.logn);
        if (!std.mem.eql(u8, &self.public_key.hashed_key, &self.hashed_verifying_key)) {
            return error.InvalidSigningKey;
        }
    }

    /// Recompute G = g*F/f and h = g/f modulo q, then encode the verifying key.
    fn recomputePublicParts(self: *SigningKey) Error!void {
        const logn = self.logn;
        const n = params.degree(logn);
        const h = self.scratch_u16[0..n];
        const w = self.scratch_u16[n .. 2 * n];
        mq.smallToInternal(logn, &self.g, h);
        mq.smallToInternal(logn, &self.f, w);
        mq.toNtt(logn, h);
        mq.toNtt(logn, w);
        if (!mq.divideNtt(logn, h, w)) return error.InvalidSigningKey;
        mq.smallToInternal(logn, &self.capital_f, w);
        mq.toNtt(logn, w);
        mq.multiplyNtt(logn, w, h);

        mq.internalToExternal(logn, h);
        const verifying_key = self.verifying_key[0..params.verifyingKeySize(logn)];
        verifying_key[0] = verifying_key_header + @as(u8, @intCast(logn));
        const written = codec.modqEncode(h, verifying_key[1..]);
        std.debug.assert(written + 1 == verifying_key.len);

        mq.fromNtt(logn, w);
        if (!mq.internalToSmall(logn, w, &self.capital_g)) return error.InvalidSigningKey;
    }

    fn computeBasis(self: *SigningKey) void {
        const logn = self.logn;
        const n = params.degree(logn);
        const b00 = self.basis[0..n];
        const b01 = self.basis[n .. 2 * n];
        const b10 = self.basis[2 * n .. 3 * n];
        const b11 = self.basis[3 * n .. 4 * n];
        fft.setSmall(logn, b01, &self.f);
        fft.setSmall(logn, b00, &self.g);
        fft.setSmall(logn, b11, &self.capital_f);
        fft.setSmall(logn, b10, &self.capital_g);
        fft.forward(logn, b01);
        fft.forward(logn, b00);
        fft.forward(logn, b11);
        fft.forward(logn, b10);
        fft.negate(logn, b01);
        fft.negate(logn, b11);
    }

    pub fn degreeLog(self: *const SigningKey) u32 {
        return self.logn;
    }

    pub fn verifyingKeyLength(self: *const SigningKey) usize {
        return params.verifyingKeySize(self.logn);
    }

    pub fn signatureLength(self: *const SigningKey) usize {
        return params.signatureSize(self.logn);
    }

    /// Write the encoded verifying key; `out` must have exactly the verifying key length.
    pub fn toVerifyingKey(self: *const SigningKey, out: []u8) Error!void {
        const size = params.verifyingKeySize(self.logn);
        if (out.len != size) return error.InvalidVerifyingKeyLength;
        @memcpy(out, self.verifying_key[0..size]);
    }

    /// Sign `message` (raw, or a pre-hash identified by `id`) under `context`.
    /// `randomness` must be 40 fresh random bytes; `signature` must have exactly the signature length.
    /// The signature is verified against the expected public key before it is released; on a
    /// mismatch it is zeroed and `error.FaultDetected` is returned. After `error.SigningFailed`
    /// the buffer is zeroed too: failed attempts may have encoded part of a rejected s2.
    pub fn sign(
        self: *SigningKey,
        randomness: *const [randomness_size]u8,
        context: []const u8,
        id: hash.HashIdentifier,
        message: []const u8,
        signature: []u8,
    ) Error!void {
        return self.signAlong(null, randomness, context, id, message, signature);
    }

    /// `sign`, along the LDL tree of this key when one is given.
    fn signAlong(
        self: *SigningKey,
        tree: ?[]const f64,
        randomness: *const [randomness_size]u8,
        context: []const u8,
        id: hash.HashIdentifier,
        message: []const u8,
        signature: []u8,
    ) Error!void {
        if (signature.len != params.signatureSize(self.logn)) return error.InvalidSignatureLength;
        if (context.len > params.context_size_max) return error.ContextTooLong;
        var mu: [params.mu_size]u8 = undefined;
        if (id.oid.len == 1 and id.oid[0] == external_mu_oid) {
            if (message.len != params.mu_size) return error.InvalidMessageRepresentative;
            @memcpy(&mu, message);
        } else {
            hash.computeMu(&self.hashed_verifying_key, context, id, message, &mu);
        }
        var seed: [randomness_size]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        var shake = Shake256.init(.{});
        defer std.crypto.secureZero(u8, std.mem.asBytes(&shake));
        shake.update(&self.hashed_signing_key);
        shake.update(&mu);
        shake.update(randomness);
        shake.squeeze(&seed);
        if (!self.signWithSeed(tree, &seed, &mu, signature)) {
            @memset(signature, 0);
            return error.SigningFailed;
        }
        if (fault.enabled) fault.inject(.signature, signature);
        if (fault.unhardened) return;
        if (!self.public_key.verifyMu(signature, &mu)) {
            @memset(signature, 0);
            return error.FaultDetected;
        }
    }

    fn signWithSeed(self: *SigningKey, tree: ?[]const f64, seed: *const [randomness_size]u8, mu: *const [params.mu_size]u8, signature: []u8) bool {
        const n = params.degree(self.logn);
        std.debug.assert(signature.len == params.signatureSize(self.logn));
        var sampler_seed: [randomness_size + 1]u8 = undefined;
        defer std.crypto.secureZero(u8, &sampler_seed);
        @memcpy(sampler_seed[0..randomness_size], seed);
        if (fault.enabled) fault.inject(.basis, std.mem.sliceAsBytes(self.basis[0 .. 4 * n]));
        var counter: u8 = 0;
        while (counter < attempts_max) : (counter += 1) {
            sampler_seed[randomness_size] = counter;
            var sampler = Sampler.init(self.logn, &sampler_seed);
            defer std.crypto.secureZero(u8, std.mem.asBytes(&sampler));
            var nonce: [params.nonce_size]u8 = undefined;
            sampler.nextBytes(&nonce);
            const hashed = self.scratch_u16[0..n];
            hash.hashToPoint(&nonce, mu, hashed);
            self.sampleLatticePoint(&sampler, tree, hashed);
            if (sampler.exhausted) continue;
            if (!self.shortVector(hashed)) continue;
            if (fault.enabled) fault.inject(.s2, std.mem.sliceAsBytes(self.scratch_i16[0..n]));
            if (codec.compressedEncode(self.scratch_i16[0..n], signature[1 + params.nonce_size ..])) {
                signature[0] = signature_header + @as(u8, @intCast(self.logn));
                @memcpy(signature[1..][0..params.nonce_size], &nonce);
                return true;
            }
        }
        return false;
    }

    /// Gram matrix of the basis into scratch as g00 g01 g11, followed by b11 b01.
    fn computeGram(self: *SigningKey) void {
        const logn = self.logn;
        const n = params.degree(logn);
        const b00 = self.basis[0..n];
        const b01 = self.basis[n .. 2 * n];
        const b10 = self.basis[2 * n .. 3 * n];
        const b11 = self.basis[3 * n .. 4 * n];
        const g00 = self.scratch[0..n];
        const g01 = self.scratch[n .. 2 * n];
        const g11 = self.scratch[2 * n .. 3 * n];
        const t0 = self.scratch[3 * n .. 4 * n];
        const t1 = self.scratch[4 * n .. 5 * n];

        @memcpy(g00, b00);
        fft.mulOwnAdjoint(logn, g00);
        @memcpy(t0, b01);
        fft.mulOwnAdjoint(logn, t0);
        fft.add(logn, g00, t0);

        @memcpy(g01, b00);
        fft.mulAdjoint(logn, g01, b10);
        @memcpy(t0, b01);
        fft.mulAdjoint(logn, t0, b11);
        fft.add(logn, g01, t0);

        @memcpy(g11, b10);
        fft.mulOwnAdjoint(logn, g11);
        @memcpy(t0, b11);
        fft.mulOwnAdjoint(logn, t0);
        fft.add(logn, g11, t0);

        @memcpy(t0, b11);
        @memcpy(t1, b01);
    }

    /// The LDL tree of the Gram matrix of the basis, into tree.
    fn computeTree(self: *SigningKey, tree: []f64) void {
        const n = params.degree(self.logn);
        self.computeGram();
        sampler_module.buildTree(self.logn, tree, self.scratch[0..n], self.scratch[n .. 2 * n], self.scratch[2 * n .. 3 * n]);
    }

    /// Target (t0, t1) = (hashed, 0) * B^-1 into scratch[3n..5n], from b11 b01 at scratch[3n..5n].
    fn computeTarget(self: *SigningKey, hashed: []const u16) void {
        const logn = self.logn;
        const n = params.degree(logn);
        const b11 = self.scratch[3 * n .. 4 * n];
        const b01 = self.scratch[4 * n .. 5 * n];
        const t0 = self.scratch[5 * n .. 6 * n];
        const t1 = self.scratch[6 * n .. 7 * n];
        for (t0, hashed[0..n]) |*value, coefficient| value.* = @floatFromInt(coefficient);
        fft.forward(logn, t0);
        @memcpy(t1, t0);
        fft.mul(logn, t1, b01);
        fft.mulConst(logn, t1, -inverse_q);
        fft.mul(logn, t0, b11);
        fft.mulConst(logn, t0, inverse_q);
        std.mem.copyForwards(f64, self.scratch[3 * n .. 5 * n], self.scratch[5 * n .. 7 * n]);
    }

    /// Sample a lattice point close to the target; leaves (t0*B, t1*B) in normal form at scratch[4n..6n].
    fn sampleLatticePoint(self: *SigningKey, sampler: *Sampler, tree: ?[]const f64, hashed: []const u16) void {
        const logn = self.logn;
        const n = params.degree(logn);
        const s = &self.scratch;
        if (tree) |ldl_tree| {
            @memcpy(s[3 * n .. 4 * n], self.basis[3 * n .. 4 * n]);
            @memcpy(s[4 * n .. 5 * n], self.basis[n .. 2 * n]);
            self.computeTarget(hashed);
            sampler.fastFourierSampleTree(s[3 * n .. 4 * n], s[4 * n .. 5 * n], ldl_tree, s[5 * n .. 7 * n]);
        } else {
            self.computeGram();
            self.computeTarget(hashed);
            sampler.fastFourierSample(
                s[3 * n .. 4 * n],
                s[4 * n .. 5 * n],
                s[0..n],
                s[n .. 2 * n],
                s[2 * n .. 3 * n],
                s[5 * n .. 9 * n],
            );
        }
        if (fault.enabled) fault.inject(.sampled, std.mem.sliceAsBytes(s[3 * n .. 5 * n]));
        std.mem.copyBackwards(f64, s[4 * n .. 6 * n], s[3 * n .. 5 * n]);
        @memcpy(s[0 .. 4 * n], self.basis[0 .. 4 * n]);
        const b00 = s[0..n];
        const b01 = s[n .. 2 * n];
        const b10 = s[2 * n .. 3 * n];
        const b11 = s[3 * n .. 4 * n];
        const t0 = s[4 * n .. 5 * n];
        const t1 = s[5 * n .. 6 * n];
        const tx = s[6 * n .. 7 * n];
        const ty = s[7 * n .. 8 * n];
        @memcpy(tx, t0);
        @memcpy(ty, t1);
        fft.mul(logn, tx, b00);
        fft.mul(logn, ty, b10);
        fft.add(logn, tx, ty);
        @memcpy(ty, t0);
        fft.mul(logn, ty, b01);
        @memcpy(t0, tx);
        fft.mul(logn, t1, b11);
        fft.add(logn, t1, ty);
        fft.inverse(logn, t0);
        fft.inverse(logn, t1);
    }

    /// Compute s1 = hashed - t0 and s2 = -t1 (into scratch_i16); true when the pair is short enough.
    fn shortVector(self: *SigningKey, hashed: []const u16) bool {
        const n = params.degree(self.logn);
        const t0 = self.scratch[4 * n .. 5 * n];
        const t1 = self.scratch[5 * n .. 6 * n];
        var squared_norm: u32 = 0;
        var overflow: u32 = 0;
        for (hashed[0..n], t0) |coefficient, value| {
            const difference = @as(i32, coefficient) -% @as(i32, @truncate(flr.rint(value)));
            const z: i32 = @as(i16, @truncate(difference));
            squared_norm +%= @bitCast(z * z);
            overflow |= squared_norm;
            overflow |= @bitCast(codec.coefficient_bound - z);
            overflow |= @bitCast(codec.coefficient_bound + z);
        }
        for (self.scratch_i16[0..n], t1) |*s2, value| {
            const sz: i16 = @truncate(0 -% flr.rint(value));
            const z: i32 = sz;
            squared_norm +%= @bitCast(z * z);
            overflow |= squared_norm;
            s2.* = sz;
        }
        squared_norm |= @bitCast(@as(i32, @bitCast(overflow)) >> 31);
        return squared_norm <= mq.squared_norm_bound[self.logn];
    }
};

/// A signing key with the LDL tree of its basis precomputed: signing skips the Gram matrix and
/// its decompositions, with the same signatures. About 90 kB more than `SigningKey` (210 kB in
/// all), so prefer `init` on caller storage.
pub const ExpandedSigningKey = struct {
    key: SigningKey,
    tree: [sampler_module.treeSize(params.logn_max)]f64,

    pub fn decode(bytes: []const u8) Error!ExpandedSigningKey {
        var expanded: ExpandedSigningKey = undefined;
        try expanded.init(bytes);
        return expanded;
    }

    /// Decode an encoded signing key in place and build its tree.
    pub fn init(self: *ExpandedSigningKey, bytes: []const u8) Error!void {
        errdefer self.clear();
        try self.key.init(bytes);
        self.key.computeTree(self.tree[0..sampler_module.treeSize(self.key.logn)]);
    }

    /// Overwrite the key and its tree with zeros.
    pub fn clear(self: *ExpandedSigningKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    /// `SigningKey.sign`, with the same arguments, errors and signatures.
    pub fn sign(
        self: *ExpandedSigningKey,
        randomness: *const [randomness_size]u8,
        context: []const u8,
        id: hash.HashIdentifier,
        message: []const u8,
        signature: []u8,
    ) Error!void {
        const tree = self.tree[0..sampler_module.treeSize(self.key.logn)];
        return self.key.signAlong(tree, randomness, context, id, message, signature);
    }
};

test {
    _ = flr;
    _ = fft;
    _ = @import("sign/sampler.zig");
    _ = @import("sign/kat_test.zig");
}

const keygen = @import("keygen.zig");

var test_scratch: keygen.Scratch = undefined;
var test_key: SigningKey = undefined;

const TestKeyPair = struct {
    signing_key: [params.signingKeySize(params.logn_512)]u8,
    verifying_key: [params.verifyingKeySize(params.logn_512)]u8,
};

fn testKeyPair() TestKeyPair {
    var pair: TestKeyPair = undefined;
    const seed = [_]u8{7} ** params.seed_size;
    keygen.generate(params.logn_512, &seed, &pair.signing_key, &pair.verifying_key, &test_scratch);
    return pair;
}

fn expectFaultDetected(key: *SigningKey) !void {
    const randomness = [_]u8{3} ** randomness_size;
    var signature = [_]u8{0xAA} ** params.signatureSize(params.logn_512);
    try std.testing.expectError(error.FaultDetected, key.sign(&randomness, "", .raw, "message", &signature));
    try std.testing.expect(std.mem.allEqual(u8, &signature, 0));
}

fn expectValidSignature(key: *SigningKey, verifying_key: []const u8) !void {
    const randomness = [_]u8{3} ** randomness_size;
    var signature: [params.signatureSize(params.logn_512)]u8 = undefined;
    try key.sign(&randomness, "", .raw, "message", &signature);
    const public_key = try VerifyingKey.decode(verifying_key);
    try std.testing.expect(try public_key.verify(&signature, "", .raw, "message"));
}

test "a fault in s2 is detected and the signature is zeroed" {
    if (!fault.enabled) return error.SkipZigTest;
    const pair = testKeyPair();
    try test_key.init(&pair.signing_key);
    fault.arm(.{ .site = .s2, .index = 0, .bit = 0 });
    defer _ = fault.disarm();
    try expectFaultDetected(&test_key);
    try std.testing.expect(fault.disarm());
    try expectValidSignature(&test_key, &pair.verifying_key);
}

fn flipBasisBit(key: *SigningKey, index: usize, bit: u6) void {
    std.debug.assert(index < 4 * params.degree(key.logn));
    const bits: *u64 = @ptrCast(&key.basis[index]);
    bits.* ^= @as(u64, 1) << bit;
}

test "a corrupted f or F in the FFT basis is detected" {
    const pair = testKeyPair();
    const n = params.degree(params.logn_512);
    for ([_]usize{ n + 5, 3 * n + 5 }) |index| {
        try test_key.init(&pair.signing_key);
        flipBasisBit(&test_key, index, 52);
        try expectFaultDetected(&test_key);
    }
}

test "a corrupted g or G in the FFT basis still gives a signature valid for the expected key" {
    const pair = testKeyPair();
    const n = params.degree(params.logn_512);
    for ([_]usize{ 5, 2 * n + 5 }) |index| {
        try test_key.init(&pair.signing_key);
        flipBasisBit(&test_key, index, 52);
        try expectValidSignature(&test_key, &pair.verifying_key);
    }
}

test "a corrupted public key in memory fails closed" {
    const pair = testKeyPair();
    try test_key.init(&pair.signing_key);
    test_key.public_key.h[0] ^= 1;
    try expectFaultDetected(&test_key);
}

test "a signing key whose hashed verifying key does not match is rejected" {
    var pair = testKeyPair();
    pair.signing_key[pair.signing_key.len - 1] ^= 1;
    try std.testing.expectError(error.InvalidSigningKey, test_key.init(&pair.signing_key));
}

test "clear zeroes the key, and a failed init leaves it zeroed" {
    const pair = testKeyPair();
    try test_key.init(&pair.signing_key);
    test_key.clear();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&test_key), 0));
    var broken = pair.signing_key;
    broken[broken.len - 1] ^= 1;
    try test_key.init(&pair.signing_key);
    try std.testing.expectError(error.InvalidSigningKey, test_key.init(&broken));
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&test_key), 0));
}
