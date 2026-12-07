//! C ABI over the falcon module; mirrored by include/fn_dsa.h.

const std = @import("std");
const builtin = @import("builtin");
const falcon = @import("fn_dsa");

const SigningKey = falcon.SigningKey;
const VerifyingKey = falcon.VerifyingKey;
const HashIdentifier = falcon.HashIdentifier;

pub const status_ok: c_int = 0;
pub const status_invalid_argument: c_int = -1;
pub const status_buffer_length: c_int = -2;
pub const status_alignment: c_int = -3;
pub const status_not_decoded: c_int = -4;
pub const status_invalid_signing_key: c_int = -5;
pub const status_invalid_verifying_key: c_int = -6;
pub const status_invalid_signature: c_int = -7;
pub const status_context_too_long: c_int = -8;
pub const status_invalid_message: c_int = -9;
pub const status_signing_failed: c_int = -10;
pub const status_fault_detected: c_int = -11;

pub const decoded_signing_key_size: usize = 122880;
pub const decoded_verifying_key_size: usize = 4096;
pub const keygen_scratch_size: usize = 49152;
pub const storage_alignment: usize = 8;

pub const signing_key_magic: u64 = 0x5f59454b4e474953;
pub const verifying_key_magic: u64 = 0x5f59454b59524556;

pub const DecodedSigningKey = struct {
    magic: u64,
    key: SigningKey,
};

pub const DecodedVerifyingKey = struct {
    magic: u64,
    key: VerifyingKey,
};

comptime {
    std.debug.assert(@sizeOf(DecodedSigningKey) <= decoded_signing_key_size);
    std.debug.assert(@sizeOf(DecodedVerifyingKey) <= decoded_verifying_key_size);
    std.debug.assert(@sizeOf(falcon.KeygenScratch) <= keygen_scratch_size);
    std.debug.assert(@alignOf(DecodedSigningKey) <= storage_alignment);
    std.debug.assert(@alignOf(DecodedVerifyingKey) <= storage_alignment);
    std.debug.assert(@alignOf(falcon.KeygenScratch) <= storage_alignment);
}

fn supported(logn: u32) bool {
    return logn == falcon.logn_512 or logn == falcon.logn_1024;
}

fn aligned(address: *const anyopaque) bool {
    return @intFromPtr(address) % storage_alignment == 0;
}

/// A NULL pointer is accepted only for an empty buffer.
fn input(pointer: ?[*]const u8, length: usize) ?[]const u8 {
    if (length == 0) return &.{};
    const start = pointer orelse return null;
    return start[0..length];
}

fn output(pointer: ?[*]u8, length: usize) ?[]u8 {
    if (length == 0) return &.{};
    const start = pointer orelse return null;
    return start[0..length];
}

pub fn hashIdentifier(id: u32) ?HashIdentifier {
    return switch (id) {
        0x00 => .raw,
        0x01 => .sha256,
        0x02 => .sha384,
        0x03 => .sha512,
        0x06 => .sha512_256,
        0x08 => .sha3_256,
        0x09 => .sha3_384,
        0x0A => .sha3_512,
        0x0B => .shake128,
        0x0C => .shake256,
        0xFE => .external_mu,
        else => null,
    };
}

fn degreeLogOfSigningKey(bytes: []const u8) ?u32 {
    if (bytes.len == falcon.signingKeySize(falcon.logn_512)) return falcon.logn_512;
    if (bytes.len == falcon.signingKeySize(falcon.logn_1024)) return falcon.logn_1024;
    return null;
}

fn degreeLogOfVerifyingKey(bytes: []const u8) ?u32 {
    if (bytes.len == falcon.verifyingKeySize(falcon.logn_512)) return falcon.logn_512;
    if (bytes.len == falcon.verifyingKeySize(falcon.logn_1024)) return falcon.logn_1024;
    return null;
}

export fn falcon_signing_key_size(logn: u32) usize {
    return if (supported(logn)) falcon.signingKeySize(logn) else 0;
}

export fn falcon_verifying_key_size(logn: u32) usize {
    return if (supported(logn)) falcon.verifyingKeySize(logn) else 0;
}

export fn falcon_signature_size(logn: u32) usize {
    return if (supported(logn)) falcon.signatureSize(logn) else 0;
}

export fn falcon_keygen(
    logn: u32,
    seed: ?*const [falcon.seed_size]u8,
    signing_key_pointer: ?[*]u8,
    signing_key_length: usize,
    verifying_key_pointer: ?[*]u8,
    verifying_key_length: usize,
    scratch_pointer: ?*anyopaque,
    scratch_length: usize,
) c_int {
    if (!supported(logn)) return status_invalid_argument;
    const seed_bytes = seed orelse return status_invalid_argument;
    const signing_key = output(signing_key_pointer, signing_key_length) orelse return status_invalid_argument;
    const verifying_key = output(verifying_key_pointer, verifying_key_length) orelse return status_invalid_argument;
    const scratch_storage = scratch_pointer orelse return status_invalid_argument;
    if (!aligned(scratch_storage)) return status_alignment;
    if (scratch_length < keygen_scratch_size) return status_buffer_length;
    if (signing_key.len != falcon.signingKeySize(logn)) return status_buffer_length;
    if (verifying_key.len != falcon.verifyingKeySize(logn)) return status_buffer_length;
    const scratch: *falcon.KeygenScratch = @ptrCast(@alignCast(scratch_storage));
    falcon.generate(logn, seed_bytes, signing_key, verifying_key, scratch);
    // generate wipes it too; wiped here as well, where formal/cbmc checks it with generate stubbed.
    std.crypto.secureZero(u8, std.mem.asBytes(scratch));
    return status_ok;
}

export fn falcon_signing_key_decode(
    storage: ?*anyopaque,
    storage_length: usize,
    signing_key_pointer: ?[*]const u8,
    signing_key_length: usize,
) c_int {
    const decoded_storage = storage orelse return status_invalid_argument;
    const signing_key = input(signing_key_pointer, signing_key_length) orelse return status_invalid_argument;
    if (!aligned(decoded_storage)) return status_alignment;
    if (storage_length < decoded_signing_key_size) return status_buffer_length;
    const decoded: *DecodedSigningKey = @ptrCast(@alignCast(decoded_storage));
    if (!decodeSigningKey(&decoded.key, signing_key)) {
        clearSigningKey(decoded);
        return status_invalid_signing_key;
    }
    decoded.magic = signing_key_magic;
    return status_ok;
}

fn decodeSigningKey(key: *SigningKey, bytes: []const u8) bool {
    if (degreeLogOfSigningKey(bytes) == null) return false;
    key.init(bytes) catch return false;
    return supported(key.degreeLog());
}

fn clearSigningKey(decoded: *DecodedSigningKey) void {
    std.crypto.secureZero(u8, std.mem.asBytes(decoded));
    std.debug.assert(decoded.magic == 0);
}

export fn falcon_signing_key_clear(storage: ?*anyopaque, storage_length: usize) c_int {
    const decoded_storage = storage orelse return status_invalid_argument;
    if (!aligned(decoded_storage)) return status_alignment;
    if (storage_length < decoded_signing_key_size) return status_buffer_length;
    clearSigningKey(@ptrCast(@alignCast(decoded_storage)));
    return status_ok;
}

fn decodedSigningKey(storage: ?*anyopaque, status: *c_int) ?*DecodedSigningKey {
    const decoded_storage = storage orelse {
        status.* = status_invalid_argument;
        return null;
    };
    if (!aligned(decoded_storage)) {
        status.* = status_alignment;
        return null;
    }
    const decoded: *DecodedSigningKey = @ptrCast(@alignCast(decoded_storage));
    if (decoded.magic != signing_key_magic) {
        status.* = status_not_decoded;
        return null;
    }
    std.debug.assert(supported(decoded.key.degreeLog()));
    return decoded;
}

export fn falcon_signing_key_to_verifying_key(
    storage: ?*const anyopaque,
    verifying_key_pointer: ?[*]u8,
    verifying_key_length: usize,
) c_int {
    var status: c_int = status_ok;
    const decoded = decodedSigningKey(@constCast(storage), &status) orelse return status;
    const verifying_key = output(verifying_key_pointer, verifying_key_length) orelse return status_invalid_argument;
    decoded.key.toVerifyingKey(verifying_key) catch return status_buffer_length;
    return status_ok;
}

export fn falcon_sign(
    storage: ?*anyopaque,
    randomness: ?*const [falcon.randomness_size]u8,
    context_pointer: ?[*]const u8,
    context_length: usize,
    hash_id: u32,
    message_pointer: ?[*]const u8,
    message_length: usize,
    signature_pointer: ?[*]u8,
    signature_length: usize,
) c_int {
    var status: c_int = status_ok;
    const decoded = decodedSigningKey(storage, &status) orelse return status;
    const signature = output(signature_pointer, signature_length) orelse return status_invalid_argument;
    if (signature.len != decoded.key.signatureLength()) return status_buffer_length;
    status = signChecked(&decoded.key, randomness, context_pointer, context_length, hash_id, message_pointer, message_length, signature);
    if (status != status_ok) @memset(signature, 0);
    return status;
}

fn signChecked(
    key: *SigningKey,
    randomness: ?*const [falcon.randomness_size]u8,
    context_pointer: ?[*]const u8,
    context_length: usize,
    hash_id: u32,
    message_pointer: ?[*]const u8,
    message_length: usize,
    signature: []u8,
) c_int {
    const randomness_bytes = randomness orelse return status_invalid_argument;
    const context = input(context_pointer, context_length) orelse return status_invalid_argument;
    const message = input(message_pointer, message_length) orelse return status_invalid_argument;
    const id = hashIdentifier(hash_id) orelse return status_invalid_argument;
    key.sign(randomness_bytes, context, id, message, signature) catch |err| return switch (err) {
        error.InvalidSignatureLength => status_buffer_length,
        error.ContextTooLong => status_context_too_long,
        error.InvalidMessageRepresentative => status_invalid_message,
        error.SigningFailed => status_signing_failed,
        error.FaultDetected => status_fault_detected,
        error.InvalidSigningKey, error.InvalidVerifyingKeyLength => status_invalid_signing_key,
    };
    return status_ok;
}

export fn falcon_verifying_key_decode(
    storage: ?*anyopaque,
    storage_length: usize,
    verifying_key_pointer: ?[*]const u8,
    verifying_key_length: usize,
) c_int {
    const decoded_storage = storage orelse return status_invalid_argument;
    const verifying_key = input(verifying_key_pointer, verifying_key_length) orelse return status_invalid_argument;
    if (!aligned(decoded_storage)) return status_alignment;
    if (storage_length < decoded_verifying_key_size) return status_buffer_length;
    const decoded: *DecodedVerifyingKey = @ptrCast(@alignCast(decoded_storage));
    decoded.magic = 0;
    decoded.key = decodeVerifyingKey(verifying_key) orelse return status_invalid_verifying_key;
    decoded.magic = verifying_key_magic;
    return status_ok;
}

fn decodeVerifyingKey(bytes: []const u8) ?VerifyingKey {
    if (degreeLogOfVerifyingKey(bytes) == null) return null;
    const key = VerifyingKey.decode(bytes) catch return null;
    if (!supported(key.logn)) return null;
    return key;
}

export fn falcon_verify(
    verifying_key_pointer: ?[*]const u8,
    verifying_key_length: usize,
    signature_pointer: ?[*]const u8,
    signature_length: usize,
    context_pointer: ?[*]const u8,
    context_length: usize,
    hash_id: u32,
    message_pointer: ?[*]const u8,
    message_length: usize,
) c_int {
    const verifying_key = input(verifying_key_pointer, verifying_key_length) orelse return status_invalid_argument;
    const key = decodeVerifyingKey(verifying_key) orelse return status_invalid_verifying_key;
    return verifyChecked(&key, signature_pointer, signature_length, context_pointer, context_length, hash_id, message_pointer, message_length);
}

export fn falcon_verify_decoded(
    storage: ?*const anyopaque,
    signature_pointer: ?[*]const u8,
    signature_length: usize,
    context_pointer: ?[*]const u8,
    context_length: usize,
    hash_id: u32,
    message_pointer: ?[*]const u8,
    message_length: usize,
) c_int {
    const decoded_storage = storage orelse return status_invalid_argument;
    if (!aligned(decoded_storage)) return status_alignment;
    const decoded: *const DecodedVerifyingKey = @ptrCast(@alignCast(decoded_storage));
    if (decoded.magic != verifying_key_magic) return status_not_decoded;
    std.debug.assert(supported(decoded.key.logn));
    return verifyChecked(&decoded.key, signature_pointer, signature_length, context_pointer, context_length, hash_id, message_pointer, message_length);
}

fn verifyChecked(
    key: *const VerifyingKey,
    signature_pointer: ?[*]const u8,
    signature_length: usize,
    context_pointer: ?[*]const u8,
    context_length: usize,
    hash_id: u32,
    message_pointer: ?[*]const u8,
    message_length: usize,
) c_int {
    const signature = input(signature_pointer, signature_length) orelse return status_invalid_argument;
    const context = input(context_pointer, context_length) orelse return status_invalid_argument;
    const message = input(message_pointer, message_length) orelse return status_invalid_argument;
    const id = hashIdentifier(hash_id) orelse return status_invalid_argument;
    const valid = key.verify(signature, context, id, message) catch |err| return switch (err) {
        error.ContextTooLong => status_context_too_long,
        error.InvalidExternalMu => status_invalid_message,
        error.InvalidKey => status_invalid_verifying_key,
    };
    return if (valid) status_ok else status_invalid_signature;
}

pub const BatchItem = extern struct {
    verifying_key: ?[*]const u8,
    verifying_key_length: usize,
    decoded_verifying_key: ?*const anyopaque,
    signature: ?[*]const u8,
    signature_length: usize,
    context: ?[*]const u8,
    context_length: usize,
    message: ?[*]const u8,
    message_length: usize,
    hash_id: u32,
};

comptime {
    std.debug.assert(@offsetOf(BatchItem, "hash_id") == 9 * @sizeOf(usize));
    std.debug.assert(@sizeOf(BatchItem) == 10 * @sizeOf(usize));
}

const BatchTask = struct {
    items: []const BatchItem,
    results: []u8,

    pub fn process(self: BatchTask, start: usize, end: usize) void {
        std.debug.assert(start <= end and end <= self.items.len);
        for (self.items[start..end], self.results[start..end]) |*item, *result| {
            result.* = @intFromBool(verifyBatchItem(item) == status_ok);
        }
    }
};

fn verifyBatchItem(item: *const BatchItem) c_int {
    if (item.decoded_verifying_key) |storage| {
        return falcon_verify_decoded(storage, item.signature, item.signature_length, item.context, item.context_length, item.hash_id, item.message, item.message_length);
    }
    return falcon_verify(item.verifying_key, item.verifying_key_length, item.signature, item.signature_length, item.context, item.context_length, item.hash_id, item.message, item.message_length);
}

comptime {
    if (!builtin.single_threaded) @export(&falcon_verify_batch, .{ .name = "falcon_verify_batch" });
}

fn falcon_verify_batch(
    items_pointer: ?[*]const BatchItem,
    count: usize,
    results_pointer: ?[*]u8,
    workers: c_uint,
) callconv(.c) c_int {
    if (count == 0) return status_ok;
    const items = (items_pointer orelse return status_invalid_argument)[0..count];
    const results = (results_pointer orelse return status_invalid_argument)[0..count];
    const task: BatchTask = .{ .items = items, .results = results };
    const worker_count: u32 = @intCast(@min(workers, falcon.batch.workers_max));
    falcon.batch.forEachRange(task, count, .{ .workers = worker_count });
    return status_ok;
}
