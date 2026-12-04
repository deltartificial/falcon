//! Checks random-seed vectors from `tools/ref/generate --random LOGN COUNT [LABEL]`:
//! zig build vectors -Doptimize=ReleaseFast -- FILE...
const std = @import("std");
const falcon = @import("falcon");

const Sha3_256 = std.crypto.hash.sha3.Sha3_256;
const line_capacity: usize = 1024;
const message_size: usize = 32;

var scratch: falcon.KeygenScratch = undefined;
var signing_key: falcon.SigningKey = undefined;

const Vector = struct {
    logn: u32,
    index: u32,
    seed: [falcon.seed_size]u8,
    randomness: [falcon.randomness_size]u8,
    message: [message_size]u8,
    digest: [Sha3_256.digest_length]u8,
};

fn parseHex(out: []u8, text: ?[]const u8) !void {
    const bytes = try std.fmt.hexToBytes(out, text orelse return error.MissingField);
    if (bytes.len != out.len) return error.InvalidLength;
}

/// "logn index seed randomness message SHA3-256(signing key || verifying key || signature)".
fn parse(line: []const u8) !Vector {
    var fields = std.mem.tokenizeScalar(u8, line, ' ');
    var vector: Vector = undefined;
    vector.logn = try std.fmt.parseInt(u32, fields.next() orelse return error.MissingField, 10);
    vector.index = try std.fmt.parseInt(u32, fields.next() orelse return error.MissingField, 10);
    if (vector.logn < falcon.params.logn_min or vector.logn > falcon.params.logn_max) return error.InvalidDegree;
    try parseHex(&vector.seed, fields.next());
    try parseHex(&vector.randomness, fields.next());
    try parseHex(&vector.message, fields.next());
    try parseHex(&vector.digest, fields.next());
    if (fields.next() != null) return error.ExtraField;
    return vector;
}

/// Signs raw for an even index and SHA3-256 pre-hashed for an odd one, with an empty context.
fn check(vector: *const Vector) !bool {
    var signing_key_buffer: [falcon.signingKeySize(falcon.logn_1024)]u8 = undefined;
    var verifying_key_buffer: [falcon.verifyingKeySize(falcon.logn_1024)]u8 = undefined;
    var signature_buffer: [falcon.signatureSize(falcon.logn_1024)]u8 = undefined;
    const signing_key_bytes = signing_key_buffer[0..falcon.signingKeySize(vector.logn)];
    const verifying_key_bytes = verifying_key_buffer[0..falcon.verifyingKeySize(vector.logn)];
    const signature = signature_buffer[0..falcon.signatureSize(vector.logn)];
    falcon.generate(vector.logn, &vector.seed, signing_key_bytes, verifying_key_bytes, &scratch);
    try signing_key.init(signing_key_bytes);
    var prehash: [Sha3_256.digest_length]u8 = undefined;
    Sha3_256.hash(&vector.message, &prehash, .{});
    const id: falcon.HashIdentifier = if (vector.index % 2 == 0) .raw else .sha3_256;
    const message: []const u8 = if (vector.index % 2 == 0) &vector.message else &prehash;
    try signing_key.sign(&vector.randomness, "", id, message, signature);
    const verifying_key = try falcon.VerifyingKey.decode(verifying_key_bytes);
    if (!try verifying_key.verify(signature, "", id, message)) return false;
    var digest: [Sha3_256.digest_length]u8 = undefined;
    var sha3 = Sha3_256.init(.{});
    sha3.update(signing_key_bytes);
    sha3.update(verifying_key_bytes);
    sha3.update(signature);
    sha3.final(&digest);
    return std.mem.eql(u8, &digest, &vector.digest);
}

const Counts = struct {
    checked: [falcon.params.logn_max + 1]u64 = @splat(0),
    failed: u64 = 0,
};

fn checkFile(path: []const u8, counts: *Counts, out: *std.Io.Writer) !void {
    var file = try std.fs.cwd().openFile(path, .{});
    defer file.close();
    var buffer: [line_capacity]u8 = undefined;
    var reader = file.reader(&buffer);
    while (try reader.interface.takeDelimiter('\n')) |line| {
        if (line.len == 0) continue;
        const vector = try parse(line);
        counts.checked[vector.logn] += 1;
        if (!try check(&vector)) {
            counts.failed += 1;
            try out.print("mismatch: {s}: logn {d} index {d}\n", .{ path, vector.logn, vector.index });
        }
    }
}

pub fn main() !void {
    var out_buffer: [1024]u8 = undefined;
    var stdout = std.fs.File.stdout().writer(&out_buffer);
    const out = &stdout.interface;
    var arguments = try std.process.argsWithAllocator(std.heap.page_allocator);
    defer arguments.deinit();
    _ = arguments.skip();
    var counts: Counts = .{};
    var files: usize = 0;
    while (arguments.next()) |path| : (files += 1) try checkFile(path, &counts, out);
    if (files == 0) {
        try out.writeAll("usage: zig build vectors -- FILE...\n");
        try out.flush();
        std.process.exit(2);
    }
    var total: u64 = 0;
    for (counts.checked, 0..) |checked, logn| {
        if (checked == 0) continue;
        total += checked;
        try out.print("logn {d}: {d} key pairs and signatures\n", .{ logn, checked });
    }
    try out.print("{d} checked, {d} mismatched\n", .{ total, counts.failed });
    try out.flush();
    if (counts.failed != 0) std.process.exit(1);
}
