//! The Zig harness of docs/BENCH.md: the library's own API, no C ABI.
const std = @import("std");
const falcon = @import("fn_dsa");
const harness_options = @import("harness_options");

const language = harness_options.language;
/// The unhardened build times signing only: the other operations are the same code as `zig`.
const sign_only = std.mem.eql(u8, language, "zig-unhardened");

const keygen_batch: usize = 1;
const sign_batch: usize = 16;
const verify_batch: usize = 128;
const batch_items: usize = 512;
const iterations_max: usize = 100_000;
const message = "message";

const Config = struct {
    logns: [2]u32 = .{ falcon.logn_512, falcon.logn_1024 },
    logn_count: usize = 2,
    iterations: usize = 30,
    warmup: usize = 3,
    threads: u32 = 0,
};

const Stats = struct { median: f64, min: f64 };

var scratch: falcon.KeygenScratch = undefined;
var signing_key: falcon.SigningKey = undefined;
var samples_buffer: [iterations_max]u64 = undefined;
var batch_signatures: [batch_items][falcon.signatureSize(falcon.logn_1024)]u8 = undefined;
var batch_messages: [batch_items][8]u8 = undefined;
var batch_list: [batch_items]falcon.batch.Item = undefined;
var batch_results: [batch_items]bool = undefined;

fn fail(comptime format: []const u8, arguments: anytype) noreturn {
    std.debug.print("bench-" ++ language ++ ": " ++ format ++ "\n", arguments);
    std.process.exit(1);
}

fn parse(arguments: []const []const u8) Config {
    var config: Config = .{};
    var index: usize = 1;
    while (index < arguments.len) : (index += 2) {
        if (index + 1 >= arguments.len) fail("missing value for {s}", .{arguments[index]});
        const name = arguments[index];
        const value = arguments[index + 1];
        if (std.mem.eql(u8, name, "--params")) {
            if (std.mem.eql(u8, value, "512")) {
                config.logns[0] = falcon.logn_512;
                config.logn_count = 1;
            } else if (std.mem.eql(u8, value, "1024")) {
                config.logns[0] = falcon.logn_1024;
                config.logn_count = 1;
            } else if (!std.mem.eql(u8, value, "all")) {
                fail("--params is 512, 1024 or all", .{});
            }
        } else if (std.mem.eql(u8, name, "--iterations")) {
            config.iterations = std.fmt.parseInt(usize, value, 10) catch fail("bad --iterations", .{});
        } else if (std.mem.eql(u8, name, "--warmup")) {
            config.warmup = std.fmt.parseInt(usize, value, 10) catch fail("bad --warmup", .{});
        } else if (std.mem.eql(u8, name, "--threads")) {
            config.threads = std.fmt.parseInt(u32, value, 10) catch fail("bad --threads", .{});
        } else {
            fail("unknown argument {s}", .{name});
        }
    }
    if (config.iterations == 0 or config.iterations > iterations_max) fail("--iterations is 1 to {d}", .{iterations_max});
    return config;
}

fn counterBytes(comptime size: usize, counter: u64) [size]u8 {
    var bytes = [_]u8{0} ** size;
    std.mem.writeInt(u64, bytes[0..8], counter, .little);
    return bytes;
}

fn keySeed() [falcon.seed_size]u8 {
    var seed: [falcon.seed_size]u8 = undefined;
    for (&seed, 0..) |*byte, index| byte.* = @intCast(index);
    return seed;
}

fn fnv1a(bytes: []const u8) u32 {
    var state: u32 = 0x811c9dc5;
    for (bytes) |byte| state = (state ^ byte) *% 0x01000193;
    return state;
}

fn stats(samples: []u64, batch: usize) Stats {
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    const count = samples.len;
    const middle: f64 = if (count % 2 == 1)
        @floatFromInt(samples[count / 2])
    else
        (@as(f64, @floatFromInt(samples[count / 2 - 1])) + @as(f64, @floatFromInt(samples[count / 2]))) / 2.0;
    const per: f64 = @floatFromInt(batch);
    return .{ .median = middle / per, .min = @as(f64, @floatFromInt(samples[0])) / per };
}

fn emit(out: *std.Io.Writer, config: Config, op: []const u8, logn: u32, batch: usize, threads: u32, result: Stats, check: ?u32) !void {
    try out.print("{{\"lang\":\"{s}\",\"op\":\"{s}\",\"logn\":{d},\"iterations\":{d},\"batch\":{d},\"threads\":{d}," ++
        "\"median_ns\":{d:.1},\"min_ns\":{d:.1},\"ops_per_s\":{d:.1}", .{
        language, op, logn, config.iterations, batch, threads, result.median, result.min, 1e9 / result.median,
    });
    if (check) |value| try out.print(",\"check\":\"{x:0>8}\"", .{value});
    try out.print("}}\n", .{});
    try out.flush();
}

fn timeKeygen(config: Config, logn: u32) !Stats {
    var sk: [falcon.signingKeySize(falcon.logn_1024)]u8 = undefined;
    var vk: [falcon.verifyingKeySize(falcon.logn_1024)]u8 = undefined;
    var counter: u64 = 0;
    const samples = samples_buffer[0..config.iterations];
    for (0..config.warmup + config.iterations) |sample| {
        var timer = try std.time.Timer.start();
        for (0..keygen_batch) |_| {
            const seed = counterBytes(falcon.seed_size, counter);
            falcon.generate(logn, &seed, sk[0..falcon.signingKeySize(logn)], vk[0..falcon.verifyingKeySize(logn)], &scratch);
            counter += 1;
        }
        const elapsed = timer.read();
        if (sample >= config.warmup) samples[sample - config.warmup] = elapsed;
    }
    return stats(samples, keygen_batch);
}

fn timeSign(config: Config, logn: u32, key: *const falcon.VerifyingKey) !Stats {
    var signature_buffer: [falcon.signatureSize(falcon.logn_1024)]u8 = undefined;
    const signature = signature_buffer[0..falcon.signatureSize(logn)];
    var counter: u64 = 0;
    const samples = samples_buffer[0..config.iterations];
    for (0..config.warmup + config.iterations) |sample| {
        var timer = try std.time.Timer.start();
        for (0..sign_batch) |_| {
            const randomness = counterBytes(falcon.randomness_size, counter);
            try signing_key.sign(&randomness, "", .raw, message, signature);
            counter += 1;
        }
        const elapsed = timer.read();
        if (!try key.verify(signature, "", .raw, message)) fail("signature {d} does not verify", .{counter - 1});
        if (sample >= config.warmup) samples[sample - config.warmup] = elapsed;
    }
    return stats(samples, sign_batch);
}

fn timeVerify(config: Config, key: *const falcon.VerifyingKey, signature: []const u8) !Stats {
    var accepted: usize = 0;
    const samples = samples_buffer[0..config.iterations];
    for (0..config.warmup + config.iterations) |sample| {
        var timer = try std.time.Timer.start();
        for (0..verify_batch) |_| {
            if (try key.verify(signature, "", .raw, message)) accepted += 1;
        }
        const elapsed = timer.read();
        if (sample >= config.warmup) samples[sample - config.warmup] = elapsed;
    }
    if (accepted != (config.warmup + config.iterations) * verify_batch) fail("a verification failed", .{});
    return stats(samples, verify_batch);
}

fn timeBatch(config: Config, logn: u32, key: *const falcon.VerifyingKey) !Stats {
    const size = falcon.signatureSize(logn);
    for (0..batch_items) |index| {
        batch_messages[index] = counterBytes(8, index);
        const randomness = counterBytes(falcon.randomness_size, index);
        try signing_key.sign(&randomness, "", .raw, &batch_messages[index], batch_signatures[index][0..size]);
        batch_list[index] = .{
            .verifying_key = .{ .decoded = key },
            .signature = batch_signatures[index][0..size],
            .context = "",
            .id = .raw,
            .message = &batch_messages[index],
        };
    }
    const samples = samples_buffer[0..config.iterations];
    for (0..config.warmup + config.iterations) |sample| {
        @memset(&batch_results, false);
        var timer = try std.time.Timer.start();
        falcon.batch.verifyBatch(&batch_list, &batch_results, .{ .workers = config.threads });
        const elapsed = timer.read();
        for (batch_results) |result| if (!result) fail("a batch item failed", .{});
        if (sample >= config.warmup) samples[sample - config.warmup] = elapsed;
    }
    return stats(samples, batch_items);
}

fn run(out: *std.Io.Writer, config: Config, logn: u32) !void {
    var sk_buffer: [falcon.signingKeySize(falcon.logn_1024)]u8 = undefined;
    var vk_buffer: [falcon.verifyingKeySize(falcon.logn_1024)]u8 = undefined;
    var signature_buffer: [falcon.signatureSize(falcon.logn_1024)]u8 = undefined;
    const sk = sk_buffer[0..falcon.signingKeySize(logn)];
    const vk = vk_buffer[0..falcon.verifyingKeySize(logn)];
    const signature = signature_buffer[0..falcon.signatureSize(logn)];
    const seed = keySeed();
    falcon.generate(logn, &seed, sk, vk, &scratch);
    try signing_key.init(sk);
    const key = try falcon.VerifyingKey.decode(vk);
    const zero = counterBytes(falcon.randomness_size, 0);
    try signing_key.sign(&zero, "", .raw, message, signature);
    if (!try key.verify(signature, "", .raw, message)) fail("the reference signature does not verify", .{});
    const check = fnv1a(signature);
    if (!sign_only) try emit(out, config, "keygen", logn, keygen_batch, 1, try timeKeygen(config, logn), null);
    try emit(out, config, "sign", logn, sign_batch, 1, try timeSign(config, logn, &key), check);
    if (sign_only) return;
    try emit(out, config, "verify", logn, verify_batch, 1, try timeVerify(config, &key, signature), null);
    try emit(out, config, "batch-verify", logn, batch_items, config.threads, try timeBatch(config, logn, &key), null);
}

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const arguments = try std.process.argsAlloc(arena.allocator());
    const config = parse(arguments);
    var buffer: [4096]u8 = undefined;
    var writer = std.fs.File.stdout().writer(&buffer);
    for (config.logns[0..config.logn_count]) |logn| try run(&writer.interface, config, logn);
}
