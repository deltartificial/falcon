const std = @import("std");
const falcon = @import("fn_dsa");

const batch = falcon.batch;
const logn = falcon.logn_512;
const key_count: usize = 100;
const messages_per_key: usize = 100;
const item_count: usize = key_count * messages_per_key;
const rounds: usize = 3;
const worker_counts = [_]u32{ 1, 2, 4, 8, 12 };
const crossover_sizes = [_]usize{ 1, 2, 4, 6, 8, 10, 12, 16, 20, 24, 32, 48, 64 };
const crossover_rounds: usize = 200;

const verifying_key_size = falcon.verifyingKeySize(logn);
const signature_size = falcon.signatureSize(logn);

var scratch: falcon.KeygenScratch = undefined;
var signing_key: falcon.SigningKey = undefined;
var verifying_keys: [key_count][verifying_key_size]u8 = undefined;
var signatures: [item_count][signature_size]u8 = undefined;
var messages: [item_count][8]u8 = undefined;
var items: [item_count]batch.Item = undefined;
var results: [item_count]bool = undefined;

fn setup() !void {
    var signing_key_bytes: [falcon.signingKeySize(logn)]u8 = undefined;
    var randomness = [_]u8{0} ** falcon.randomness_size;
    for (0..key_count) |key_index| {
        var seed = [_]u8{0} ** falcon.seed_size;
        std.mem.writeInt(u64, seed[0..8], key_index, .little);
        falcon.generate(logn, &seed, &signing_key_bytes, &verifying_keys[key_index], &scratch);
        try signing_key.init(&signing_key_bytes);
        for (0..messages_per_key) |message_index| {
            const index = key_index * messages_per_key + message_index;
            std.mem.writeInt(u64, &messages[index], index, .little);
            std.mem.writeInt(u64, randomness[0..8], index, .little);
            try signing_key.sign(&randomness, "block", .raw, &messages[index], &signatures[index]);
            items[index] = .{
                .verifying_key = .{ .encoded = &verifying_keys[key_index] },
                .signature = &signatures[index],
                .context = "block",
                .id = .raw,
                .message = &messages[index],
            };
        }
    }
}

fn sequential(count: usize) !u64 {
    var timer = try std.time.Timer.start();
    for (items[0..count], results[0..count]) |*item, *result| {
        const key = falcon.VerifyingKey.decode(item.verifying_key.encoded) catch unreachable;
        result.* = try key.verify(item.signature, item.context, item.id, item.message);
    }
    return timer.read();
}

fn batched(count: usize, options: batch.Options) !u64 {
    var timer = try std.time.Timer.start();
    batch.verifyBatch(items[0..count], results[0..count], options);
    return timer.read();
}

fn checkAccepted(count: usize) void {
    for (results[0..count]) |result| std.debug.assert(result);
}

fn perSecond(count: usize, elapsed: u64) f64 {
    return @as(f64, @floatFromInt(count)) * std.time.ns_per_s / @as(f64, @floatFromInt(elapsed));
}

fn throughput(out: *std.Io.Writer) !void {
    var sequential_best: u64 = std.math.maxInt(u64);
    for (0..rounds) |_| sequential_best = @min(sequential_best, try sequential(item_count));
    checkAccepted(item_count);
    const sequential_rate = perSecond(item_count, sequential_best);
    try out.print("{d} Falcon-512 signatures, {d} keys, encoded keys, best of {d}\n", .{ item_count, key_count, rounds });
    try out.print("| Mode | Verifications/s | Speedup |\n| --- | ---: | ---: |\n", .{});
    try out.print("| sequential verify | {d:.0} | 1.00 |\n", .{sequential_rate});
    for (worker_counts) |workers| {
        var best: u64 = std.math.maxInt(u64);
        for (0..rounds) |_| {
            @memset(&results, false);
            best = @min(best, try batched(item_count, .{ .workers = workers, .inline_threshold = 0 }));
            checkAccepted(item_count);
        }
        const rate = perSecond(item_count, best);
        try out.print("| verifyBatch, {d} workers | {d:.0} | {d:.2} |\n", .{ workers, rate, rate / sequential_rate });
    }
}

fn median(samples: []u64) u64 {
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    return samples[samples.len / 2];
}

fn crossover(out: *std.Io.Writer) !void {
    var inline_samples: [crossover_rounds]u64 = undefined;
    var thread_samples: [crossover_rounds]u64 = undefined;
    var threshold: ?usize = null;
    try out.print("\nInline or threads (all CPUs), median of {d}\n", .{crossover_rounds});
    try out.print("| Items | Inline us | Threads us |\n| ---: | ---: | ---: |\n", .{});
    for (crossover_sizes) |size| {
        for (&inline_samples, &thread_samples) |*inline_sample, *thread_sample| {
            inline_sample.* = try batched(size, .{ .inline_threshold = size + 1 });
            thread_sample.* = try batched(size, .{ .inline_threshold = 0 });
        }
        const inline_time = median(&inline_samples);
        const thread_time = median(&thread_samples);
        if (thread_time >= inline_time) {
            threshold = null;
        } else if (threshold == null) {
            threshold = size;
        }
        try out.print("| {d} | {d:.1} | {d:.1} |\n", .{
            size,
            @as(f64, @floatFromInt(inline_time)) / 1000.0,
            @as(f64, @floatFromInt(thread_time)) / 1000.0,
        });
    }
    try out.print("threads faster from {?d} items on (default inline_threshold {d}), {d} CPUs\n", .{
        threshold,
        batch.default_inline_threshold,
        std.Thread.getCpuCount() catch 1,
    });
}

pub fn main() !void {
    var buffer: [4096]u8 = undefined;
    var writer = std.fs.File.stdout().writer(&buffer);
    const out = &writer.interface;
    try setup();
    try throughput(out);
    try crossover(out);
    try out.flush();
}
