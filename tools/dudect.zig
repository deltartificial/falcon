//! dudect (Reparaz, Balasch, Verbauwhede, "Dude, is my code constant time?", DATE 2017) on
//! signing: class 0 signs with one fixed key, class 1 with a key drawn from a pool of other keys.
//! Both classes draw fresh signing randomness and sign the same message with the same working
//! key, decoded from the encoded key of the class before each measurement. Decoding, not copying
//! decoded keys of about 120 KiB from two places in memory: such copies leave cache states that
//! depend on where they came from, and show as a leak with the same key in both classes.
//! Welch's t-test on the timings, uncropped and cropped at `crop_count` percentiles; |t| above
//! `leak_threshold` is a leak.
//!
//! zig build dudect -- [--logn 9|10] [--measurements N] [--control]
//!
//! `--control` adds a deliberate key-dependent delay after each signature (a loop over |f[0]|), to
//! show that the harness detects a leak of that size.
const std = @import("std");
const falcon = @import("fn_dsa");

const pool_size: usize = 32;
const crop_count: usize = 32;
const calibration_measurements: usize = 2000;
const measurements_default: usize = 100_000;
const report_interval: usize = 10_000;
/// The thresholds of dudect: |t| below `pass_threshold` shows no leak, above `leak_threshold` a leak.
const pass_threshold: f64 = 4.5;
const leak_threshold: f64 = 10.0;
const control_rounds_per_unit: u32 = 1024;
const message = "message";

var keygen_scratch: falcon.KeygenScratch = undefined;
const encoded_size = falcon.signingKeySize(falcon.logn_1024);
/// Encoded signing keys: the fixed key, then the pool of other keys.
var encoded_keys: [1 + pool_size][encoded_size]u8 = undefined;
var working_key: falcon.SigningKey = undefined;

/// Welford's running mean and variance of each class.
const Welch = struct {
    count: [2]f64 = .{ 0, 0 },
    mean: [2]f64 = .{ 0, 0 },
    m2: [2]f64 = .{ 0, 0 },

    fn push(self: *Welch, class: u1, value: f64) void {
        self.count[class] += 1;
        const delta = value - self.mean[class];
        self.mean[class] += delta / self.count[class];
        self.m2[class] += delta * (value - self.mean[class]);
    }

    fn t(self: *const Welch) f64 {
        if (self.count[0] < 2 or self.count[1] < 2) return 0;
        const variance0 = self.m2[0] / (self.count[0] - 1);
        const variance1 = self.m2[1] / (self.count[1] - 1);
        const denominator = @sqrt(variance0 / self.count[0] + variance1 / self.count[1]);
        if (denominator == 0) return 0;
        return (self.mean[0] - self.mean[1]) / denominator;
    }
};

const Options = struct {
    logn: u32 = falcon.logn_512,
    measurements: usize = measurements_default,
    control: bool = false,
};

fn parseOptions(arguments: []const [:0]u8) !Options {
    var options: Options = .{};
    var index: usize = 1;
    while (index < arguments.len) : (index += 1) {
        const argument = arguments[index];
        if (std.mem.eql(u8, argument, "--control")) {
            options.control = true;
            continue;
        }
        if (index + 1 >= arguments.len) return error.MissingValue;
        index += 1;
        const value = arguments[index];
        if (std.mem.eql(u8, argument, "--logn")) {
            options.logn = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, argument, "--measurements")) {
            options.measurements = try std.fmt.parseInt(usize, value, 10);
        } else return error.UnknownArgument;
    }
    if (options.logn != falcon.logn_512 and options.logn != falcon.logn_1024) return error.InvalidDegree;
    if (options.measurements < calibration_measurements) return error.TooFewMeasurements;
    return options;
}

fn generateKey(logn: u32, index: u64, signing_key: []u8) void {
    std.debug.assert(signing_key.len == falcon.signingKeySize(logn));
    var verifying_key_buffer: [falcon.verifyingKeySize(falcon.logn_1024)]u8 = undefined;
    var seed = [_]u8{0} ** falcon.seed_size;
    std.mem.writeInt(u64, seed[0..8], index, .little);
    falcon.generate(logn, &seed, signing_key, verifying_key_buffer[0..falcon.verifyingKeySize(logn)], &keygen_scratch);
}

fn controlDelay(key: *const falcon.SigningKey) void {
    const rounds = @as(u32, @abs(key.f[0])) * control_rounds_per_unit;
    var accumulator: u32 = 0;
    for (0..rounds) |round| {
        accumulator +%= @truncate(round);
        std.mem.doNotOptimizeAway(accumulator);
    }
}

/// Time one signature, in nanoseconds, with the key of `class` decoded into the working key.
fn measure(options: *const Options, class: u1, random: std.Random, signature: []u8) !f64 {
    const key_index = if (class == 0) 0 else 1 + random.uintLessThan(usize, pool_size);
    try working_key.init(encoded_keys[key_index][0..falcon.signingKeySize(options.logn)]);
    var randomness: [falcon.randomness_size]u8 = undefined;
    random.bytes(&randomness);
    const start = try std.time.Instant.now();
    try working_key.sign(&randomness, "", .raw, message, signature);
    if (options.control) controlDelay(&working_key);
    const end = try std.time.Instant.now();
    std.mem.doNotOptimizeAway(signature.ptr);
    return @floatFromInt(end.since(start));
}

/// Crop thresholds at the percentiles 1 - 0.5^(10 (i + 1) / crop_count), as dudect does.
fn cropThresholds(samples: []f64, thresholds: *[crop_count]f64) void {
    std.debug.assert(samples.len > 0);
    std.mem.sort(f64, samples, {}, std.sort.asc(f64));
    for (thresholds, 0..) |*threshold, index| {
        const exponent = 10.0 * @as(f64, @floatFromInt(index + 1)) / @as(f64, crop_count);
        const fraction = 1.0 - std.math.pow(f64, 0.5, exponent);
        const position: usize = @intFromFloat(fraction * @as(f64, @floatFromInt(samples.len - 1)));
        threshold.* = samples[position];
    }
}

const Report = struct { t: f64, test_index: usize, count: f64 };

/// Test 0 is uncropped; test i + 1 keeps the timings below threshold i.
fn largest(tests: *const [crop_count + 1]Welch) Report {
    var report: Report = .{ .t = 0, .test_index = 0, .count = 0 };
    for (tests, 0..) |*test_state, index| {
        const value = test_state.t();
        if (@abs(value) > @abs(report.t)) {
            report = .{ .t = value, .test_index = index, .count = test_state.count[0] + test_state.count[1] };
        }
    }
    return report;
}

fn printReport(out: *std.Io.Writer, done: usize, tests: *const [crop_count + 1]Welch) !void {
    const report = largest(tests);
    const means = tests[0].mean;
    try out.print("  {d:>9} measurements  mean {d:>8.0} / {d:>8.0} ns  max |t| {d:>6.2} (test {d}, {d:.0} samples)\n", .{
        done, means[0], means[1], @abs(report.t), report.test_index, report.count,
    });
    try out.flush();
}

pub fn main() !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const arguments = try std.process.argsAlloc(arena.allocator());
    const options = try parseOptions(arguments);

    var buffer: [1024]u8 = undefined;
    var writer = std.fs.File.stdout().writer(&buffer);
    const out = &writer.interface;
    const n = @as(usize, 1) << @intCast(options.logn);
    try out.print("dudect: Falcon-{d} signing, fixed key against {d} other keys{s}\n", .{
        n, pool_size, if (options.control) ", with the key-dependent control delay" else "",
    });
    try out.flush();

    for (&encoded_keys, 0..) |*key, index| generateKey(options.logn, index, key[0..falcon.signingKeySize(options.logn)]);

    var seed: [8]u8 = undefined;
    std.crypto.random.bytes(&seed);
    var prng = std.Random.DefaultPrng.init(std.mem.readInt(u64, &seed, .little));
    const random = prng.random();
    var signature_buffer: [falcon.signatureSize(falcon.logn_1024)]u8 = undefined;
    const signature = signature_buffer[0..falcon.signatureSize(options.logn)];

    var calibration: [calibration_measurements]f64 = undefined;
    for (&calibration) |*sample| sample.* = try measure(&options, random.int(u1), random, signature);
    var thresholds: [crop_count]f64 = undefined;
    cropThresholds(&calibration, &thresholds);

    var tests = [_]Welch{.{}} ** (crop_count + 1);
    for (1..options.measurements + 1) |done| {
        const class = random.int(u1);
        const value = try measure(&options, class, random, signature);
        tests[0].push(class, value);
        for (thresholds, tests[1..]) |threshold, *test_state| {
            if (value < threshold) test_state.push(class, value);
        }
        if (done % report_interval == 0) try printReport(out, done, &tests);
    }

    const report = largest(&tests);
    const magnitude = @abs(report.t);
    const verdict = if (magnitude > leak_threshold)
        "leak"
    else if (magnitude > pass_threshold)
        "inconclusive"
    else
        "no leak detected";
    try out.print("Falcon-{d}: max |t| = {d:.2}: {s}\n", .{ n, magnitude, verdict });
    try out.flush();
    if (magnitude > leak_threshold and !options.control) std.process.exit(1);
    if (magnitude <= leak_threshold and options.control) std.process.exit(1);
}
