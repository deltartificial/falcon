const std = @import("std");
const falcon = @import("fn_dsa");

const keygen_iterations: usize = 200;
const sign_iterations: usize = 5_000;
const verify_iterations: usize = 20_000;

var scratch: falcon.KeygenScratch = undefined;
var signing_key: falcon.SigningKey = undefined;
var expanded_key: falcon.ExpandedSigningKey = undefined;

fn microseconds(elapsed: u64, iterations: usize) f64 {
    std.debug.assert(iterations > 0);
    return @as(f64, @floatFromInt(elapsed)) / @as(f64, @floatFromInt(iterations)) / 1000.0;
}

fn run(out: *std.Io.Writer, logn: u32) !void {
    var sk_buffer: [falcon.signingKeySize(falcon.logn_1024)]u8 = undefined;
    var vk_buffer: [falcon.verifyingKeySize(falcon.logn_1024)]u8 = undefined;
    var sig_buffer: [falcon.signatureSize(falcon.logn_1024)]u8 = undefined;
    const sk = sk_buffer[0..falcon.signingKeySize(logn)];
    const vk = vk_buffer[0..falcon.verifyingKeySize(logn)];
    const sig = sig_buffer[0..falcon.signatureSize(logn)];
    var seed = [_]u8{0} ** falcon.seed_size;
    var timer = try std.time.Timer.start();
    for (0..keygen_iterations) |index| {
        seed[0] = @truncate(index);
        seed[1] = @truncate(index >> 8);
        falcon.generate(logn, &seed, sk, vk, &scratch);
    }
    const keygen_time = timer.read();
    timer.reset();
    try signing_key.init(sk);
    const decode_time = timer.read();
    var randomness = [_]u8{0} ** falcon.randomness_size;
    timer.reset();
    for (0..sign_iterations) |index| {
        randomness[0] = @truncate(index);
        randomness[1] = @truncate(index >> 8);
        try signing_key.sign(&randomness, "", .raw, "message", sig);
    }
    const sign_time = timer.read();
    timer.reset();
    try expanded_key.init(sk);
    const expand_time = timer.read();
    timer.reset();
    for (0..sign_iterations) |index| {
        randomness[0] = @truncate(index);
        randomness[1] = @truncate(index >> 8);
        try expanded_key.sign(&randomness, "", .raw, "message", sig);
    }
    const expanded_sign_time = timer.read();
    const key = try falcon.VerifyingKey.decode(vk);
    var accepted: usize = 0;
    timer.reset();
    for (0..verify_iterations) |_| {
        if (try key.verify(sig, "", .raw, "message")) accepted += 1;
    }
    const verify_time = timer.read();
    std.debug.assert(accepted == verify_iterations);
    const n = @as(usize, 1) << @intCast(logn);
    try out.print("Falcon-{d:<5} keygen {d:>9.1} us   decode {d:>6.1} us   sign {d:>7.1} us   verify {d:>6.1} us\n", .{
        n,
        microseconds(keygen_time, keygen_iterations),
        microseconds(decode_time, 1),
        microseconds(sign_time, sign_iterations),
        microseconds(verify_time, verify_iterations),
    });
    try out.print("{s:<12} expanded key: decode {d:>6.1} us   sign {d:>7.1} us\n", .{
        "",
        microseconds(expand_time, 1),
        microseconds(expanded_sign_time, sign_iterations),
    });
}

pub fn main() !void {
    var buffer: [1024]u8 = undefined;
    var writer = std.fs.File.stdout().writer(&buffer);
    const out = &writer.interface;
    try run(out, falcon.logn_512);
    try run(out, falcon.logn_1024);
    try out.flush();
}
