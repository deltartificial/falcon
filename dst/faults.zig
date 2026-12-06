//! Fault injection: one bit flipped at a seeded site, byte and bit while signing. The library must
//! either withhold the signature (an error and a zeroed buffer) or release one that verifies under
//! the expected key.
const std = @import("std");
const falcon = @import("fn_dsa");
const report = @import("report.zig");
const case = @import("case.zig");

const fault = falcon.fault;
const params = falcon.params;
const poison: u8 = 0xAA;

pub fn run(state: *const case.State, trials: u32) report.PropertyError!void {
    const input = state.input;
    const honest = state.signature();
    const faulty = state.buffers.other_signature[0..honest.len];
    const key = falcon.VerifyingKey.decode(state.verifyingKey()) catch return report.fail("verifying key", .{});
    for (0..trials) |_| {
        const plan: fault.Plan = .{
            .site = @enumFromInt(case.below(state.prng, report.site_count)),
            .index = @intCast(state.prng.nextU64() >> 1),
            .bit = @truncate(state.prng.nextU8()),
        };
        @memset(faulty, poison);
        fault.arm(plan);
        const result = state.key.sign(&input.randomness, input.context(), input.id(), input.message(), faulty);
        const fired = fault.disarm();
        const outcome = try classify(result, fired, faulty, honest, &key, input);
        state.stats.faults[@intFromEnum(plan.site)][@intFromEnum(outcome)] += 1;
        if (plan.site == .basis) {
            state.key.init(state.signingKey()) catch return report.fail("re-init after a basis fault", .{});
        }
    }
    @memset(faulty, poison);
    state.key.sign(&input.randomness, input.context(), input.id(), input.message(), faulty) catch |err|
        return report.fail("sign after faults: {s}", .{@errorName(err)});
    try report.expect(std.mem.eql(u8, faulty, honest), "a fault outlived its signature", .{});
}

fn classify(
    result: falcon.sign.Error!void,
    fired: bool,
    faulty: []const u8,
    honest: []const u8,
    key: *const falcon.VerifyingKey,
    input: *const case.Input,
) report.PropertyError!report.FaultOutcome {
    result catch |err| {
        try report.expect(fired, "{s} without a fault", .{@errorName(err)});
        try report.expect(std.mem.allEqual(u8, faulty, 0), "{s} left signature bytes in the buffer", .{@errorName(err)});
        return switch (err) {
            error.FaultDetected => .detected,
            error.SigningFailed => .refused,
            else => report.fail("unexpected {s} under a fault", .{@errorName(err)}),
        };
    };
    const valid = key.verify(faulty, input.context(), input.id(), input.message()) catch false;
    try report.expect(valid, "a fault released a signature that does not verify", .{});
    if (!fired) {
        try report.expect(std.mem.eql(u8, faulty, honest), "signature changed without a fault", .{});
        return .not_fired;
    }
    return if (std.mem.eql(u8, faulty, honest)) .unchanged else .valid_other;
}
