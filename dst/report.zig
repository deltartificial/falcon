//! Counters of one simulation run and the description of the first failed property.
const std = @import("std");
const falcon = @import("falcon");

pub const Site = falcon.fault.Site;
pub const site_count = @typeInfo(Site).@"enum".fields.len;

/// Altered inputs at these degrees are forgeable by chance (n = 4 or 8 coefficients): an
/// acceptance there is counted, not failed. From logn 4 up any acceptance is a failure.
pub const weak_logn_max: u32 = 3;

pub const FaultOutcome = enum {
    /// `error.FaultDetected` and a zeroed signature buffer.
    detected,
    /// `error.SigningFailed` and a zeroed signature buffer.
    refused,
    /// A signature identical to the unfaulted one.
    unchanged,
    /// A different signature that verifies under the expected key.
    valid_other,
    /// The fault site was not reached.
    not_fired,
};
pub const outcome_count = @typeInfo(FaultOutcome).@"enum".fields.len;

pub const Stats = struct {
    cases: [falcon.params.logn_max + 1]u64 = @splat(0),
    signatures: u64 = 0,
    rejections: u64 = 0,
    weak_acceptances: u64 = 0,
    equivalent_keys: u64 = 0,
    decoder_inputs: u64 = 0,
    decoder_acceptances: u64 = 0,
    round_trips: u64 = 0,
    walk_steps: u64 = 0,
    walk_crossings: u64 = 0,
    faults: [site_count][outcome_count]u64 = @splat(@splat(0)),
    reference_checks: u64 = 0,
    batch_items: u64 = 0,
};

pub const PropertyError = error{PropertyFailed};

var failure_buffer: [512]u8 = undefined;
pub var failure: []const u8 = "";

pub fn fail(comptime format: []const u8, arguments: anytype) PropertyError {
    failure = std.fmt.bufPrint(&failure_buffer, format, arguments) catch failure_buffer[0..];
    return error.PropertyFailed;
}

pub fn expect(condition: bool, comptime format: []const u8, arguments: anytype) PropertyError!void {
    if (!condition) return fail(format, arguments);
}

pub fn print(stats: *const Stats, out: *std.Io.Writer) !void {
    for (stats.cases, 0..) |count, logn| {
        if (count != 0) try out.print("logn {d}: {d} cases\n", .{ logn, count });
    }
    try out.print("signatures {d}, altered inputs rejected {d}, weak-degree acceptances {d}, equivalent keys {d}\n", .{
        stats.signatures, stats.rejections, stats.weak_acceptances, stats.equivalent_keys,
    });
    try out.print("decoder inputs {d} (accepted and canonical {d}), codec round trips {d}\n", .{
        stats.decoder_inputs, stats.decoder_acceptances, stats.round_trips,
    });
    try out.print("norm walk steps {d}, bound crossings {d}\n", .{ stats.walk_steps, stats.walk_crossings });
    try out.print("batch items {d} (each equal to verifying it alone, for every worker count)\n", .{stats.batch_items});
    var any_fault = false;
    for (stats.faults) |row| {
        for (row) |count| any_fault = any_fault or count != 0;
    }
    if (any_fault) {
        try out.writeAll("faults      detected  refused unchanged valid_other not_fired\n");
        for (stats.faults, 0..) |row, site| {
            try out.print("{s:<10}", .{@tagName(@as(Site, @enumFromInt(site)))});
            for (row) |count| try out.print(" {d:>9}", .{count});
            try out.writeAll("\n");
        }
    }
    if (stats.reference_checks != 0) {
        try out.print("reference cross-checks {d} (keys and signatures identical)\n", .{stats.reference_checks});
    }
}
