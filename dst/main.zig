//! Deterministic simulation of the library: every case is drawn from `--seed`, so any failure
//! reproduces with the same arguments (or `--case I` for that case alone).
//! zig build dst -Doptimize=ReleaseSafe -- --seed N [--cases K] [--faults F] [--case I]
//!     [--require-ref] [--ref-every R] [--ref-tool PATH]
const std = @import("std");
const falcon = @import("fn_dsa");
const report = @import("report.zig");
const case = @import("case.zig");
const walk = @import("walk.zig");
const faults = @import("faults.zig");
const batch = @import("batch.zig");
const reference_module = @import("reference.zig");
const Reference = reference_module.Reference;

const Options = struct {
    seed: u64 = 0,
    cases: u32 = 18,
    faults: u32 = 0,
    only_case: ?u32 = null,
    require_reference: bool = false,
    reference_every: u32 = 4,
    reference_tool: []const u8 = reference_module.default_tool,
};

var key: falcon.SigningKey = undefined;
var copy: falcon.SigningKey = undefined;
var scratch: falcon.KeygenScratch = undefined;
var buffers: case.Buffers = undefined;
var reference: Reference = undefined;

fn parseOptions(arguments: []const [:0]u8) !Options {
    var options: Options = .{};
    var index: usize = 1;
    while (index < arguments.len) : (index += 1) {
        const name = arguments[index];
        if (std.mem.eql(u8, name, "--require-ref")) {
            options.require_reference = true;
            continue;
        }
        index += 1;
        if (index == arguments.len) return error.MissingValue;
        const value = arguments[index];
        if (std.mem.eql(u8, name, "--seed")) {
            options.seed = try std.fmt.parseInt(u64, value, 0);
        } else if (std.mem.eql(u8, name, "--cases")) {
            options.cases = try std.fmt.parseInt(u32, value, 0);
        } else if (std.mem.eql(u8, name, "--faults")) {
            options.faults = try std.fmt.parseInt(u32, value, 0);
        } else if (std.mem.eql(u8, name, "--case")) {
            options.only_case = try std.fmt.parseInt(u32, value, 0);
        } else if (std.mem.eql(u8, name, "--ref-every")) {
            options.reference_every = @max(1, try std.fmt.parseInt(u32, value, 0));
        } else if (std.mem.eql(u8, name, "--ref-tool")) {
            options.reference_tool = value;
        } else return error.UnknownOption;
    }
    return options;
}

fn runCase(options: *const Options, index: u32, stats: *report.Stats, checking: bool) !void {
    var prng = case.stream(options.seed, index);
    var input: case.Input = undefined;
    case.draw(&prng, case.lognOf(options.seed, index), &input);
    const state: case.State = .{
        .prng = &prng,
        .input = &input,
        .stats = stats,
        .key = &key,
        .copy = &copy,
        .scratch = &scratch,
        .buffers = &buffers,
    };
    try case.keys(&state);
    try case.signatures(&state);
    try case.rejections(&state);
    try walk.run(&state);
    try case.roundTrips(&state);
    try case.decoderInputs(&state);
    try faults.run(&state, options.faults);
    try batch.run(&state);
    if (checking and index % options.reference_every == 0) {
        try reference.check(&input, state.signingKey(), state.verifyingKey(), state.signature());
        stats.reference_checks += 1;
    }
    stats.cases[input.logn] += 1;
}

pub fn main() !void {
    var out_buffer: [4096]u8 = undefined;
    var stdout = std.fs.File.stdout().writer(&out_buffer);
    const out = &stdout.interface;
    const allocator = std.heap.page_allocator;
    const arguments = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, arguments);
    const options = parseOptions(arguments) catch |err| {
        try out.print("{s}\nusage: dst --seed N [--cases K] [--faults F] [--case I] [--require-ref] [--ref-every R] [--ref-tool PATH]\n", .{@errorName(err)});
        try out.flush();
        std.process.exit(2);
    };
    const checking = options.require_reference;
    if (checking) {
        reference.start(options.reference_tool, allocator) catch |err| {
            try out.print("reference {s} cannot start: {s}\n", .{ options.reference_tool, @errorName(err) });
            try out.flush();
            std.process.exit(2);
        };
    }
    defer if (checking) reference.stop();
    var stats: report.Stats = .{};
    const first = options.only_case orelse 0;
    const last = if (options.only_case) |only| only + 1 else options.cases;
    var index = first;
    while (index < last) : (index += 1) {
        runCase(&options, index, &stats, checking) catch |err| {
            const reason = if (err == error.PropertyFailed) report.failure else @errorName(err);
            try out.print("FAIL seed {d} case {d} logn {d}: {s}\n", .{ options.seed, index, case.lognOf(options.seed, index), reason });
            try out.print("reproduce: zig build dst -Doptimize=ReleaseSafe -- --seed {d} --case {d} --faults {d}{s}\n", .{
                options.seed, index, options.faults, if (options.require_reference) " --require-ref" else "",
            });
            try out.flush();
            std.process.exit(1);
        };
    }
    try out.print("seed {d}: {d} cases passed\n", .{ options.seed, last - first });
    try report.print(&stats, out);
    try out.flush();
}
