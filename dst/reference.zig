//! Cross-check with the `fn-dsa` reference: `tools/ref/generate --stdin` reads one case per line,
//! `logn seed randomness context identifier message` in hex ("-" when empty), and answers
//! `signing_key verifying_key signature`.
const std = @import("std");
const falcon = @import("fn_dsa");
const report = @import("report.zig");
const case = @import("case.zig");

const params = falcon.params;
const line_capacity: usize = 1 << 15;

/// Builds the reference with cargo, then runs it; a sweep passes the built binary instead.
pub const default_tool = "tools/ref/generate";

pub const Reference = struct {
    child: std.process.Child,
    in_buffer: [line_capacity]u8,
    out_buffer: [line_capacity]u8,
    writer: std.fs.File.Writer,
    reader: std.fs.File.Reader,

    /// Spawns `tool`; the default one builds the reference with cargo, which must be on the path.
    pub fn start(self: *Reference, tool: []const u8, allocator: std.mem.Allocator) !void {
        if (std.mem.eql(u8, tool, default_tool) and !cargoAvailable()) return error.CargoNotFound;
        const argv = [_][]const u8{ tool, "--stdin" };
        self.child = std.process.Child.init(&argv, allocator);
        self.child.stdin_behavior = .Pipe;
        self.child.stdout_behavior = .Pipe;
        self.child.stderr_behavior = .Inherit;
        try self.child.spawn();
        self.writer = self.child.stdin.?.writerStreaming(&self.out_buffer);
        self.reader = self.child.stdout.?.readerStreaming(&self.in_buffer);
    }

    pub fn stop(self: *Reference) void {
        self.child.stdin.?.close();
        self.child.stdin = null;
        _ = self.child.wait() catch {};
    }

    pub fn check(self: *Reference, input: *const case.Input, signing_key: []const u8, verifying_key: []const u8, signature: []const u8) !void {
        const out = &self.writer.interface;
        try out.print("{d}", .{input.logn});
        for ([_][]const u8{ &input.keygen_seed, &input.randomness, input.context(), input.id().oid, input.message() }) |field| {
            if (field.len == 0) try out.writeAll(" -") else try out.print(" {x}", .{field});
        }
        try out.writeAll("\n");
        try out.flush();
        const line = try self.reader.interface.takeDelimiter('\n') orelse {
            const term = try self.child.wait();
            return report.fail("the reference exited: {any}", .{term});
        };
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        for ([_][]const u8{ signing_key, verifying_key, signature }, [_][]const u8{ "signing key", "verifying key", "signature" }) |mine, name| {
            var expected: [params.signingKeySize(params.logn_max)]u8 = undefined;
            const text = fields.next() orelse return error.ReferenceOutput;
            const bytes = std.fmt.hexToBytes(&expected, text) catch return error.ReferenceOutput;
            try report.expect(std.mem.eql(u8, bytes, mine), "{s} differs from the reference", .{name});
        }
    }
};

fn cargoAvailable() bool {
    const path = std.posix.getenv("PATH") orelse return false;
    var directories = std.mem.tokenizeScalar(u8, path, ':');
    while (directories.next()) |directory| {
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const candidate = std.fmt.bufPrint(&buffer, "{s}/cargo", .{directory}) catch continue;
        std.fs.accessAbsolute(candidate, .{}) catch continue;
        return true;
    }
    return false;
}
