const std = @import("std");

const vector_files = [_][]const u8{
    "kat.txt",
    "keygen.txt",
    "verify.txt",
    "bulk.txt",
    "signing_keys.bin",
    "kat_signatures.bin",
    "extra_signatures.bin",
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const module = b.addModule("falcon", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const library = b.addLibrary(.{ .name = "falcon", .root_module = module, .linkage = .static });
    b.installArtifact(library);
    addTests(b, target, optimize);
    addBench(b, module, target);
    addVectors(b, module, target, optimize);
}

/// The tests embed the files of `vectors/` as `@embedFile("vectors/<name>")`.
fn addTests(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) void {
    const test_module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    for (vector_files) |name| {
        const path = b.fmt("vectors/{s}", .{name});
        test_module.addAnonymousImport(path, .{ .root_source_file = b.path(path) });
    }
    const tests = b.addTest(.{ .root_module = test_module });
    const step = b.step("test", "Run unit tests and KATs");
    step.dependOn(&b.addRunArtifact(tests).step);
}

fn addBench(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget) void {
    const bench_module = b.createModule(.{
        .root_source_file = b.path("bench/main.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .imports = &.{.{ .name = "falcon", .module = module }},
    });
    const bench = b.addExecutable(.{ .name = "bench", .root_module = bench_module });
    const step = b.step("bench", "Time key generation, signing and verification (build with -Doptimize=ReleaseFast)");
    step.dependOn(&b.addRunArtifact(bench).step);
}

fn addVectors(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) void {
    const vectors_module = b.createModule(.{
        .root_source_file = b.path("tools/random_vectors.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "falcon", .module = module }},
    });
    const vectors = b.addExecutable(.{ .name = "random-vectors", .root_module = vectors_module });
    const run = b.addRunArtifact(vectors);
    if (b.args) |arguments| run.addArgs(arguments);
    const step = b.step("vectors", "Check random-seed vectors from tools/ref/generate --random (zig build vectors -- FILE...)");
    step.dependOn(&run.step);
}
