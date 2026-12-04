const std = @import("std");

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
    const tests = b.addTest(.{ .root_module = module });
    const test_step = b.step("test", "Run unit tests and KATs");
    test_step.dependOn(&b.addRunArtifact(tests).step);
    addBench(b, module, target);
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
