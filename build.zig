const std = @import("std");

const vector_files = [_][]const u8{
    "kat.txt",
    "keygen.txt",
    "verify.txt",
    "bulk.txt",
    "signing_keys.bin",
    "kat_signatures.bin",
    "extra_signatures.bin",
} ++ formal_vector_files;

/// The conformance vectors of the Lean model (formal/, `lake exe gen`), one file per degree.
const formal_vector_files = [_][]const u8{
    "formal/logn2.txt", "formal/logn3.txt", "formal/logn4.txt",
    "formal/logn5.txt", "formal/logn6.txt", "formal/logn7.txt",
    "formal/logn8.txt", "formal/logn9.txt", "formal/logn10.txt",
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const module = b.addModule("fn_dsa", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    module.addOptions("fault_options", faultOptions(b, false));
    addTests(b, target, optimize);
    const release = releaseModule(b, target);
    addBench(b, release, target);
    addBenchBatch(b, release, target);
    addBenchHarness(b, release, target);
    addDudect(b, target);
    addVectors(b, module, target, optimize);
    addFfi(b, module, target, optimize);
    addWasm(b);
    addSimulation(b, module, target, optimize);
}

/// `fault_options.enabled` compiles the fault injection sites of `src/fault.zig` into signing.
fn faultOptions(b: *std.Build, enabled: bool) *std.Build.Step.Options {
    const options = b.addOptions();
    options.addOption(bool, "enabled", enabled);
    options.addOption(bool, "unhardened", false);
    return options;
}

/// The library built ReleaseFast whatever `-Doptimize` is, for the benchmarks.
fn releaseModule(b: *std.Build, target: std.Build.ResolvedTarget) *std.Build.Module {
    const release = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    release.addOptions("fault_options", faultOptions(b, false));
    return release;
}

/// The tests embed the files of `vectors/` as `@embedFile("vectors/<name>")`.
fn addTests(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) void {
    const test_module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_module.addOptions("fault_options", faultOptions(b, true));
    for (vector_files) |name| {
        const path = b.fmt("vectors/{s}", .{name});
        test_module.addAnonymousImport(path, .{ .root_source_file = b.path(path) });
    }
    const tests = b.addTest(.{ .root_module = test_module });
    const step = b.step("test", "Run unit tests and KATs");
    step.dependOn(&b.addRunArtifact(tests).step);
    const install = b.step("test-install", "Install the test binaries in zig-out/test, to run elsewhere (scripts/cpu-models)");
    install.dependOn(&installTest(b, tests).step);
}

fn installTest(b: *std.Build, tests: *std.Build.Step.Compile) *std.Build.Step.InstallArtifact {
    return b.addInstallArtifact(tests, .{ .dest_dir = .{ .override = .{ .custom = "test" } } });
}

fn addBench(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget) void {
    const bench_module = b.createModule(.{
        .root_source_file = b.path("bench/main.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .imports = &.{.{ .name = "fn_dsa", .module = module }},
    });
    const bench = b.addExecutable(.{ .name = "bench", .root_module = bench_module });
    const step = b.step("bench", "Time key generation, signing and verification (ReleaseFast)");
    step.dependOn(&b.addRunArtifact(bench).step);
}

fn addBenchBatch(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget) void {
    const bench_module = b.createModule(.{
        .root_source_file = b.path("bench/batch.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .imports = &.{.{ .name = "fn_dsa", .module = module }},
    });
    const bench = b.addExecutable(.{ .name = "bench-batch", .root_module = bench_module });
    const step = b.step("bench-batch", "Time batch verification across threads (ReleaseFast)");
    step.dependOn(&b.addRunArtifact(bench).step);
}

/// `zig build bench-harness` installs the harnesses of docs/BENCH.md in zig-out/bin: `bench-zig`,
/// and `bench-zig-unhardened` against a private instance of the library that releases signatures
/// without verifying them (`fault_options.unhardened`), to time the check. No other build has it.
fn addBenchHarness(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget) void {
    const step = b.step("bench-harness", "Install the cross-language benchmark harnesses of Zig in zig-out/bin");
    const unhardened_options = b.addOptions();
    unhardened_options.addOption(bool, "enabled", false);
    unhardened_options.addOption(bool, "unhardened", true);
    const unhardened = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    unhardened.addOptions("fault_options", unhardened_options);
    const variants = [_]struct { name: []const u8, language: []const u8, falcon: *std.Build.Module }{
        .{ .name = "bench-zig", .language = "zig", .falcon = module },
        .{ .name = "bench-zig-unhardened", .language = "zig-unhardened", .falcon = unhardened },
    };
    for (variants) |variant| {
        const options = b.addOptions();
        options.addOption([]const u8, "language", variant.language);
        const harness_module = b.createModule(.{
            .root_source_file = b.path("bench/zig/main.zig"),
            .target = target,
            .optimize = .ReleaseFast,
            .imports = &.{.{ .name = "fn_dsa", .module = variant.falcon }},
        });
        harness_module.addOptions("harness_options", options);
        const harness = b.addExecutable(.{ .name = variant.name, .root_module = harness_module });
        step.dependOn(&b.addInstallArtifact(harness, .{}).step);
    }
}

/// `zig build dudect -- [--logn 9|10] [--measurements N] [--control]`: the timing test of
/// `tools/dudect.zig`, against a ReleaseFast instance of the library whatever `-Doptimize` is.
fn addDudect(b: *std.Build, target: std.Build.ResolvedTarget) void {
    const falcon = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    falcon.addOptions("fault_options", faultOptions(b, false));
    const dudect_module = b.createModule(.{
        .root_source_file = b.path("tools/dudect.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .imports = &.{.{ .name = "fn_dsa", .module = falcon }},
    });
    const dudect = b.addExecutable(.{ .name = "dudect", .root_module = dudect_module });
    const run = b.addRunArtifact(dudect);
    if (b.args) |arguments| run.addArgs(arguments);
    const step = b.step("dudect", "Test signing for timing leaks between keys with dudect (tools/dudect.zig)");
    step.dependOn(&run.step);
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
        .imports = &.{.{ .name = "fn_dsa", .module = module }},
    });
    const vectors = b.addExecutable(.{ .name = "random-vectors", .root_module = vectors_module });
    const run = b.addRunArtifact(vectors);
    if (b.args) |arguments| run.addArgs(arguments);
    const step = b.step("vectors", "Check random-seed vectors from tools/ref/generate --random (zig build vectors -- FILE...)");
    step.dependOn(&run.step);
}

/// C ABI: libfn_dsa.a and the shared library in zig-out/lib, fn_dsa.h in zig-out/include. For iOS
/// only libfn_dsa.a: a shared library would link libSystem from the iOS SDK, and apps link static.
fn addFfi(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) void {
    const ffi_module = b.createModule(.{
        .root_source_file = b.path("src/ffi.zig"),
        .target = target,
        .optimize = optimize,
        .pic = true,
        .link_libc = true,
        .imports = &.{.{ .name = "fn_dsa", .module = module }},
    });
    const step = b.step("test-ffi", "Run the C tests against the static and the shared library");
    const linkages: []const std.builtin.LinkMode = if (target.result.os.tag == .ios) &.{.static} else &.{ .static, .dynamic };
    for (linkages) |linkage| {
        // LLVM: the self-hosted x86_64 backend of Zig 0.15.2 can write a malformed libfn_dsa.a.
        const library = b.addLibrary(.{ .name = "fn_dsa", .root_module = ffi_module, .linkage = linkage, .use_llvm = true });
        library.installHeader(b.path("include/fn_dsa.h"), "fn_dsa.h");
        // On Windows the static library and the import library of the DLL are both fn_dsa.lib.
        const windows_static = linkage == .static and target.result.os.tag == .windows;
        const install = b.addInstallArtifact(library, .{
            .dest_sub_path = if (windows_static) "fn_dsa_static.lib" else null,
        });
        b.getInstallStep().dependOn(&install.step);
        step.dependOn(&addFfiTest(b, library, target, optimize).step);
        step.dependOn(&addFfiBatchTest(b, library, target, optimize).step);
        step.dependOn(&addFfiFormalTest(b, library, target, optimize).step);
    }
    for ([_][]const u8{ "header_check.c", "header_check.cpp" }) |name| {
        step.dependOn(&addHeaderCheck(b, name, target, optimize).step);
    }
}

/// The C ABI as zig-out/wasm/fn_dsa.wasm for wasm32-freestanding (simd128), single-threaded, so
/// without `falcon_verify_batch`. It exports its memory and `__heap_base`, above which the caller
/// manages every buffer.
fn addWasm(b: *std.Build) void {
    const target = b.resolveTargetQuery(.{
        .cpu_arch = .wasm32,
        .os_tag = .freestanding,
        .cpu_features_add = std.Target.wasm.featureSet(&.{.simd128}),
    });
    const wasm_falcon = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .single_threaded = true,
        .strip = true,
    });
    wasm_falcon.addOptions("fault_options", faultOptions(b, false));
    const wasm_module = b.createModule(.{
        .root_source_file = b.path("src/ffi.zig"),
        .target = target,
        .optimize = .ReleaseFast,
        .single_threaded = true,
        .strip = true,
        .imports = &.{.{ .name = "fn_dsa", .module = wasm_falcon }},
    });
    const wasm = b.addExecutable(.{ .name = "fn_dsa", .root_module = wasm_module });
    wasm.entry = .disabled;
    wasm.rdynamic = true;
    wasm_module.export_symbol_names = &.{"__heap_base"};
    const install = b.addInstallArtifact(wasm, .{ .dest_dir = .{ .override = .{ .custom = "wasm" } } });
    const step = b.step("wasm", "Build zig-out/wasm/fn_dsa.wasm (wasm32-freestanding, ReleaseFast)");
    step.dependOn(&install.step);
}

const c_flags = [_][]const u8{ "-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic" };
const cpp_flags = [_][]const u8{ "-std=c++11", "-Wall", "-Wextra", "-Werror", "-pedantic" };

fn addFfiTest(
    b: *std.Build,
    library: *std.Build.Step.Compile,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Run {
    const test_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    test_module.addCSourceFile(.{ .file = b.path("tests/ffi/test_ffi.c"), .flags = &c_flags });
    test_module.addIncludePath(b.path("include"));
    test_module.linkLibrary(library);
    const name = b.fmt("test-ffi-{s}", .{@tagName(library.linkage.?)});
    const executable = b.addExecutable(.{ .name = name, .root_module = test_module });
    const run = b.addRunArtifact(executable);
    run.addFileArg(b.path("vectors/keygen.txt"));
    run.addFileArg(b.path("vectors/verify.txt"));
    run.expectExitCode(0);
    return run;
}

fn addFfiBatchTest(
    b: *std.Build,
    library: *std.Build.Step.Compile,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Run {
    const test_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    test_module.addCSourceFile(.{ .file = b.path("tests/ffi/test_batch.c"), .flags = &c_flags });
    test_module.addIncludePath(b.path("include"));
    test_module.linkLibrary(library);
    const name = b.fmt("test-ffi-batch-{s}", .{@tagName(library.linkage.?)});
    const executable = b.addExecutable(.{ .name = name, .root_module = test_module });
    const run = b.addRunArtifact(executable);
    run.expectExitCode(0);
    return run;
}

/// tests/ffi/test_formal.c: the conformance vectors of vectors/formal through the C ABI.
fn addFfiFormalTest(
    b: *std.Build,
    library: *std.Build.Step.Compile,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Run {
    const test_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    test_module.addCSourceFile(.{ .file = b.path("tests/ffi/test_formal.c"), .flags = &c_flags });
    test_module.addIncludePath(b.path("include"));
    test_module.linkLibrary(library);
    const name = b.fmt("test-ffi-formal-{s}", .{@tagName(library.linkage.?)});
    const executable = b.addExecutable(.{ .name = name, .root_module = test_module });
    const run = b.addRunArtifact(executable);
    for (formal_vector_files) |file| run.addFileArg(b.path(b.fmt("vectors/{s}", .{file})));
    run.expectExitCode(0);
    return run;
}

fn addHeaderCheck(
    b: *std.Build,
    name: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) *std.Build.Step.Compile {
    const check_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    const flags: []const []const u8 = if (std.mem.endsWith(u8, name, ".cpp")) &cpp_flags else &c_flags;
    check_module.addCSourceFile(.{ .file = b.path(b.fmt("tests/ffi/{s}", .{name})), .flags = flags });
    check_module.addIncludePath(b.path("include"));
    return b.addObject(.{ .name = name, .root_module = check_module });
}

/// `zig build dst -- --seed N` runs the simulation against its own library instance with fault
/// injection compiled in; the fuzz tests of `dst/fuzz.zig` join `zig build test`.
fn addSimulation(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) void {
    const faulty_module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    faulty_module.addOptions("fault_options", faultOptions(b, true));
    const simulation_module = b.createModule(.{
        .root_source_file = b.path("dst/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fn_dsa", .module = faulty_module }},
    });
    const simulation = b.addExecutable(.{ .name = "dst", .root_module = simulation_module });
    const run = b.addRunArtifact(simulation);
    run.setCwd(b.path("."));
    if (b.args) |arguments| run.addArgs(arguments);
    const step = b.step("dst", "Deterministic simulation (zig build dst -Doptimize=ReleaseSafe -- --seed N)");
    step.dependOn(&run.step);

    const fuzz_module = b.createModule(.{
        .root_source_file = b.path("dst/fuzz.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "fn_dsa", .module = module }},
    });
    const fuzz_tests = b.addTest(.{ .name = "fuzz", .root_module = fuzz_module });
    b.top_level_steps.get("test").?.step.dependOn(&b.addRunArtifact(fuzz_tests).step);
    b.top_level_steps.get("test-install").?.step.dependOn(&installTest(b, fuzz_tests).step);
}
