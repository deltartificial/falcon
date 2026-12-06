//! Batch verification: over items built from the case, `verifyBatch` must give, for any worker
//! count, the result of verifying each item alone.
const std = @import("std");
const falcon = @import("fn_dsa");
const report = @import("report.zig");
const case = @import("case.zig");

const params = falcon.params;
const Item = falcon.batch.Item;
const expect = report.expect;

const flips: usize = 8;
const items_max: usize = 2 * flips + 8;
const worker_counts = [_]u32{ 1, 2, 5 };

fn alone(item: *const Item) bool {
    const key = switch (item.verifying_key) {
        .decoded => |key| key.*,
        .encoded => |bytes| falcon.VerifyingKey.decode(bytes) catch return false,
    };
    return key.verify(item.signature, item.context, item.id, item.message) catch false;
}

pub fn run(state: *const case.State) report.PropertyError!void {
    const input = state.input;
    const signature = state.signature();
    const vk = state.verifyingKey();
    const decoded = falcon.VerifyingKey.decode(vk) catch return report.fail("generated verifying key rejected", .{});
    var altered: [flips][params.signatureSize(params.logn_max)]u8 = undefined;
    var items: [items_max]Item = undefined;
    var count: usize = 0;
    const honest: Item = .{
        .verifying_key = .{ .encoded = vk },
        .signature = signature,
        .context = input.context(),
        .id = input.id(),
        .message = input.message(),
    };
    for (&altered) |*buffer| {
        const copy = buffer[0..signature.len];
        @memcpy(copy, signature);
        const bit = case.below(state.prng, signature.len * 8);
        copy[bit / 8] ^= @as(u8, 1) << @intCast(bit % 8);
        items[count] = honest;
        items[count].signature = copy;
        items[count + 1] = items[count];
        items[count + 1].verifying_key = .{ .decoded = &decoded };
        count += 2;
    }
    const long_context: [params.context_size_max + 1]u8 = @splat(0);
    const variants = [_]Item{
        honest,
        .{ .verifying_key = .{ .decoded = &decoded }, .signature = signature, .context = input.context(), .id = input.id(), .message = input.message() },
        .{ .verifying_key = .{ .encoded = vk[0 .. vk.len - 1] }, .signature = signature, .context = input.context(), .id = input.id(), .message = input.message() },
        .{ .verifying_key = .{ .encoded = vk }, .signature = signature[0 .. signature.len - 1], .context = input.context(), .id = input.id(), .message = input.message() },
        .{ .verifying_key = .{ .encoded = vk }, .signature = signature, .context = &long_context, .id = input.id(), .message = input.message() },
        .{ .verifying_key = .{ .encoded = vk }, .signature = signature, .context = input.context(), .id = .external_mu, .message = input.message() },
        .{ .verifying_key = .{ .decoded = &decoded }, .signature = signature, .context = "other", .id = input.id(), .message = input.message() },
        .{ .verifying_key = .{ .decoded = &decoded }, .signature = signature, .context = input.context(), .id = .raw, .message = "" },
    };
    for (variants) |variant| {
        items[count] = variant;
        count += 1;
    }
    std.debug.assert(count == items_max);
    try check(state, &items);
}

fn check(state: *const case.State, items: []const Item) report.PropertyError!void {
    var expected: [items_max]bool = undefined;
    for (items, expected[0..items.len]) |*item, *result| result.* = alone(item);
    try expect(expected[2 * flips] and expected[2 * flips + 1], "the honest signature does not verify", .{});
    var results: [items_max]bool = undefined;
    for (worker_counts) |workers| {
        @memset(&results, false);
        falcon.batch.verifyBatch(items, results[0..items.len], .{ .workers = workers, .inline_threshold = 0 });
        for (expected[0..items.len], results[0..items.len], 0..) |want, got, index| {
            try expect(want == got, "batch item {d} with {d} workers: {} alone, {} in the batch", .{ index, workers, want, got });
        }
    }
    state.stats.batch_items += items.len;
}
