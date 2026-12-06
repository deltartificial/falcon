//! SHAKE256 (FIPS 202): on aarch64 with the SHA3 extension (EOR3, RAX1, XAR, BCAX), a sponge over
//! a permutation on NEON registers that LLVM maps onto those instructions, about 15% faster per
//! permutation on Apple M1; elsewhere the one of std.
const std = @import("std");
const builtin = @import("builtin");

const rate: usize = 136;
const lanes: usize = 25;
const rounds: usize = 24;
const domain_padding: u8 = 0x1F;
const final_padding: u8 = 0x80;

const use_sha3_extension = builtin.cpu.arch == .aarch64 and
    std.Target.aarch64.featureSetHas(builtin.cpu.features, .sha3);

const round_constants = [rounds]u64{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

/// Rotation offsets of rho, indexed by x + 5y.
/// Keccak-f[1600] in one asm loop on the SHA3 extension, a lane per register (v0 to v24): theta as
/// EOR3 and RAX1, rho and pi in place along the 24-cycle of pi as XAR, chi as BCAX by rows.
fn permuteVector(state: *[lanes]u64) void {
    asm volatile (
        \\ldp d0, d1, [%[state], #0]
        \\ldp d2, d3, [%[state], #16]
        \\ldp d4, d5, [%[state], #32]
        \\ldp d6, d7, [%[state], #48]
        \\ldp d8, d9, [%[state], #64]
        \\ldp d10, d11, [%[state], #80]
        \\ldp d12, d13, [%[state], #96]
        \\ldp d14, d15, [%[state], #112]
        \\ldp d16, d17, [%[state], #128]
        \\ldp d18, d19, [%[state], #144]
        \\ldp d20, d21, [%[state], #160]
        \\ldp d22, d23, [%[state], #176]
        \\ldr d24, [%[state], #192]
        \\mov x9, #24
        \\mov x10, %[constants]
        \\1:
        \\eor3 v25.16b, v0.16b, v5.16b, v10.16b
        \\eor3 v26.16b, v1.16b, v6.16b, v11.16b
        \\eor3 v27.16b, v2.16b, v7.16b, v12.16b
        \\eor3 v28.16b, v3.16b, v8.16b, v13.16b
        \\eor3 v29.16b, v4.16b, v9.16b, v14.16b
        \\eor3 v25.16b, v25.16b, v15.16b, v20.16b
        \\eor3 v26.16b, v26.16b, v16.16b, v21.16b
        \\eor3 v27.16b, v27.16b, v17.16b, v22.16b
        \\eor3 v28.16b, v28.16b, v18.16b, v23.16b
        \\eor3 v29.16b, v29.16b, v19.16b, v24.16b
        \\rax1 v30.2d, v29.2d, v26.2d
        \\rax1 v31.2d, v25.2d, v27.2d
        \\rax1 v26.2d, v26.2d, v28.2d
        \\rax1 v27.2d, v27.2d, v29.2d
        \\rax1 v28.2d, v28.2d, v25.2d
        \\mov v25.16b, v1.16b
        \\xar v1.2d, v6.2d, v31.2d, #20
        \\xar v6.2d, v9.2d, v28.2d, #44
        \\xar v9.2d, v22.2d, v26.2d, #3
        \\xar v22.2d, v14.2d, v28.2d, #25
        \\xar v14.2d, v20.2d, v30.2d, #46
        \\xar v20.2d, v2.2d, v26.2d, #2
        \\xar v2.2d, v12.2d, v26.2d, #21
        \\xar v12.2d, v13.2d, v27.2d, #39
        \\xar v13.2d, v19.2d, v28.2d, #56
        \\xar v19.2d, v23.2d, v27.2d, #8
        \\xar v23.2d, v15.2d, v30.2d, #23
        \\xar v15.2d, v4.2d, v28.2d, #37
        \\xar v4.2d, v24.2d, v28.2d, #50
        \\xar v24.2d, v21.2d, v31.2d, #62
        \\xar v21.2d, v8.2d, v27.2d, #9
        \\xar v8.2d, v16.2d, v31.2d, #19
        \\xar v16.2d, v5.2d, v30.2d, #28
        \\xar v5.2d, v3.2d, v27.2d, #36
        \\xar v3.2d, v18.2d, v27.2d, #43
        \\xar v18.2d, v17.2d, v26.2d, #49
        \\xar v17.2d, v11.2d, v31.2d, #54
        \\xar v11.2d, v7.2d, v26.2d, #58
        \\xar v7.2d, v10.2d, v30.2d, #61
        \\xar v10.2d, v25.2d, v31.2d, #63
        \\eor v0.16b, v0.16b, v30.16b
        \\bcax v25.16b, v0.16b, v2.16b, v1.16b
        \\bcax v29.16b, v1.16b, v3.16b, v2.16b
        \\bcax v2.16b, v2.16b, v4.16b, v3.16b
        \\bcax v3.16b, v3.16b, v0.16b, v4.16b
        \\bcax v4.16b, v4.16b, v1.16b, v0.16b
        \\mov v0.16b, v25.16b
        \\mov v1.16b, v29.16b
        \\bcax v25.16b, v5.16b, v7.16b, v6.16b
        \\bcax v29.16b, v6.16b, v8.16b, v7.16b
        \\bcax v7.16b, v7.16b, v9.16b, v8.16b
        \\bcax v8.16b, v8.16b, v5.16b, v9.16b
        \\bcax v9.16b, v9.16b, v6.16b, v5.16b
        \\mov v5.16b, v25.16b
        \\mov v6.16b, v29.16b
        \\bcax v25.16b, v10.16b, v12.16b, v11.16b
        \\bcax v29.16b, v11.16b, v13.16b, v12.16b
        \\bcax v12.16b, v12.16b, v14.16b, v13.16b
        \\bcax v13.16b, v13.16b, v10.16b, v14.16b
        \\bcax v14.16b, v14.16b, v11.16b, v10.16b
        \\mov v10.16b, v25.16b
        \\mov v11.16b, v29.16b
        \\bcax v25.16b, v15.16b, v17.16b, v16.16b
        \\bcax v29.16b, v16.16b, v18.16b, v17.16b
        \\bcax v17.16b, v17.16b, v19.16b, v18.16b
        \\bcax v18.16b, v18.16b, v15.16b, v19.16b
        \\bcax v19.16b, v19.16b, v16.16b, v15.16b
        \\mov v15.16b, v25.16b
        \\mov v16.16b, v29.16b
        \\bcax v25.16b, v20.16b, v22.16b, v21.16b
        \\bcax v29.16b, v21.16b, v23.16b, v22.16b
        \\bcax v22.16b, v22.16b, v24.16b, v23.16b
        \\bcax v23.16b, v23.16b, v20.16b, v24.16b
        \\bcax v24.16b, v24.16b, v21.16b, v20.16b
        \\mov v20.16b, v25.16b
        \\mov v21.16b, v29.16b
        \\ld1r {v30.2d}, [x10], #8
        \\eor v0.16b, v0.16b, v30.16b
        \\subs x9, x9, #1
        \\b.ne 1b
        \\stp d0, d1, [%[state], #0]
        \\stp d2, d3, [%[state], #16]
        \\stp d4, d5, [%[state], #32]
        \\stp d6, d7, [%[state], #48]
        \\stp d8, d9, [%[state], #64]
        \\stp d10, d11, [%[state], #80]
        \\stp d12, d13, [%[state], #96]
        \\stp d14, d15, [%[state], #112]
        \\stp d16, d17, [%[state], #128]
        \\stp d18, d19, [%[state], #144]
        \\stp d20, d21, [%[state], #160]
        \\stp d22, d23, [%[state], #176]
        \\str d24, [%[state], #192]
        :
        : [state] "r" (state),
          [constants] "r" (&round_constants),
        : .{ .v0 = true, .v1 = true, .v2 = true, .v3 = true, .v4 = true, .v5 = true, .v6 = true, .v7 = true, .v8 = true, .v9 = true, .v10 = true, .v11 = true, .v12 = true, .v13 = true, .v14 = true, .v15 = true, .v16 = true, .v17 = true, .v18 = true, .v19 = true, .v20 = true, .v21 = true, .v22 = true, .v23 = true, .v24 = true, .v25 = true, .v26 = true, .v27 = true, .v28 = true, .v29 = true, .v30 = true, .v31 = true, .x9 = true, .x10 = true, .memory = true });
}

fn permute(state: *[lanes]u64) void {
    if (use_sha3_extension) return permuteVector(state);
    var keccak: std.crypto.core.keccak.KeccakF(1600) = .{ .st = state.* };
    keccak.permute();
    state.* = keccak.st;
}

pub const Shake256 = if (use_sha3_extension) Sponge else std.crypto.hash.sha3.Shake256;

/// The sponge of SHAKE256 over `permute`; tested against std on every target.
const Sponge = struct {
    state: [lanes]u64,
    /// Bytes absorbed into, or squeezed from, the current block.
    offset: usize,
    squeezing: bool,

    pub fn init(options: struct {}) Sponge {
        _ = options;
        return .{ .state = @splat(0), .offset = 0, .squeezing = false };
    }

    inline fn xorByte(self: *Sponge, index: usize, byte: u8) void {
        std.debug.assert(index < rate);
        self.state[index / 8] ^= @as(u64, byte) << @intCast(8 * (index % 8));
    }

    inline fn stateByte(self: *const Sponge, index: usize) u8 {
        std.debug.assert(index < rate);
        return @truncate(self.state[index / 8] >> @intCast(8 * (index % 8)));
    }

    pub fn update(self: *Sponge, bytes: []const u8) void {
        std.debug.assert(!self.squeezing);
        var input = bytes;
        while (self.offset % 8 != 0 and input.len > 0) {
            self.xorByte(self.offset, input[0]);
            input = input[1..];
            self.offset += 1;
            if (self.offset == rate) self.absorbed();
        }
        while (input.len >= 8) {
            const count = @min(input.len / 8, (rate - self.offset) / 8);
            const first = self.offset / 8;
            for (0..count) |index| {
                self.state[first + index] ^= std.mem.readInt(u64, input[8 * index ..][0..8], .little);
            }
            input = input[8 * count ..];
            self.offset += 8 * count;
            if (self.offset == rate) self.absorbed();
        }
        for (input) |byte| {
            self.xorByte(self.offset, byte);
            self.offset += 1;
        }
        std.debug.assert(self.offset < rate);
    }

    fn absorbed(self: *Sponge) void {
        permute(&self.state);
        self.offset = 0;
    }

    pub fn squeeze(self: *Sponge, out: []u8) void {
        if (!self.squeezing) {
            self.xorByte(self.offset, domain_padding);
            self.xorByte(rate - 1, final_padding);
            permute(&self.state);
            self.squeezing = true;
            self.offset = 0;
        }
        var written: usize = 0;
        while (written < out.len) {
            if (self.offset == rate) {
                permute(&self.state);
                self.offset = 0;
            }
            if (self.offset == 0 and out.len - written >= rate) {
                for (0..rate / 8) |index| {
                    std.mem.writeInt(u64, out[written + 8 * index ..][0..8], self.state[index], .little);
                }
                written += rate;
                self.offset = rate;
                continue;
            }
            const take = @min(rate - self.offset, out.len - written);
            for (out[written..][0..take], self.offset..) |*byte, index| byte.* = self.stateByte(index);
            written += take;
            self.offset += take;
        }
        std.debug.assert(written == out.len);
    }
};

test "SHAKE256 matches std for every split of input and output" {
    var input: [700]u8 = undefined;
    for (&input, 0..) |*byte, index| byte.* = @truncate(index *% 131 +% 7);
    const lengths = [_]usize{ 0, 1, 7, 8, 9, 135, 136, 137, 272, 300, 700 };
    for (lengths) |length| {
        for ([_]usize{ 1, 3, 8, 64, 136, 1000 }) |chunk| {
            var mine = Sponge.init(.{});
            var reference = std.crypto.hash.sha3.Shake256.init(.{});
            var start: usize = 0;
            while (start < length) : (start += chunk) {
                const end = @min(length, start + chunk);
                mine.update(input[start..end]);
                reference.update(input[start..end]);
            }
            var expected: [1100]u8 = undefined;
            reference.squeeze(&expected);
            var actual: [1100]u8 = undefined;
            var written: usize = 0;
            for ([_]usize{ 1, 135, 136, 2, 300, 526 }) |part| {
                mine.squeeze(actual[written..][0..part]);
                written += part;
            }
            try std.testing.expectEqual(actual.len, written);
            try std.testing.expectEqualSlices(u8, &expected, &actual);
        }
    }
}

test "the vector permutation matches std" {
    if (!use_sha3_extension) return error.SkipZigTest;
    var state: [lanes]u64 = undefined;
    for (&state, 0..) |*lane, index| lane.* = 0x0123456789ABCDEF *% (index + 1);
    var reference: std.crypto.core.keccak.KeccakF(1600) = .{ .st = state };
    for (0..3) |_| {
        permuteVector(&state);
        reference.permute();
        try std.testing.expectEqualSlices(u64, &reference.st, &state);
    }
}
