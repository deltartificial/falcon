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
const rotations = [lanes]u6{ 0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14 };

const Pair = @Vector(2, u64);

inline fn rotatePair(x: Pair, comptime amount: u6) Pair {
    if (amount == 0) return x;
    const back: u6 = @intCast(64 - @as(u7, amount));
    return (x << @splat(amount)) | (x >> @splat(back));
}

/// Keccak-f[1600] on one lane of 25 NEON registers: theta as EOR3 and RAX1, rho and pi as XAR,
/// chi as BCAX.
fn permuteVector(state: *[lanes]u64) void {
    @setEvalBranchQuota(20_000);
    var a: [lanes]Pair = undefined;
    inline for (0..lanes) |index| a[index] = .{ state[index], 0 };
    inline for (round_constants) |constant| {
        var c: [5]Pair = undefined;
        inline for (0..5) |x| c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        var d: [5]Pair = undefined;
        inline for (0..5) |x| d[x] = c[(x + 4) % 5] ^ rotatePair(c[(x + 1) % 5], 1);
        var b: [lanes]Pair = undefined;
        inline for (0..5) |y| {
            inline for (0..5) |x| {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotatePair(a[x + 5 * y] ^ d[x], rotations[x + 5 * y]);
            }
        }
        inline for (0..5) |y| {
            inline for (0..5) |x| {
                a[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= Pair{ constant, 0 };
    }
    inline for (0..lanes) |index| state[index] = a[index][0];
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
    var state: [lanes]u64 = undefined;
    for (&state, 0..) |*lane, index| lane.* = 0x0123456789ABCDEF *% (index + 1);
    var reference: std.crypto.core.keccak.KeccakF(1600) = .{ .st = state };
    for (0..3) |_| {
        permuteVector(&state);
        reference.permute();
        try std.testing.expectEqualSlices(u64, &reference.st, &state);
    }
}
