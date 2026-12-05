//! The library as seen by the CBMC harnesses: emitted as C (`zig build-obj -ofmt=c`, ReleaseSafe),
//! with the C ABI of src/ffi.zig and a few internal functions exported. Every safety check of
//! the Zig code (bounds, integer overflow, unreachable, failed std.debug.assert) calls
//! `cbmc_zig_panic`, which the harnesses define as a failed CBMC assertion.

const std = @import("std");
const falcon = @import("falcon");
const ffi = @import("ffi");

comptime {
    _ = ffi;
}

extern fn cbmc_zig_panic(message: [*:0]const u8) noreturn;

pub const panic = struct {
    pub fn call(_: []const u8, _: ?usize) noreturn {
        cbmc_zig_panic("panic");
    }
    pub fn sentinelMismatch(_: anytype, _: anytype) noreturn {
        cbmc_zig_panic("sentinel mismatch");
    }
    pub fn unwrapError(_: anyerror) noreturn {
        cbmc_zig_panic("unwrap error");
    }
    pub fn outOfBounds(_: usize, _: usize) noreturn {
        cbmc_zig_panic("index out of bounds");
    }
    pub fn startGreaterThanEnd(_: usize, _: usize) noreturn {
        cbmc_zig_panic("slice start greater than end");
    }
    pub fn inactiveUnionField(_: anytype, _: anytype) noreturn {
        cbmc_zig_panic("inactive union field");
    }
    pub fn sliceCastLenRemainder(_: usize) noreturn {
        cbmc_zig_panic("slice cast length remainder");
    }
    pub fn reachedUnreachable() noreturn {
        cbmc_zig_panic("reached unreachable (failed assertion)");
    }
    pub fn unwrapNull() noreturn {
        cbmc_zig_panic("unwrap null");
    }
    pub fn castToNull() noreturn {
        cbmc_zig_panic("cast to null");
    }
    pub fn incorrectAlignment() noreturn {
        cbmc_zig_panic("incorrect alignment");
    }
    pub fn invalidErrorCode() noreturn {
        cbmc_zig_panic("invalid error code");
    }
    pub fn integerOutOfBounds() noreturn {
        cbmc_zig_panic("integer out of bounds");
    }
    pub fn integerOverflow() noreturn {
        cbmc_zig_panic("integer overflow");
    }
    pub fn shlOverflow() noreturn {
        cbmc_zig_panic("shift left overflow");
    }
    pub fn shrOverflow() noreturn {
        cbmc_zig_panic("shift right overflow");
    }
    pub fn divideByZero() noreturn {
        cbmc_zig_panic("divide by zero");
    }
    pub fn exactDivisionRemainder() noreturn {
        cbmc_zig_panic("exact division remainder");
    }
    pub fn integerPartOutOfBounds() noreturn {
        cbmc_zig_panic("integer part out of bounds");
    }
    pub fn corruptSwitch() noreturn {
        cbmc_zig_panic("corrupt switch");
    }
    pub fn shiftRhsTooBig() noreturn {
        cbmc_zig_panic("shift amount too big");
    }
    pub fn invalidEnumValue() noreturn {
        cbmc_zig_panic("invalid enum value");
    }
    pub fn forLenMismatch() noreturn {
        cbmc_zig_panic("for length mismatch");
    }
    pub fn copyLenMismatch() noreturn {
        cbmc_zig_panic("copy length mismatch");
    }
    pub fn memcpyAlias() noreturn {
        cbmc_zig_panic("memcpy alias");
    }
    pub fn noreturnReturned() noreturn {
        cbmc_zig_panic("noreturn returned");
    }
};

/// codec.compressedDecode on `n` coefficients.
export fn cbmc_compressed_decode(in: [*]const u8, in_length: usize, v: [*]i16, n: usize) bool {
    return falcon.codec.compressedDecode(in[0..in_length], v[0..n]);
}

/// codec.compressedEncode of `n` coefficients into exactly `out_length` bytes.
export fn cbmc_compressed_encode(s: [*]const i16, n: usize, out: [*]u8, out_length: usize) bool {
    return falcon.codec.compressedEncode(s[0..n], out[0..out_length]);
}

/// codec.modqDecode of `n` coefficients: the bytes read, or `rejected`.
export fn cbmc_modq_decode(in: [*]const u8, in_length: usize, h: [*]u16, n: usize) usize {
    return falcon.codec.modqDecode(in[0..in_length], h[0..n]) orelse rejected;
}

/// codec.modqEncode of `n` coefficients: the bytes written.
export fn cbmc_modq_encode(h: [*]const u16, n: usize, out: [*]u8, out_length: usize) usize {
    return falcon.codec.modqEncode(h[0..n], out[0..out_length]);
}

const rejected = std.math.maxInt(usize);

/// hash.computeMu for a hash identifier code of the C ABI (src/ffi.zig); false, with nothing
/// hashed, for a code the C ABI rejects, for external mu and for a context over 255 bytes.
export fn cbmc_compute_mu(
    hashed_key: *const [falcon.params.hashed_key_size]u8,
    context: [*]const u8,
    context_length: usize,
    hash_id: u32,
    message: [*]const u8,
    message_length: usize,
    mu: *[falcon.params.mu_size]u8,
) bool {
    const id = ffi.hashIdentifier(hash_id) orelse return false;
    if (id.isExternalMu()) return false;
    if (context_length > falcon.params.context_size_max) return false;
    falcon.hash.computeMu(hashed_key, context[0..context_length], id, message[0..message_length], mu);
    return true;
}

/// Whether caller storage holds a decoded signing key, as the C ABI tells (src/ffi.zig).
export fn cbmc_signing_key_decoded(storage: *const anyopaque) bool {
    const decoded: *const ffi.DecodedSigningKey = @ptrCast(@alignCast(storage));
    return decoded.magic == ffi.signing_key_magic;
}
