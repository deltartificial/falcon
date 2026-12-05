//! Fault injection for tests and the deterministic simulation in `dst/`. The call sites in signing
//! are compiled only when the `fault_options.enabled` build option is set; the exported module
//! leaves it off.
const std = @import("std");

const options = @import("fault_options");

pub const enabled: bool = options.enabled;

/// For the benchmark harness of `bench/zig` only: signatures are released without the check of
/// `SigningKey.sign`, to time what the check costs. Every other build of the library leaves it off.
pub const unhardened: bool = @hasDecl(options, "unhardened") and options.unhardened;

comptime {
    std.debug.assert(!(enabled and unhardened));
}

/// Buffers a fault can land in while signing.
pub const Site = enum { s2, sampled, signature, basis };

/// Flip bit `bit` of byte `index` (modulo the buffer length) the next time `site` is reached.
pub const Plan = struct {
    site: Site,
    index: usize,
    bit: u3,
};

var armed: ?Plan = null;
var fired: bool = false;

pub fn arm(plan: Plan) void {
    std.debug.assert(enabled);
    armed = plan;
    fired = false;
}

/// Disarm and report whether the armed fault was injected.
pub fn disarm() bool {
    std.debug.assert(enabled);
    armed = null;
    return fired;
}

pub fn inject(site: Site, bytes: []u8) void {
    comptime std.debug.assert(enabled);
    std.debug.assert(bytes.len > 0);
    const plan = armed orelse return;
    if (plan.site != site) return;
    bytes[plan.index % bytes.len] ^= @as(u8, 1) << plan.bit;
    armed = null;
    fired = true;
}
