// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {EntryPoints} from "./utils/EntryPoints.sol";
import {TestBase} from "./utils/Vm.sol";

/// Calls every entry point that applies on fuzzed inputs, counting reverts and disagreements with
/// the Zig verifier instead of stopping at the first.
contract Handler is EntryPoints {
    uint256 internal constant KEY_MAX = 1801;
    uint256 internal constant SIGNATURE_MAX = 1288;
    uint256 internal constant DATA_MAX = 600;

    uint256 public cases;

    constructor() {
        strict = false;
    }

    /// A signed case of the oracle and its mutation.
    function verifyOracleCase(bool large, bytes32 seed, uint16 padding) external {
        uint256 logn = large ? 10 : 9;
        checkCase(logn, oracle(logn, seed), padding);
        cases++;
    }

    /// Fuzzed bytes, given the right lengths and headers by `shape`, under a fuzzed hash identifier;
    /// the verdict is the oracle's on exactly these bytes.
    function verifyArbitrary(
        bool large,
        uint8 shape,
        uint8 hashId,
        bytes memory key,
        bytes memory signature,
        bytes memory context,
        bytes memory message
    ) external {
        uint256 logn = large ? 10 : 9;
        Case memory c;
        c.key = shape & 1 != 0 ? sized(key, logn == 9 ? 897 : 1793, uint8(logn)) : truncated(key, KEY_MAX);
        c.signature = shape & 2 != 0
            ? sized(signature, logn == 9 ? 666 : 1280, uint8(0x30 + logn))
            : truncated(signature, SIGNATURE_MAX);
        c.context = truncated(context, shape & 4 != 0 ? 300 : 255);
        c.message = truncated(message, DATA_MAX);
        uint8 id = [RAW, EXTERNAL_MU, 0x01, 0x08, 0x0c, hashId][shape >> 5 < 6 ? shape >> 5 : 5];
        if (id == EXTERNAL_MU && shape & 8 != 0) c.message = sized(message, 64, 0);
        if (id != RAW && id != EXTERNAL_MU && digestSize(id) != 0 && shape & 16 != 0) {
            c.message = sized(message, digestSize(id), 0);
        }
        c.oid = oidOf(id);
        c.verdict = oracleCheck(logn, c.key, c.signature, c.context, c.oid, c.message);
        checkCase(logn, c, uint256(hashId) * 101);
        cases++;
    }

    /// `data` resized to `length`, its first byte set to `header` when `header` is not 0.
    function sized(bytes memory data, uint256 length, uint8 header) internal pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i = 0; i < length && i < data.length; i++) {
            out[i] = data[i];
        }
        if (header != 0) out[0] = bytes1(header);
    }

    function truncated(bytes memory data, uint256 length) internal pure returns (bytes memory) {
        return data.length <= length ? data : sized(data, length, 0);
    }
}

/// Invariants over the handler's calls: no entry point ever reverts, and every verdict is the Zig
/// verifier's (with the documented digest length check).
contract InvariantTest is TestBase {
    Handler internal handler;

    function setUp() public {
        handler = new Handler();
    }

    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function invariant_neverReverts() public view {
        assertEq(handler.reverts(), 0, "an entry point reverted");
    }

    function invariant_agreesWithOracle() public view {
        assertEq(handler.mismatches(), 0, "a verdict differs from the Zig verifier");
    }
}
