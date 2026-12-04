// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {Falcon512} from "../src/Falcon512.sol";
import {FalconKeyRegistry} from "../src/FalconKeyRegistry.sol";
import {FalconCases} from "./Falcon512.t.sol";

/// The registry gives the same verdicts as verification from the encoded key.
contract FalconKeyRegistryTest is FalconCases {
    FalconKeyRegistry internal registry = new FalconKeyRegistry();

    function registryVerdict(Case memory c) internal returns (uint256) {
        bytes32 id;
        try registry.register(c.key) returns (bytes32 registered) {
            id = registered;
        } catch (bytes memory reason) {
            assertTrue(bytes4(reason) == Falcon512.InvalidKey.selector, "register reverts with InvalidKey");
            return INVALID_KEY;
        }
        assertTrue(id == keccak256(c.key), "id");
        try registry.verify(id, c.signature, c.context, c.hashIdentifier, c.message) returns (bool accepted) {
            return accepted ? ACCEPTED : REJECTED;
        } catch (bytes memory reason) {
            bytes4 selector = bytes4(reason);
            if (selector == Falcon512.ContextTooLong.selector) return CONTEXT_TOO_LONG;
            if (selector == Falcon512.InvalidExternalMu.selector) return INVALID_EXTERNAL_MU;
            revert("unexpected revert");
        }
    }

    function testRegistryKnownAnswers() public {
        for (uint256 index = 0; index < 20; index++) {
            Case memory c = oracle("kat", vm.toString(index));
            assertEq(registryVerdict(c), ACCEPTED, "registry accepts");
            bytes32 id = registry.register(c.key);
            if (c.hashIdentifier.length == 1 && c.hashIdentifier[0] == 0) {
                assertTrue(registry.verify(id, c.signature, c.context, c.message), "raw entry point");
            }
            c.context = bytes.concat(c.context, "x");
            assertEq(registryVerdict(c), REJECTED, "wrong context");
        }
    }

    function testFuzzRegistryDifferential(bytes32 seed) public {
        Case memory c = oracle("fuzz", vm.toString(seed));
        assertEq(registryVerdict(c), c.verdict, "registry verdict differs from Zig");
    }

    function testUnknownKey() public view {
        try registry.verify(bytes32(0), "", "", "") returns (bool) {
            revert("unknown key accepted");
        } catch (bytes memory reason) {
            assertTrue(bytes4(reason) == FalconKeyRegistry.UnknownKey.selector, "UnknownKey");
        }
    }

    function testDecodedKeyMatchesStoredData() public {
        Case memory c = oracle("kat", "0");
        bytes32 id = registry.register(c.key);
        bytes memory stored = registry.keyDataOf(id).code;
        assertEq(stored, bytes.concat(hex"00", harness.decodeKey(c.key)), "stored key data");
        assertEq(stored.length, 1 + Falcon512.KEY_DATA_SIZE, "size");
    }
}
