// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FNDSAVerifier} from "../../src/FNDSAVerifier.sol";
import {FNDSAVerifier512} from "../../src/FNDSAVerifier512.sol";
import {FNDSAVerifier1024} from "../../src/FNDSAVerifier1024.sol";
import {Harness512, Harness1024} from "../Harness.sol";
import {Cases} from "./Cases.sol";

/// Every entry point that applies to a case, against the verdict it must give: the libraries
/// (encoded key, memory message, key data) and the verifier contracts (encoded key, registered key,
/// ERC-7913). A call that reverts or disagrees is a failure: `strict` reverts on the first one,
/// otherwise they are counted.
abstract contract EntryPoints is Cases {
    bytes4 internal constant ERC7913_VALID = 0x024ad318;
    bytes4 internal constant ERC7913_INVALID = 0xffffffff;

    /// Entry point kinds, for coverage counts.
    uint256 internal constant KIND_RAW = 0;
    uint256 internal constant KIND_ERC7913 = 1;
    uint256 internal constant KIND_PREHASHED = 2;
    uint256 internal constant KIND_SHA256 = 3;
    uint256 internal constant KIND_MU = 4;
    uint256 internal constant KIND_UNKNOWN = 5;
    uint256 internal constant KIND_DIGEST_LENGTH = 6;
    uint256 internal constant KINDS = 7;

    Harness512 internal harness512 = new Harness512();
    Harness1024 internal harness1024 = new Harness1024();
    FNDSAVerifier512 internal verifier512 = new FNDSAVerifier512();
    FNDSAVerifier1024 internal verifier1024 = new FNDSAVerifier1024();

    bool internal strict = true;
    uint256 public reverts;
    uint256 public mismatches;
    uint256 internal calls;

    function harnessOf(uint256 logn) internal view returns (address) {
        return logn == 9 ? address(harness512) : address(harness1024);
    }

    function verifierOf(uint256 logn) internal view returns (FNDSAVerifier) {
        return logn == 9 ? FNDSAVerifier(verifier512) : FNDSAVerifier(verifier1024);
    }

    /// Checks `c` on every entry point that applies; returns the kinds reached as bits.
    function checkCase(uint256 logn, Case memory c, uint256 padding) internal returns (uint256 kinds) {
        bool accepted = c.verdict == ACCEPTED;
        uint8 id = hashIdOf(c.oid);
        (bool registered, bytes32 keyId, address keyData) = registerKey(logn, c);
        if (id == RAW) {
            kinds |= 1 << KIND_RAW;
            checkRaw(logn, c, accepted, registered, keyId, keyData, padding);
            if (c.context.length == 0 && c.message.length == 32) {
                kinds |= 1 << KIND_ERC7913;
                checkErc7913(logn, c, accepted, registered, keyId);
            }
        } else if (id == EXTERNAL_MU) {
            kinds |= 1 << KIND_MU;
            // The Zig verifier checks the context even for an external mu; verifyMu has none.
            if (c.context.length > 255) {
                accepted = oracleCheck(logn, c.key, c.signature, "", c.oid, c.message) == ACCEPTED;
            }
            checkMu(logn, c, accepted, registered, keyId, keyData);
        } else if (id == UNKNOWN) {
            kinds |= 1 << KIND_UNKNOWN;
            if (accepted) fail("the oracle accepts an unknown hash identifier");
            uint8 unsupported = c.oid.length == 0 ? UNKNOWN : uint8(c.oid[c.oid.length - 1]);
            if (digestSize(unsupported) != 0) unsupported = UNKNOWN;
            checkPrehashed(logn, c, unsupported, false, registered, keyId, keyData);
        } else {
            kinds |= 1 << KIND_PREHASHED;
            // Departure from the Zig verifier: a digest must have its hash's length.
            bool lengthMatches = c.message.length == digestSize(id);
            if (accepted && !lengthMatches) kinds |= 1 << KIND_DIGEST_LENGTH;
            checkPrehashed(logn, c, id, accepted && lengthMatches, registered, keyId, keyData);
            if (c.prehashed) {
                kinds |= 1 << KIND_SHA256;
                checkSha256(logn, c, accepted, registered, keyId, keyData);
            }
        }
    }

    function registerKey(uint256 logn, Case memory c)
        internal
        returns (bool registered, bytes32 keyId, address keyData)
    {
        FNDSAVerifier verifier = verifierOf(logn);
        try verifier.register(c.key) returns (bytes32 id) {
            registered = true;
            keyId = id;
            keyData = verifier.keyDataOf(id);
            if (c.verdict == INVALID_KEY) fail("registered a key the oracle refuses");
        } catch (bytes memory reason) {
            if (bytes4(reason) != FNDSAVerifier.InvalidKey.selector) fail("register reverted otherwise");
            if (c.verdict != INVALID_KEY) fail("refused a key the oracle decodes");
        }
    }

    function checkRaw(
        uint256 logn,
        Case memory c,
        bool expected,
        bool registered,
        bytes32 keyId,
        address keyData,
        uint256 padding
    ) internal {
        address harness = harnessOf(logn);
        address verifier = address(verifierOf(logn));
        expectBool(
            harness,
            abi.encodeWithSignature("verify(bytes,bytes,bytes,bytes)", c.key, c.message, c.context, c.signature),
            expected,
            "library verify"
        );
        expectBool(
            harness,
            abi.encodeWithSignature(
                "verifyMemory(bytes,bytes,bytes,bytes,uint256)", c.key, c.message, c.context, c.signature, padding
            ),
            expected,
            "library verifyMemory"
        );
        expectBool(
            verifier,
            abi.encodeWithSignature("verify(bytes,bytes,bytes,bytes)", c.key, c.message, c.context, c.signature),
            expected,
            "verifier verify"
        );
        expectBool(
            verifier,
            abi.encodeWithSignature("verify(bytes32,bytes,bytes,bytes)", keyId, c.message, c.context, c.signature),
            expected && registered,
            "verifier verify, registered key"
        );
        if (!registered) return;
        expectBool(
            harness,
            abi.encodeWithSignature("verify(address,bytes,bytes,bytes)", keyData, c.message, c.context, c.signature),
            expected,
            "library verify, key data"
        );
        expectBool(
            harness,
            abi.encodeWithSignature(
                "verifyMemory(address,bytes,bytes,bytes,uint256)", keyData, c.message, c.context, c.signature, padding
            ),
            expected,
            "library verifyMemory, key data"
        );
    }

    function checkErc7913(uint256 logn, Case memory c, bool expected, bool registered, bytes32 keyId) internal {
        address verifier = address(verifierOf(logn));
        bytes32 hash = bytes32(c.message);
        expectSelector(
            verifier,
            abi.encodeWithSignature("verify(bytes,bytes32,bytes)", c.key, hash, c.signature),
            expected,
            "ERC-7913"
        );
        expectSelector(
            verifier,
            abi.encodeWithSignature("verify(bytes,bytes32,bytes)", abi.encodePacked(keyId), hash, c.signature),
            expected && registered,
            "ERC-7913, registered key"
        );
    }

    function checkMu(uint256 logn, Case memory c, bool expected, bool registered, bytes32 keyId, address keyData)
        internal
    {
        address harness = harnessOf(logn);
        address verifier = address(verifierOf(logn));
        expectBool(
            harness,
            abi.encodeWithSignature("verifyMu(bytes,bytes,bytes)", c.key, c.message, c.signature),
            expected,
            "library verifyMu"
        );
        expectBool(
            verifier,
            abi.encodeWithSignature("verifyMu(bytes,bytes,bytes)", c.key, c.message, c.signature),
            expected,
            "verifier verifyMu"
        );
        expectBool(
            verifier,
            abi.encodeWithSignature("verifyMu(bytes32,bytes,bytes)", keyId, c.message, c.signature),
            expected && registered,
            "verifier verifyMu, registered key"
        );
        if (!registered) return;
        expectBool(
            harness,
            abi.encodeWithSignature("verifyMu(address,bytes,bytes)", keyData, c.message, c.signature),
            expected,
            "library verifyMu, key data"
        );
    }

    function checkPrehashed(
        uint256 logn,
        Case memory c,
        uint8 id,
        bool expected,
        bool registered,
        bytes32 keyId,
        address keyData
    ) internal {
        address harness = harnessOf(logn);
        address verifier = address(verifierOf(logn));
        expectBool(
            harness,
            abi.encodeWithSignature(
                "verifyPrehashed(bytes,uint8,bytes,bytes,bytes)", c.key, id, c.message, c.context, c.signature
            ),
            expected,
            "library verifyPrehashed"
        );
        expectBool(
            verifier,
            abi.encodeWithSignature(
                "verifyPrehashed(bytes,uint8,bytes,bytes,bytes)", c.key, id, c.message, c.context, c.signature
            ),
            expected,
            "verifier verifyPrehashed"
        );
        expectBool(
            verifier,
            abi.encodeWithSignature(
                "verifyPrehashed(bytes32,uint8,bytes,bytes,bytes)", keyId, id, c.message, c.context, c.signature
            ),
            expected && registered,
            "verifier verifyPrehashed, registered key"
        );
        if (!registered) return;
        expectBool(
            harness,
            abi.encodeWithSignature(
                "verifyPrehashed(address,uint8,bytes,bytes,bytes)", keyData, id, c.message, c.context, c.signature
            ),
            expected,
            "library verifyPrehashed, key data"
        );
    }

    function checkSha256(uint256 logn, Case memory c, bool expected, bool registered, bytes32 keyId, address keyData)
        internal
    {
        address harness = harnessOf(logn);
        address verifier = address(verifierOf(logn));
        expectBool(
            harness,
            abi.encodeWithSignature(
                "verifyPrehashSha256(bytes,bytes,bytes,bytes)", c.key, c.preimage, c.context, c.signature
            ),
            expected,
            "library verifyPrehashSha256"
        );
        expectBool(
            verifier,
            abi.encodeWithSignature(
                "verifyPrehashSha256(bytes,bytes,bytes,bytes)", c.key, c.preimage, c.context, c.signature
            ),
            expected,
            "verifier verifyPrehashSha256"
        );
        expectBool(
            verifier,
            abi.encodeWithSignature(
                "verifyPrehashSha256(bytes32,bytes,bytes,bytes)", keyId, c.preimage, c.context, c.signature
            ),
            expected && registered,
            "verifier verifyPrehashSha256, registered key"
        );
        if (!registered) return;
        expectBool(
            harness,
            abi.encodeWithSignature(
                "verifyPrehashSha256(address,bytes,bytes,bytes)", keyData, c.preimage, c.context, c.signature
            ),
            expected,
            "library verifyPrehashSha256, key data"
        );
    }

    function expectBool(address target, bytes memory data, bool expected, string memory label) internal {
        calls++;
        (bool success, bytes memory result) = target.staticcall(data);
        if (!success || result.length != 32) return reverted(label);
        if (abi.decode(result, (bool)) != expected) mismatch(label, expected);
    }

    function expectSelector(address target, bytes memory data, bool expected, string memory label) internal {
        calls++;
        (bool success, bytes memory result) = target.staticcall(data);
        if (!success || result.length != 32) return reverted(label);
        bytes4 value = abi.decode(result, (bytes4));
        if (value != (expected ? ERC7913_VALID : ERC7913_INVALID)) mismatch(label, expected);
    }

    function reverted(string memory label) private {
        reverts++;
        if (strict) revert(string.concat(label, ": reverted"));
    }

    function mismatch(string memory label, bool expected) private {
        mismatches++;
        if (strict) {
            revert(string.concat(label, expected ? ": rejected, oracle accepts" : ": accepted, oracle rejects"));
        }
    }

    function fail(string memory message) internal {
        mismatches++;
        if (strict) revert(message);
    }
}
