// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FNDSAVerifier} from "../src/FNDSAVerifier.sol";
import {FNDSAVerifier512} from "../src/FNDSAVerifier512.sol";
import {FNDSAVerifier1024} from "../src/FNDSAVerifier1024.sol";
import {IHarness, Harness512, Harness1024, NormHarness} from "./Harness.sol";
import {Cases} from "./utils/Cases.sol";

/// Properties on the known answers of test/fixtures (the 20 signatures per degree of vectors/):
/// each verifies through every entry point that applies, and any single-bit change of key or
/// signature, any change of context or message, any other hash identifier or degree is rejected,
/// by a call that returns false rather than reverting.
contract PropertiesTest is Cases {
    IHarness internal harness512 = new Harness512();
    IHarness internal harness1024 = new Harness1024();
    FNDSAVerifier internal verifier512 = new FNDSAVerifier512();
    FNDSAVerifier internal verifier1024 = new FNDSAVerifier1024();

    function harnessOf(uint256 logn) internal view returns (IHarness) {
        return logn == 9 ? harness512 : harness1024;
    }

    function verifierOf(uint256 logn) internal view returns (FNDSAVerifier) {
        return logn == 9 ? verifier512 : verifier1024;
    }

    /// The verdict of the library (encoded key) on a vector, by its hash identifier.
    function libraryVerdict(uint256 logn, Vector memory v) internal view returns (bool) {
        IHarness harness = harnessOf(logn);
        if (v.hashId == RAW) return harness.verify(v.key, v.message, v.context, v.signature);
        return harness.verifyPrehashed(v.key, v.hashId, v.message, v.context, v.signature);
    }

    /// The verdict of the verifier contract (encoded key), which must match the library's.
    function verdict(uint256 logn, Vector memory v) internal view returns (bool accepted) {
        accepted = libraryVerdict(logn, v);
        FNDSAVerifier verifier = verifierOf(logn);
        bool contractVerdict = v.hashId == RAW
            ? verifier.verify(v.key, v.message, v.context, v.signature)
            : verifier.verifyPrehashed(v.key, v.hashId, v.message, v.context, v.signature);
        assertTrue(contractVerdict == accepted, "library and verifier agree");
    }

    function testKnownAnswers512() public {
        knownAnswers(9);
    }

    function testKnownAnswers1024() public {
        knownAnswers(10);
    }

    function knownAnswers(uint256 logn) internal {
        Vector[] memory list = vectors(logn);
        IHarness harness = harnessOf(logn);
        FNDSAVerifier verifier = verifierOf(logn);
        for (uint256 i = 0; i < list.length; i++) {
            Vector memory v = list[i];
            assertTrue(verdict(logn, v), "known answer verifies");
            bytes32 keyId = verifier.register(v.key);
            address keyData = verifier.keyDataOf(keyId);
            if (v.hashId == RAW) {
                assertTrue(harness.verifyMemory(v.key, v.message, v.context, v.signature, i * 1000), "memory");
                assertTrue(harness.verify(keyData, v.message, v.context, v.signature), "key data");
                assertTrue(verifier.verify(keyId, v.message, v.context, v.signature), "registered");
            } else {
                assertTrue(harness.verifyPrehashed(keyData, v.hashId, v.message, v.context, v.signature), "key data");
                assertTrue(verifier.verifyPrehashed(keyId, v.hashId, v.message, v.context, v.signature), "registered");
                // The digest as a raw message, or under any other identifier, is not what was signed.
                assertFalse(harness.verify(v.key, v.message, v.context, v.signature), "digest as raw message");
                for (uint256 id = 0; id < 256; id++) {
                    if (id == v.hashId) continue;
                    assertFalse(
                        harness.verifyPrehashed(v.key, uint8(id), v.message, v.context, v.signature),
                        "other hash identifier"
                    );
                }
            }
        }
    }

    function pick(uint256 logn, uint256 index) internal view returns (Vector memory) {
        Vector[] memory list = vectors(logn);
        return list[index % list.length];
    }

    function testFuzzKeyBitFlip(bool large, uint256 index, uint256 bit) public view {
        uint256 logn = large ? 10 : 9;
        Vector memory v = pick(logn, index);
        v.key = flip(v.key, bit % (8 * v.key.length));
        assertFalse(verdict(logn, v), "key bit flip");
    }

    function testFuzzSignatureBitFlip(bool large, uint256 index, uint256 bit) public view {
        uint256 logn = large ? 10 : 9;
        Vector memory v = pick(logn, index);
        v.signature = flip(v.signature, bit % (8 * v.signature.length));
        assertFalse(verdict(logn, v), "signature bit flip");
    }

    function testFuzzContextChange(bool large, uint256 index, uint256 bit, bytes memory extra) public view {
        uint256 logn = large ? 10 : 9;
        Vector memory v = pick(logn, index);
        if (v.context.length > 0 && bit % 2 == 0) {
            v.context = flip(v.context, bit % (8 * v.context.length));
        } else {
            v.context = bytes.concat(v.context, extra.length == 0 ? bytes("x") : extra);
        }
        assertFalse(verdict(logn, v), "context change");
    }

    function testFuzzMessageChange(bool large, uint256 index, uint256 bit, bytes memory replacement) public view {
        uint256 logn = large ? 10 : 9;
        Vector memory v = pick(logn, index);
        if (bit % 2 == 0) {
            v.message = flip(v.message, bit % (8 * v.message.length));
        } else {
            vm.assume(keccak256(replacement) != keccak256(v.message));
            v.message = replacement;
        }
        assertFalse(verdict(logn, v), "message change");
    }

    /// A key and signature of one degree, given to the other.
    function testOtherDegree() public view {
        Vector memory small = pick(9, 0);
        Vector memory large = pick(10, 0);
        assertFalse(harness1024.verify(small.key, small.message, small.context, small.signature), "512 to 1024");
        assertFalse(harness512.verify(large.key, large.message, large.context, large.signature), "1024 to 512");
        assertFalse(harness512.verify(small.key, small.message, small.context, large.signature), "1024 signature");
        assertFalse(harness1024.verify(large.key, large.message, large.context, small.signature), "512 signature");
    }

    /// Anything at all: false, never a revert, through every entry point.
    function testFuzzMalformedNeverReverts(
        bool large,
        bytes memory key,
        bytes memory signature,
        bytes memory context,
        bytes memory message,
        uint8 hashId
    ) public view {
        uint256 logn = large ? 10 : 9;
        IHarness harness = harnessOf(logn);
        FNDSAVerifier verifier = verifierOf(logn);
        assertFalse(harness.verify(key, message, context, signature), "verify");
        assertFalse(harness.verifyMemory(key, message, context, signature, 0), "verifyMemory");
        assertFalse(harness.verifyPrehashed(key, hashId, message, context, signature), "verifyPrehashed");
        assertFalse(harness.verifyPrehashSha256(key, message, context, signature), "verifyPrehashSha256");
        assertFalse(harness.verifyMu(key, message, signature), "verifyMu");
        assertFalse(verifier.verify(key, message, context, signature), "verifier verify");
        assertFalse(verifier.verify(keccak256(key), message, context, signature), "unregistered key");
        assertFalse(verifier.verifyMu(keccak256(key), message, signature), "unregistered key, mu");
        assertTrue(verifier.verify(key, keccak256(message), signature) == 0xffffffff, "ERC-7913");
        assertTrue(
            verifier.verify(abi.encodePacked(keccak256(key)), keccak256(message), signature) == 0xffffffff,
            "ERC-7913, unregistered key"
        );
        // Right lengths and headers, random contents.
        bytes memory fullKey = sized(key, logn == 9 ? 897 : 1793, bytes1(uint8(logn)));
        bytes memory fullSignature = sized(signature, logn == 9 ? 666 : 1280, bytes1(uint8(0x30 + logn)));
        assertFalse(harness.verify(fullKey, message, context, fullSignature), "random key and signature");
        assertFalse(harness.verifyMu(fullKey, sized(message, 64, 0), fullSignature), "random mu");
    }

    function sized(bytes memory data, uint256 length, bytes1 header) internal pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i = 0; i < length && i < data.length; i++) {
            out[i] = data[i];
        }
        out[0] = header;
    }

    /// Context over 255 bytes, external mu of another length: false.
    function testRefusedInputs() public view {
        Vector memory v = pick(9, 0);
        IHarness harness = harnessOf(9);
        assertFalse(harness.verify(v.key, v.message, new bytes(256), v.signature), "context of 256 bytes");
        assertFalse(harness.verifyMu(v.key, new bytes(63), v.signature), "mu of 63 bytes");
        assertFalse(harness.verifyMu(v.key, new bytes(65), v.signature), "mu of 65 bytes");
        assertFalse(harness.verifyPrehashed(v.key, 0x08, new bytes(31), v.context, v.signature), "short digest");
        assertFalse(harness.verifyPrehashed(v.key, 0x08, new bytes(33), v.context, v.signature), "long digest");
        (bool ok, bytes memory data) = harness.decodeKey(new bytes(897));
        assertFalse(ok, "header 0");
        assertEq(data.length, 0, "no key data");
    }

    /// The arguments at offsets of the caller's choosing: in reverse order, with gaps, unaligned.
    function testAnyCalldataOffset() public view {
        Vector memory v = pick(9, 0);
        bytes[4] memory arguments = [v.key, v.message, v.context, v.signature];
        bytes memory tail;
        uint256[4] memory offsets;
        for (uint256 k = 4; k > 0; k--) {
            uint256 i = k - 1;
            tail = bytes.concat(tail, hex"deadbeef01");
            offsets[i] = 128 + tail.length;
            tail = bytes.concat(tail, bytes32(arguments[i].length), arguments[i], hex"ff");
        }
        bytes memory data = abi.encodePacked(
            bytes4(keccak256("verify(bytes,bytes,bytes,bytes)")), offsets[0], offsets[1], offsets[2], offsets[3], tail
        );
        (bool success, bytes memory result) = address(verifier512).staticcall(data);
        assertTrue(success && abi.decode(result, (bool)), "verifies at any offset");
        data[data.length - 2] ^= 0x01;
        (success, result) = address(verifier512).staticcall(data);
        assertTrue(success && !abi.decode(result, (bool)), "rejects an altered key at any offset");
    }

    function testRegistry() public {
        Vector memory v = pick(10, 3);
        FNDSAVerifier verifier = verifierOf(10);
        bytes32 keyId = verifier.register(v.key);
        assertTrue(keyId == keccak256(v.key), "key id");
        assertTrue(verifier.register(v.key) == keyId, "idempotent");
        (bool ok, bytes memory keyData) = harness1024.decodeKey(v.key);
        assertTrue(ok, "decodes");
        assertEq(verifier.keyDataOf(keyId).code, bytes.concat(hex"00", keyData), "stored key data");
        assertEq(keyData.length, 2112, "key data size");
        try verifier.register(flip(v.key, 3)) {
            revert("registered a key of another degree");
        } catch (bytes memory reason) {
            assertTrue(bytes4(reason) == FNDSAVerifier.InvalidKey.selector, "InvalidKey");
        }
        // Key data of the other degree, or any other code, is not key data.
        bytes32 small = verifier512.register(pick(9, 0).key);
        address smallData = verifier512.keyDataOf(small);
        assertFalse(harness1024.verify(smallData, v.message, v.context, v.signature), "512 key data");
        assertFalse(harness1024.verify(address(verifier), v.message, v.context, v.signature), "not key data");
    }

    function testUnsupportedDegree() public {
        uint256[4] memory degrees = [uint256(0), 8, 11, 2 ** 255];
        for (uint256 i = 0; i < degrees.length; i++) {
            try new VerifierOfDegree(degrees[i]) {
                revert("deployed a verifier of another degree");
            } catch (bytes memory reason) {
                assertTrue(bytes4(reason) == FNDSAVerifier.UnsupportedDegree.selector, "UnsupportedDegree");
            }
        }
        assertEq(new VerifierOfDegree(9).logn(), 9, "512");
        assertEq(new VerifierOfDegree(10).logn(), 10, "1024");
    }

    /// The norm check alone: one coefficient of s1 set, s2's squared norm given (mq.squaredNormBounded
    /// saturates past 840; a zero s2 norm fails verifyMu's overflow test).
    function testNormBoundaries() public {
        NormHarness norm = new NormHarness();
        uint256 q = 12289;
        for (uint256 logn = 9; logn <= 10; logn++) {
            uint256 bound = logn == 9 ? 34034726 : 70265242;
            uint256 last = (1 << logn) - 1;
            assertTrue(norm.accepts(logn, 7, 840, 1), "840");
            assertFalse(norm.accepts(logn, 7, 841, 1), "841");
            assertTrue(norm.accepts(logn, last, q - 840, 1), "-840");
            assertFalse(norm.accepts(logn, 0, q - 841, 1), "-841");
            assertFalse(norm.accepts(logn, 3, 6144, 1), "6144");
            assertFalse(norm.accepts(logn, 3, 6145, 1), "-6144");
            assertFalse(norm.accepts(logn, 3, 0, 0), "zero s2");
            assertTrue(norm.accepts(logn, 3, 0, bound), "s2 at the bound");
            assertTrue(norm.accepts(logn, 100, 840, bound - 840 * 840), "sum at the bound");
            assertFalse(norm.accepts(logn, 100, 840, bound - 840 * 840 + 1), "sum past the bound");
            assertFalse(norm.accepts(logn, last, q - 840, bound - 840 * 840 + 1), "negative, past the bound");
        }
    }
}

contract VerifierOfDegree is FNDSAVerifier {
    constructor(uint256 degreeLog) FNDSAVerifier(degreeLog) {}
}
