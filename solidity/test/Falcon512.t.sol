// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {Falcon512} from "../src/Falcon512.sol";
import {Harness, NormHarness} from "./Harness.sol";
import {TestBase} from "./utils/Vm.sol";

/// Cases from the Zig oracle (test/oracle, through ffi) and the Solidity verdict on them.
abstract contract FalconCases is TestBase {
    uint256 internal constant REJECTED = 0;
    uint256 internal constant ACCEPTED = 1;
    uint256 internal constant INVALID_KEY = 2;
    uint256 internal constant CONTEXT_TOO_LONG = 3;
    uint256 internal constant INVALID_EXTERNAL_MU = 4;
    uint256 internal constant INVALID_HASH_IDENTIFIER = 5;

    struct Case {
        bytes key;
        bytes signature;
        bytes context;
        bytes hashIdentifier;
        bytes message;
        uint256 verdict;
    }

    Harness internal harness = new Harness();

    function oracle(string memory mode, string memory argument) internal returns (Case memory c) {
        string[] memory command = new string[](3);
        command[0] = "test/oracle/zig-out/oracle";
        command[1] = mode;
        command[2] = argument;
        (c.key, c.signature, c.context, c.hashIdentifier, c.message, c.verdict) =
            abi.decode(vm.ffi(command), (bytes, bytes, bytes, bytes, bytes, uint256));
    }

    /// The Solidity verdict, in the oracle's codes.
    function verdictOf(Case memory c) internal view returns (uint256) {
        try harness.verify(c.key, c.signature, c.context, c.hashIdentifier, c.message) returns (bool accepted) {
            return accepted ? ACCEPTED : REJECTED;
        } catch (bytes memory reason) {
            bytes4 selector = bytes4(reason);
            if (selector == Falcon512.InvalidKey.selector) return INVALID_KEY;
            if (selector == Falcon512.ContextTooLong.selector) return CONTEXT_TOO_LONG;
            if (selector == Falcon512.InvalidExternalMu.selector) return INVALID_EXTERNAL_MU;
            if (selector == Falcon512.InvalidHashIdentifier.selector) return INVALID_HASH_IDENTIFIER;
            revert("unexpected revert");
        }
    }

    function expectVerdict(Case memory c, uint256 expected, string memory message) internal view {
        assertEq(verdictOf(c), expected, message);
    }

    function flip(bytes memory data, uint256 bit) internal pure returns (bytes memory copy) {
        copy = bytes.concat(data);
        copy[bit / 8] ^= bytes1(uint8(1) << uint8(bit % 8));
    }
}

/// Falcon-512 against vectors/ and against the Zig verifier.
contract Falcon512Test is FalconCases {
    /// vectors/verify.txt, degree 512: accepted with "domain", rejected when altered.
    function testVerifyVectors() public view {
        string[] memory lines = vm.split(vm.readFile("../vectors/verify.txt"), "\n");
        uint256 checked = 0;
        for (uint256 i = 0; i < lines.length; i++) {
            string[] memory fields = vm.split(lines[i], " ");
            if (fields.length != 4 || vm.parseUint(fields[0]) != 9) continue;
            uint256 index = vm.parseUint(fields[1]);
            Case memory c;
            c.key = vm.parseBytes(fields[2]);
            c.signature = vm.parseBytes(fields[3]);
            c.context = "domain";
            if (index % 2 == 0) {
                c.hashIdentifier = hex"00";
                c.message = "message";
                assertTrue(harness.verify(c.key, c.signature, c.context, c.message), "raw entry point");
            } else {
                c.hashIdentifier = hex"0609608648016503040208";
                c.message = abi.encodePacked(SHA3_256_MESSAGE);
            }
            checkAlterations(c);
            checked++;
        }
        assertEq(checked, 2, "two degree-512 vectors");
    }

    /// SHA3-256("message").
    bytes32 internal constant SHA3_256_MESSAGE = 0x7f4a23d90de90d100754f82d6c14073b7fb466f76fd1f61b187b9f39c3ffd895;

    function checkAlterations(Case memory c) internal view {
        expectVerdict(c, ACCEPTED, "accepted");
        Case memory altered = c;
        altered.context = "domains";
        expectVerdict(altered, REJECTED, "wrong context");
        altered = Case(c.key, c.signature, c.context, c.hashIdentifier, flip(c.message, 3), 0);
        expectVerdict(altered, REJECTED, "wrong message");
        altered = Case(c.key, flip(c.signature, 8 * 333 + 6), c.context, c.hashIdentifier, c.message, 0);
        expectVerdict(altered, REJECTED, "signature body bit");
        altered = Case(c.key, flip(c.signature, 8 * 5), c.context, c.hashIdentifier, c.message, 0);
        expectVerdict(altered, REJECTED, "nonce bit");
        altered = Case(c.key, flip(c.signature, 0), c.context, c.hashIdentifier, c.message, 0);
        expectVerdict(altered, REJECTED, "signature header");
        altered = Case(flip(c.key, 8 * 100 + 1), c.signature, c.context, c.hashIdentifier, c.message, 0);
        expectVerdict(altered, REJECTED, "key bit");
        altered = Case(flip(c.key, 1), c.signature, c.context, c.hashIdentifier, c.message, 0);
        expectVerdict(altered, INVALID_KEY, "key header");
        altered = Case(c.key, bytes.concat(c.signature, hex"00"), c.context, c.hashIdentifier, c.message, 0);
        expectVerdict(altered, REJECTED, "signature length");
        altered = Case(c.key, c.signature, new bytes(256), c.hashIdentifier, c.message, 0);
        expectVerdict(altered, CONTEXT_TOO_LONG, "context length");
        altered = Case(c.key, c.signature, c.context, hex"fe", c.message, 0);
        expectVerdict(altered, c.message.length == 64 ? REJECTED : INVALID_EXTERNAL_MU, "external mu");
    }

    /// The ten known answer signatures and the ten extra ones of degree 512 (vectors/*.bin),
    /// with the verifying keys the Zig library derives from vectors/signing_keys.bin.
    function testKnownAnswers() public {
        for (uint256 index = 0; index < 20; index++) {
            Case memory c = oracle("kat", vm.toString(index));
            assertEq(c.verdict, ACCEPTED, "oracle accepts");
            checkAlterations(c);
        }
    }

    /// Random cases and mutations (bit flips in key and signature, context, message, other key,
    /// headers, s2 re-encoded with large coefficients, random bodies, lengths, zero s2, external
    /// mu, long contexts, nonzero padding, other hash identifiers): the Zig verdict, every time.
    function testFuzzDifferential(bytes32 seed) public {
        Case memory c = oracle("fuzz", vm.toString(seed));
        assertEq(verdictOf(c), c.verdict, "verdict differs from Zig");
    }

    /// A fixed sweep that reaches every verdict.
    function testDifferentialSweep() public {
        uint256[5] memory seen;
        for (uint256 i = 0; i < 160; i++) {
            Case memory c = oracle("fuzz", vm.toString(keccak256(abi.encode("sweep", i))));
            uint256 verdict = verdictOf(c);
            assertEq(verdict, c.verdict, "verdict differs from Zig");
            seen[verdict]++;
        }
        for (uint256 verdict = 0; verdict < 5; verdict++) {
            assertTrue(seen[verdict] > 0, "every verdict reached");
            log("verdict count", seen[verdict]);
        }
    }

    /// The norm check alone: one coefficient of s1 set, s2's squared norm given (mq.squaredNormBounded
    /// saturates past 840; a zero s2 norm fails verifyMu's overflow test).
    function testNormBoundaries() public {
        NormHarness norm = new NormHarness();
        uint256 q = 12289;
        uint256 bound = 34034726;
        assertTrue(norm.accepts(7, 840, 1), "840");
        assertTrue(!norm.accepts(7, 841, 1), "841");
        assertTrue(norm.accepts(511, q - 840, 1), "-840");
        assertTrue(!norm.accepts(0, q - 841, 1), "-841");
        assertTrue(!norm.accepts(3, 6144, 1), "6144");
        assertTrue(!norm.accepts(3, 6145, 1), "-6144");
        assertTrue(!norm.accepts(3, 0, 0), "zero s2");
        assertTrue(norm.accepts(3, 0, bound), "s2 at the bound");
        assertTrue(norm.accepts(100, 840, bound - 840 * 840), "sum at the bound");
        assertTrue(!norm.accepts(100, 840, bound - 840 * 840 + 1), "sum past the bound");
        assertTrue(!norm.accepts(100, q - 840, bound - 840 * 840 + 1), "negative, sum past the bound");
    }

    function testEmptyHashIdentifierReverts() public {
        Case memory c = oracle("kat", "0");
        c.hashIdentifier = "";
        expectVerdict(c, INVALID_HASH_IDENTIFIER, "empty hash identifier");
    }
}
