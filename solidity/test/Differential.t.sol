// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {EntryPoints} from "./utils/EntryPoints.sol";

/// Every entry point against the Zig verifier (test/oracle, through ffi) on random signed cases and
/// their mutations: bit flips in key, signature, context and message, other keys, headers, lengths
/// of key and signature, a value of h at or above q, a key or signature of the other degree, s2
/// re-encoded with large coefficients, random bodies, zero s2, nonzero padding, external mu (and
/// its length), long contexts, other and unknown hash identifiers, digests of the wrong length.
/// Accepted exactly when the oracle accepts; every error of the Zig verifier is false here.
contract DifferentialTest is EntryPoints {
    function testFuzzDifferential512(bytes32 seed, uint16 padding) public {
        checkCase(9, oracle(9, seed), padding);
    }

    function testFuzzDifferential1024(bytes32 seed, uint16 padding) public {
        checkCase(10, oracle(10, seed), padding);
    }

    function testDifferentialSweep512() public {
        sweep(9);
    }

    function testDifferentialSweep1024() public {
        sweep(10);
    }

    /// A fixed sweep that reaches every verdict and every kind of entry point.
    function sweep(uint256 logn) internal {
        uint256[5] memory verdicts;
        uint256[KINDS] memory kinds;
        for (uint256 i = 0; i < 200; i++) {
            Case memory c = oracle(logn, keccak256(abi.encode("sweep", i)));
            uint256 reached = checkCase(logn, c, i * 97 % 20000);
            verdicts[c.verdict]++;
            for (uint256 kind = 0; kind < KINDS; kind++) {
                if (reached & (1 << kind) != 0) kinds[kind]++;
            }
        }
        for (uint256 verdict = 0; verdict < 5; verdict++) {
            assertTrue(verdicts[verdict] > 0, "every verdict reached");
            log("verdict count", verdicts[verdict]);
        }
        for (uint256 kind = 0; kind < KINDS; kind++) {
            assertTrue(kinds[kind] > 0, "every entry point kind reached");
            log("entry point kind count", kinds[kind]);
        }
        log("calls", calls);
    }
}
