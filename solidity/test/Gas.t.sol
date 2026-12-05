// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FNDSAVerifier} from "../src/FNDSAVerifier.sol";
import {FNDSAVerifier512} from "../src/FNDSAVerifier512.sol";
import {FNDSAVerifier1024} from "../src/FNDSAVerifier1024.sol";
import {Shake256} from "../src/Shake256.sol";
import {IHarness, Harness512, Harness1024, PhaseHarness} from "./Harness.sol";
import {Cases} from "./utils/Cases.sol";

/// Verification gas per entry point, written to snapshots/FNDSA{512,1024}.json (the external call,
/// calldata copying included; not the transaction's 21000 or its calldata), and per phase to
/// snapshots/FNDSA{512,1024}Phases.json. The first known answer of each degree (raw "message",
/// context "domain"), the second (SHA3-256), and oracle signatures for SHA-256 and ERC-7913. With
/// FORGE_SNAPSHOT_CHECK=true the run fails on any change instead of writing.
contract GasTest is Cases {
    string[8] internal phaseNames = [
        "decode and hash the key",
        "mu",
        "decode s2",
        "hash to point",
        "forward NTT, distances n/2 to 4",
        "distances 2 and 1, product, inverse 1 and 2",
        "inverse NTT, distances 4 to n/2",
        "norm"
    ];

    function testGas512EncodedKey() public {
        measureKnownAnswers(9, new FNDSAVerifier512(), new Harness512(), "FNDSA512");
    }

    function testGas512Signed() public {
        measureSigned(9, new FNDSAVerifier512(), "FNDSA512");
    }

    function testGas512Phases() public {
        measurePhases(9, "FNDSA512");
    }

    function testGas1024EncodedKey() public {
        measureKnownAnswers(10, new FNDSAVerifier1024(), new Harness1024(), "FNDSA1024");
    }

    function testGas1024Signed() public {
        measureSigned(10, new FNDSAVerifier1024(), "FNDSA1024");
    }

    function testGas1024Phases() public {
        measurePhases(10, "FNDSA1024");
    }

    /// Encoded and registered keys, on the known answers.
    function measureKnownAnswers(uint256 logn, FNDSAVerifier verifier, IHarness harness, string memory group) internal {
        Vector memory v = vectors(logn)[0];
        Vector memory prehashed = vectors(logn)[2];
        assertTrue(prehashed.hashId == 0x08, "SHA3-256 vector");

        assertTrue(verifier.verify(v.key, v.message, v.context, v.signature), "verify");
        vm.snapshotGasLastCall(group, "verify");
        bytes memory mu = muOf(v);
        assertTrue(verifier.verifyMu(v.key, mu, v.signature), "verifyMu");
        vm.snapshotGasLastCall(group, "verifyMu");
        assertTrue(
            verifier.verifyPrehashed(
                prehashed.key, prehashed.hashId, prehashed.message, prehashed.context, prehashed.signature
            ),
            "verifyPrehashed"
        );
        vm.snapshotGasLastCall(group, "verifyPrehashed");
        assertTrue(harness.verify(v.key, v.message, v.context, v.signature), "library verify");
        vm.snapshotGasLastCall(group, "library verify");
        assertTrue(harness.verifyMemory(v.key, v.message, v.context, v.signature, 0), "library verifyMemory");
        vm.snapshotGasLastCall(group, "library verifyMemory");

        bytes32 keyId = verifier.register(v.key);
        vm.snapshotGasLastCall(group, "register");
        assertTrue(verifier.verify(keyId, v.message, v.context, v.signature), "registered verify");
        vm.snapshotGasLastCall(group, "verify, registered key");
        assertTrue(verifier.verifyMu(keyId, mu, v.signature), "registered verifyMu");
        vm.snapshotGasLastCall(group, "verifyMu, registered key");
    }

    /// SHA-256 on chain and ERC-7913, on signatures of the Zig signer.
    function measureSigned(uint256 logn, FNDSAVerifier verifier, string memory group) internal {
        bytes memory message = "a message hashed on chain";
        (bytes memory key, bytes memory signature) =
            oracleSign(logn, keccak256("gas"), "", oidOf(0x01), abi.encodePacked(sha256(message)));
        assertTrue(verifier.verifyPrehashSha256(key, message, "", signature), "verifyPrehashSha256");
        vm.snapshotGasLastCall(group, "verifyPrehashSha256");

        bytes32 hash = keccak256("an ERC-7913 hash");
        (key, signature) = oracleSign(logn, keccak256("gas"), "", hex"00", abi.encodePacked(hash));
        assertTrue(verifier.verify(key, hash, signature) == 0x024ad318, "ERC-7913");
        vm.snapshotGasLastCall(group, "ERC-7913 verify");
        bytes32 keyId = verifier.register(key);
        assertTrue(verifier.verify(abi.encodePacked(keyId), hash, signature) == 0x024ad318, "ERC-7913 registered");
        vm.snapshotGasLastCall(group, "ERC-7913 verify, registered key");
    }

    function measurePhases(uint256 logn, string memory group) internal {
        Vector memory v = vectors(logn)[0];
        PhaseHarness phases = new PhaseHarness();
        (uint256[8] memory gas, bool accepted) = phases.phases(logn, v.key, v.message, v.context, v.signature);
        assertTrue(accepted, "phases accepted");
        string memory phaseGroup = string.concat(group, "Phases");
        for (uint256 i = 0; i < gas.length; i++) {
            vm.snapshotValue(phaseGroup, phaseNames[i], gas[i]);
        }
    }

    /// mu of a raw message: SHAKE256(SHAKE256(key) || 0 || len(ctx) || ctx || message).
    function muOf(Vector memory v) internal pure returns (bytes memory) {
        bytes memory input =
            abi.encodePacked(Shake256.digest(v.key, 64), hex"00", uint8(v.context.length), v.context, v.message);
        return Shake256.digest(input, 64);
    }
}
