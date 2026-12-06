// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FNDSA512} from "../src/FNDSA512.sol";
import {FNDSA1024} from "../src/FNDSA1024.sol";
import {FNDSACore} from "../src/FNDSACore.sol";
import {NTTTables} from "../src/NTTTables.sol";
import {Shake256} from "../src/Shake256.sol";

/// The library entry points of one degree (Harness512, Harness1024). `padding` bytes are allocated
/// before the memory copy of the message, to place it below, across or above the workspace.
interface IHarness {
    function logn() external view returns (uint256);
    function verify(bytes calldata, bytes calldata, bytes calldata, bytes calldata) external view returns (bool);
    function verifyMemory(bytes calldata, bytes calldata, bytes calldata, bytes calldata, uint256)
        external
        view
        returns (bool);
    function verifyPrehashed(bytes calldata, uint8, bytes calldata, bytes calldata, bytes calldata)
        external
        view
        returns (bool);
    function verifyPrehashSha256(bytes calldata, bytes calldata, bytes calldata, bytes calldata)
        external
        view
        returns (bool);
    function verifyMu(bytes calldata, bytes calldata, bytes calldata) external view returns (bool);
    function decodeKey(bytes calldata) external view returns (bool, bytes memory);
    function verify(address, bytes calldata, bytes calldata, bytes calldata) external view returns (bool);
    function verifyMemory(address, bytes calldata, bytes calldata, bytes calldata, uint256) external view returns (bool);
    function verifyPrehashed(address, uint8, bytes calldata, bytes calldata, bytes calldata)
        external
        view
        returns (bool);
    function verifyPrehashSha256(address, bytes calldata, bytes calldata, bytes calldata) external view returns (bool);
    function verifyMu(address, bytes calldata, bytes calldata) external view returns (bool);
}

/// External entry points over FNDSA512, so that tests pass calldata and see reverts.
contract Harness512 is IHarness {
    function logn() external pure returns (uint256) {
        return FNDSA512.LOGN;
    }

    function verify(bytes calldata key, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        pure
        returns (bool)
    {
        return FNDSA512.verify(key, message, context, signature);
    }

    function verifyMemory(
        bytes calldata key,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature,
        uint256 padding
    ) external pure returns (bool) {
        bytes memory skipped = new bytes(padding);
        bytes memory copy = message;
        skipped;
        return FNDSA512.verifyMemory(key, copy, context, signature);
    }

    function verifyPrehashed(
        bytes calldata key,
        uint8 hashId,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external pure returns (bool) {
        return FNDSA512.verifyPrehashed(key, hashId, digest, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata key,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external pure returns (bool) {
        return FNDSA512.verifyPrehashSha256(key, message, context, signature);
    }

    function verifyMu(bytes calldata key, bytes calldata mu, bytes calldata signature) external pure returns (bool) {
        return FNDSA512.verifyMu(key, mu, signature);
    }

    function decodeKey(bytes calldata key) external pure returns (bool, bytes memory) {
        return FNDSA512.decodeKey(key);
    }

    function verify(address keyData, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return FNDSA512.verify(keyData, message, context, signature);
    }

    function verifyMemory(
        address keyData,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature,
        uint256 padding
    ) external view returns (bool) {
        bytes memory skipped = new bytes(padding);
        bytes memory copy = message;
        skipped;
        return FNDSA512.verifyMemory(keyData, copy, context, signature);
    }

    function verifyPrehashed(
        address keyData,
        uint8 hashId,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return FNDSA512.verifyPrehashed(keyData, hashId, digest, context, signature);
    }

    function verifyPrehashSha256(
        address keyData,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return FNDSA512.verifyPrehashSha256(keyData, message, context, signature);
    }

    function verifyMu(address keyData, bytes calldata mu, bytes calldata signature) external view returns (bool) {
        return FNDSA512.verifyMu(keyData, mu, signature);
    }
}

/// External entry points over FNDSA1024, so that tests pass calldata and see reverts.
contract Harness1024 is IHarness {
    function logn() external pure returns (uint256) {
        return FNDSA1024.LOGN;
    }

    function verify(bytes calldata key, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        pure
        returns (bool)
    {
        return FNDSA1024.verify(key, message, context, signature);
    }

    function verifyMemory(
        bytes calldata key,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature,
        uint256 padding
    ) external pure returns (bool) {
        bytes memory skipped = new bytes(padding);
        bytes memory copy = message;
        skipped;
        return FNDSA1024.verifyMemory(key, copy, context, signature);
    }

    function verifyPrehashed(
        bytes calldata key,
        uint8 hashId,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external pure returns (bool) {
        return FNDSA1024.verifyPrehashed(key, hashId, digest, context, signature);
    }

    function verifyPrehashSha256(
        bytes calldata key,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external pure returns (bool) {
        return FNDSA1024.verifyPrehashSha256(key, message, context, signature);
    }

    function verifyMu(bytes calldata key, bytes calldata mu, bytes calldata signature) external pure returns (bool) {
        return FNDSA1024.verifyMu(key, mu, signature);
    }

    function decodeKey(bytes calldata key) external pure returns (bool, bytes memory) {
        return FNDSA1024.decodeKey(key);
    }

    function verify(address keyData, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return FNDSA1024.verify(keyData, message, context, signature);
    }

    function verifyMemory(
        address keyData,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature,
        uint256 padding
    ) external view returns (bool) {
        bytes memory skipped = new bytes(padding);
        bytes memory copy = message;
        skipped;
        return FNDSA1024.verifyMemory(keyData, copy, context, signature);
    }

    function verifyPrehashed(
        address keyData,
        uint8 hashId,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return FNDSA1024.verifyPrehashed(keyData, hashId, digest, context, signature);
    }

    function verifyPrehashSha256(
        address keyData,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        return FNDSA1024.verifyPrehashSha256(keyData, message, context, signature);
    }

    function verifyMu(address keyData, bytes calldata mu, bytes calldata signature) external view returns (bool) {
        return FNDSA1024.verifyMu(keyData, mu, signature);
    }
}

/// Gas of each phase of one verification, in the order of `FNDSACore.verifySignature`. The
/// workspace overlaps Solidity memory, so the figures go through transient storage.
contract PhaseHarness {
    uint256 internal constant PHASES = 8;

    function phases(
        uint256 logn,
        bytes calldata key,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external returns (uint256[PHASES] memory gas, bool accepted) {
        Shake256.enter(FNDSACore.workspaceEnd(1 << logn));
        Shake256.loadConstants();
        bool decodedKey = measureKeyAndMu(logn, key, message, context);
        accepted = measureSignature(logn, signature) && decodedKey;
        Shake256.leave();
        for (uint256 i = 0; i < PHASES; i++) {
            uint256 value;
            assembly {
                value := tload(i)
            }
            gas[i] = value;
        }
    }

    function measureKeyAndMu(uint256 logn, bytes calldata key, bytes calldata message, bytes calldata context)
        private
        returns (bool decodedKey)
    {
        uint256 start = gasleft();
        decodedKey = FNDSACore.loadKey(logn, key);
        record(0, start);
        uint256 offset = offsetOf(message);
        uint256 length = message.length;
        start = gasleft();
        FNDSACore.computeMu(logn, 0, 0, context, offset, length, FNDSACore.IN_CALLDATA);
        record(1, start);
    }

    function measureSignature(uint256 logn, bytes calldata signature) private returns (bool accepted) {
        uint256 n = 1 << logn;
        uint256 start = gasleft();
        (bool decoded, uint256 normS2) = FNDSACore.decodeS2(logn, signature);
        record(2, start);
        start = gasleft();
        FNDSACore.hashToPoint(n, signature);
        record(3, start);
        start = gasleft();
        NTTTables.write(FNDSACore.FORWARD_TWIDDLES, n);
        FNDSACore.nttForward(n);
        record(4, start);
        start = gasleft();
        FNDSACore.multiplyAcross(n);
        record(5, start);
        start = gasleft();
        FNDSACore.nttInverse(n);
        record(6, start);
        start = gasleft();
        accepted = FNDSACore.normAccepts(logn, normS2) && decoded;
        record(7, start);
    }

    function record(uint256 phase, uint256 start) private {
        uint256 used = start - gasleft();
        assembly {
            tstore(phase, used)
        }
    }

    function offsetOf(bytes calldata data) private pure returns (uint256 offset) {
        assembly {
            offset := data.offset
        }
    }
}

/// `FNDSACore.normAccepts` on s1 with one nonzero coefficient: target `value` at `index`, product 0.
contract NormHarness {
    function accepts(uint256 logn, uint256 index, uint256 value, uint256 normS2) external pure returns (bool accepted) {
        uint256 n = 1 << logn;
        Shake256.enter(FNDSACore.workspaceEnd(n));
        uint256 target = FNDSACore.target(n);
        uint256 product = FNDSACore.polynomial(n);
        assembly {
            for { let w := 0 } lt(w, shl(3, n)) { w := add(w, 0x20) } {
                mstore(add(target, w), 0)
                mstore(add(product, w), 0)
            }
            let lane := add(target, shl(3, index))
            mstore(lane, or(shl(192, value), and(mload(lane), sub(shl(192, 1), 1))))
        }
        accepted = FNDSACore.normAccepts(logn, normS2);
        Shake256.leave();
    }
}
