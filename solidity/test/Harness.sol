// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {Falcon512} from "../src/Falcon512.sol";
import {FalconTables} from "../src/FalconTables.sol";
import {Shake256} from "../src/Shake256.sol";

/// External entry points over the library, so that tests pass calldata and catch reverts.
contract Harness {
    function verify(bytes calldata key, bytes calldata signature, bytes calldata context, bytes calldata message)
        external
        pure
        returns (bool)
    {
        return Falcon512.verify(key, signature, context, message);
    }

    function verify(
        bytes calldata key,
        bytes calldata signature,
        bytes calldata context,
        bytes calldata hashIdentifier,
        bytes calldata message
    ) external pure returns (bool) {
        return Falcon512.verify(key, signature, context, hashIdentifier, message);
    }

    function verifyMu(bytes calldata key, bytes calldata signature, bytes calldata mu) external pure returns (bool) {
        return Falcon512.verifyMu(key, signature, mu);
    }

    function decodeKey(bytes calldata key) external pure returns (bytes memory) {
        return Falcon512.decodeKey(key);
    }
}

/// Gas of each phase of one verification, in the order of `Falcon512.verifySignature`. The
/// workspace overlaps Solidity memory, so the figures go through transient storage.
contract PhaseHarness {
    function phases(bytes calldata key, bytes calldata signature, bytes calldata context, bytes calldata message)
        external
        returns (uint256[8] memory gas, bool accepted)
    {
        Shake256.enter(Falcon512.WORKSPACE_END);
        uint256 start = gasleft();
        Falcon512.loadKey(key);
        record(0, start);
        start = gasleft();
        Falcon512.loadMu(context, Falcon512.RAW, msg.data[0:0], message);
        record(1, start);
        start = gasleft();
        (bool decoded, uint256 normS2) = Falcon512.decodeS2(signature);
        record(2, start);
        start = gasleft();
        Falcon512.hashToPoint(signature);
        record(3, start);
        start = gasleft();
        FalconTables.write(Falcon512.FORWARD_TWIDDLES, Falcon512.INVERSE_TWIDDLES);
        Falcon512.nttForward();
        record(4, start);
        start = gasleft();
        Falcon512.multiplyAcross();
        record(5, start);
        start = gasleft();
        Falcon512.nttInverse();
        record(6, start);
        start = gasleft();
        accepted = Falcon512.normAccepts(normS2) && decoded;
        record(7, start);
        Shake256.leave();
        for (uint256 i = 0; i < 8; i++) {
            uint256 value;
            assembly {
                value := tload(i)
            }
            gas[i] = value;
        }
    }

    function record(uint256 phase, uint256 start) private {
        uint256 used = start - gasleft();
        assembly {
            tstore(phase, used)
        }
    }
}

/// `Falcon512.normAccepts` on s1 with one nonzero coefficient: target `value` at `index`, product 0.
contract NormHarness {
    function accepts(uint256 index, uint256 value, uint256 normS2) external pure returns (bool accepted) {
        Shake256.enter(Falcon512.WORKSPACE_END);
        uint256 targetStart = Falcon512.TARGET;
        uint256 product = Falcon512.POLYNOMIAL;
        assembly {
            for { let w := 0 } lt(w, 0x1000) { w := add(w, 0x20) } {
                mstore(add(targetStart, w), 0)
                mstore(add(product, w), 0)
            }
        }
        uint256 target = Falcon512.TARGET + 8 * index;
        assembly {
            mstore(target, or(shl(192, value), and(mload(target), sub(shl(192, 1), 1))))
        }
        accepted = Falcon512.normAccepts(normS2);
        Shake256.leave();
    }
}
