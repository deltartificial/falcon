// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {Falcon512} from "./Falcon512.sol";

/// Falcon-512 verifying keys decoded once: `register` stores the key data (h / 512 in NTT form and
/// SHAKE256 of the key, 1088 bytes) as the code of a data contract, SSTORE2 style; verification
/// then skips the key decoding and hashing and reads the data with one EXTCODECOPY.
contract FalconKeyRegistry {
    error UnknownKey();
    error DeploymentFailed();

    event KeyRegistered(bytes32 indexed id, address keyData);

    /// keccak256(verifying key) => data contract.
    mapping(bytes32 id => address keyData) public keyDataOf;

    /// Registers `verifyingKey` (reverts with `Falcon512.InvalidKey` if it does not decode);
    /// idempotent. Returns keccak256(verifyingKey).
    function register(bytes calldata verifyingKey) external returns (bytes32 id) {
        id = keccak256(verifyingKey);
        if (keyDataOf[id] != address(0)) return id;
        bytes memory data = Falcon512.decodeKey(verifyingKey);
        // PUSH2 size, DUP1, PUSH1 10, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN; then STOP.
        bytes memory code = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
        address pointer;
        assembly {
            pointer := create(0, add(code, 0x20), mload(code))
        }
        if (pointer == address(0)) revert DeploymentFailed();
        keyDataOf[id] = pointer;
        emit KeyRegistered(id, pointer);
    }

    /// Verifies a raw message.
    function verify(bytes32 id, bytes calldata signature, bytes calldata context, bytes calldata message)
        external
        view
        returns (bool)
    {
        return Falcon512.verifyWithKeyData(keyData(id), signature, context, Falcon512.RAW, msg.data[0:0], message);
    }

    /// Verifies under a hash identifier (see `Falcon512.verify`).
    function verify(
        bytes32 id,
        bytes calldata signature,
        bytes calldata context,
        bytes calldata hashIdentifier,
        bytes calldata message
    ) external view returns (bool) {
        uint256 kind = Falcon512.kindOf(hashIdentifier);
        return Falcon512.verifyWithKeyData(keyData(id), signature, context, kind, hashIdentifier, message);
    }

    /// Verifies against a precomputed mu (64 bytes).
    function verifyMu(bytes32 id, bytes calldata signature, bytes calldata mu) external view returns (bool) {
        return
            Falcon512.verifyWithKeyData(keyData(id), signature, msg.data[0:0], Falcon512.EXTERNAL_MU, msg.data[0:0], mu);
    }

    function keyData(bytes32 id) private view returns (address data) {
        data = keyDataOf[id];
        if (data == address(0)) revert UnknownKey();
    }
}
