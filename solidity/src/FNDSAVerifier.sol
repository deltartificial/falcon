// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FNDSACore} from "./FNDSACore.sol";
import {IERC7913SignatureVerifier} from "./interfaces/IERC7913SignatureVerifier.sol";

/// FN-DSA verification as a contract, for one degree (FNDSAVerifier512, FNDSAVerifier1024).
///
/// Every `verify*` function returns false (the ERC-7913 entry point 0xffffffff) on malformed input
/// and never reverts: see FNDSA512. Keys are passed encoded, or registered once with `register`:
/// the key data (h / n in NTT form and SHAKE256 of the key) is stored as the code of a data
/// contract, SSTORE2 style, and the `bytes32 keyId` overloads read it with one EXTCODECOPY instead of
/// decoding and hashing the key again. An unregistered `keyId` verifies nothing.
abstract contract FNDSAVerifier is IERC7913SignatureVerifier {
    error InvalidKey();
    error DeploymentFailed();
    error UnsupportedDegree();

    event KeyRegistered(bytes32 indexed keyId, address keyData);

    bytes4 private constant FAILURE = 0xffffffff;

    /// log2 of the degree: 9 or 10.
    uint256 public immutable logn;

    /// keccak256(public key) => key data contract.
    mapping(bytes32 keyId => address keyData) public keyDataOf;

    constructor(uint256 degreeLog) {
        if (degreeLog != FNDSACore.LOGN_512 && degreeLog != FNDSACore.LOGN_1024) revert UnsupportedDegree();
        logn = degreeLog;
    }

    /// Stores the key data of `publicKey` once; returns its id, keccak256(publicKey). Reverts with
    /// `InvalidKey` if the key does not decode (the only function here that reverts on input).
    function register(bytes calldata publicKey) external returns (bytes32 keyId) {
        keyId = keccak256(publicKey);
        if (keyDataOf[keyId] != address(0)) return keyId;
        (bool ok, bytes memory data) = FNDSACore.decodeKey(logn, publicKey);
        if (!ok) revert InvalidKey();
        // PUSH2 size, DUP1, PUSH1 10, RETURNDATASIZE, CODECOPY, RETURNDATASIZE, RETURN; then STOP.
        bytes memory code = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600a3d393df300", data);
        address keyData;
        assembly {
            keyData := create(0, add(code, 0x20), mload(code))
        }
        if (keyData == address(0)) revert DeploymentFailed();
        keyDataOf[keyId] = keyData;
        emit KeyRegistered(keyId, keyData);
    }

    // ---- Encoded keys ---------------------------------------------------------------------------

    /// Raw message, context of at most 255 bytes.
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return FNDSACore.verify(
            logn, publicKey, offsetOf(message), message.length, FNDSACore.IN_CALLDATA, 0, 0, context, signature
        );
    }

    /// `digest` under the pre-hash `hashId` (FNDSACore.SHA2_256 to SHAKE256).
    function verifyPrehashed(
        bytes calldata publicKey,
        uint8 hashId,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        (bool known, bytes32 oid) = FNDSACore.prehashOid(hashId, digest.length);
        if (!known) return false;
        return FNDSACore.verify(
            logn,
            publicKey,
            offsetOf(digest),
            digest.length,
            FNDSACore.IN_CALLDATA,
            oid,
            FNDSACore.OID_SIZE,
            context,
            signature
        );
    }

    /// SHA-256 pre-hash of `message`, computed here.
    function verifyPrehashSha256(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        if (!FNDSACore.verifyShape(logn, publicKey, context, signature)) return false;
        (, bytes32 oid) = FNDSACore.prehashOid(FNDSACore.SHA2_256, 32);
        return FNDSACore.verify(
            logn,
            publicKey,
            uint256(sha256(message)),
            32,
            FNDSACore.IN_WORD,
            oid,
            FNDSACore.OID_SIZE,
            context,
            signature
        );
    }

    /// External mu, 64 bytes.
    function verifyMu(bytes calldata publicKey, bytes calldata mu, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return FNDSACore.verifyMu(logn, publicKey, mu, signature);
    }

    /// ERC-7913: `hash` is the message (raw, empty context). `key` is an encoded public key, or the
    /// 32-byte id of a registered one.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        bool ok = key.length == 32
            ? FNDSACore.verifyWithKeyData(
                logn, keyDataOf[bytes32(key)], uint256(hash), 32, FNDSACore.IN_WORD, 0, 0, msg.data[0:0], signature
            )
            : FNDSACore.verify(logn, key, uint256(hash), 32, FNDSACore.IN_WORD, 0, 0, msg.data[0:0], signature);
        return ok ? IERC7913SignatureVerifier.verify.selector : FAILURE;
    }

    // ---- Registered keys ------------------------------------------------------------------------

    function verify(bytes32 keyId, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return FNDSACore.verifyWithKeyData(
            logn, keyDataOf[keyId], offsetOf(message), message.length, FNDSACore.IN_CALLDATA, 0, 0, context, signature
        );
    }

    function verifyPrehashed(
        bytes32 keyId,
        uint8 hashId,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        (bool known, bytes32 oid) = FNDSACore.prehashOid(hashId, digest.length);
        if (!known) return false;
        return FNDSACore.verifyWithKeyData(
            logn,
            keyDataOf[keyId],
            offsetOf(digest),
            digest.length,
            FNDSACore.IN_CALLDATA,
            oid,
            FNDSACore.OID_SIZE,
            context,
            signature
        );
    }

    function verifyPrehashSha256(
        bytes32 keyId,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        address keyData = keyDataOf[keyId];
        if (!FNDSACore.verifyWithKeyDataShape(logn, keyData, context, signature)) return false;
        (, bytes32 oid) = FNDSACore.prehashOid(FNDSACore.SHA2_256, 32);
        return FNDSACore.verifyWithKeyData(
            logn, keyData, uint256(sha256(message)), 32, FNDSACore.IN_WORD, oid, FNDSACore.OID_SIZE, context, signature
        );
    }

    function verifyMu(bytes32 keyId, bytes calldata mu, bytes calldata signature) external view returns (bool) {
        return FNDSACore.verifyMuWithKeyData(logn, keyDataOf[keyId], mu, signature);
    }

    function offsetOf(bytes calldata data) private pure returns (uint256 offset) {
        assembly {
            offset := data.offset
        }
    }
}
