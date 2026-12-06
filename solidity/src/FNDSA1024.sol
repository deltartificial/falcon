// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FNDSACore} from "./FNDSACore.sol";

/// FN-DSA-1024 (Falcon-1024, FIPS 206) verification. Every function returns false on any input the
/// Zig verifier rejects or refuses (key or signature of another length, degree or header, a key
/// value not below q, a context over 255 bytes, a non-canonical s2), and on an unknown hash
/// identifier or a digest of the wrong length; none reverts. Arguments are calldata at any offset,
/// read in place; `verifyMemory` takes the message from memory.
///
/// `address keyData` overloads take a key decoded once (`decodeKey`) and stored as contract code
/// after one leading byte (FNDSAVerifier1024.register does that).
library FNDSA1024 {
    uint256 internal constant LOGN = 10;
    uint256 internal constant PUBLIC_KEY_SIZE = 1793;
    uint256 internal constant SIGNATURE_SIZE = 1280;
    uint256 internal constant KEY_DATA_SIZE = 2112;

    /// Raw message, context of at most 255 bytes.
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        internal
        pure
        returns (bool)
    {
        return FNDSACore.verify(
            LOGN, publicKey, offsetOf(message), message.length, FNDSACore.IN_CALLDATA, 0, 0, context, signature
        );
    }

    /// Raw message held in memory (built on chain).
    function verifyMemory(
        bytes calldata publicKey,
        bytes memory message,
        bytes calldata context,
        bytes calldata signature
    ) internal pure returns (bool) {
        return FNDSACore.verify(
            LOGN, publicKey, pointerOf(message), message.length, FNDSACore.IN_MEMORY, 0, 0, context, signature
        );
    }

    /// Pre-hashed message: `digest` under `hashId` (FNDSACore.SHA2_256 to SHAKE256).
    function verifyPrehashed(
        bytes calldata publicKey,
        uint8 hashId,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) internal pure returns (bool) {
        (bool known, bytes32 oid) = FNDSACore.prehashOid(hashId, digest.length);
        if (!known) return false;
        return FNDSACore.verify(
            LOGN,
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

    /// SHA-256 pre-hash of `message`, computed here (precompile 0x02).
    function verifyPrehashSha256(
        bytes calldata publicKey,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) internal pure returns (bool) {
        if (!FNDSACore.verifyShape(LOGN, publicKey, context, signature)) return false;
        (, bytes32 oid) = FNDSACore.prehashOid(FNDSACore.SHA2_256, 32);
        return FNDSACore.verify(
            LOGN,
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

    /// External mu (hash identifier 0xFE): 64 bytes.
    function verifyMu(bytes calldata publicKey, bytes calldata mu, bytes calldata signature)
        internal
        pure
        returns (bool)
    {
        return FNDSACore.verifyMu(LOGN, publicKey, mu, signature);
    }

    /// Key data of `publicKey` (h / 1024 in NTT form, SHAKE256(publicKey)); false if it does not
    /// decode.
    function decodeKey(bytes calldata publicKey) internal pure returns (bool ok, bytes memory keyData) {
        return FNDSACore.decodeKey(LOGN, publicKey);
    }

    // ---- Decoded keys -------------------------------------------------------------------------

    function verify(address keyData, bytes calldata message, bytes calldata context, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        return FNDSACore.verifyWithKeyData(
            LOGN, keyData, offsetOf(message), message.length, FNDSACore.IN_CALLDATA, 0, 0, context, signature
        );
    }

    function verifyMemory(address keyData, bytes memory message, bytes calldata context, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        return FNDSACore.verifyWithKeyData(
            LOGN, keyData, pointerOf(message), message.length, FNDSACore.IN_MEMORY, 0, 0, context, signature
        );
    }

    function verifyPrehashed(
        address keyData,
        uint8 hashId,
        bytes calldata digest,
        bytes calldata context,
        bytes calldata signature
    ) internal view returns (bool) {
        (bool known, bytes32 oid) = FNDSACore.prehashOid(hashId, digest.length);
        if (!known) return false;
        return FNDSACore.verifyWithKeyData(
            LOGN,
            keyData,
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
        address keyData,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) internal view returns (bool) {
        if (!FNDSACore.verifyWithKeyDataShape(LOGN, keyData, context, signature)) return false;
        (, bytes32 oid) = FNDSACore.prehashOid(FNDSACore.SHA2_256, 32);
        return FNDSACore.verifyWithKeyData(
            LOGN, keyData, uint256(sha256(message)), 32, FNDSACore.IN_WORD, oid, FNDSACore.OID_SIZE, context, signature
        );
    }

    function verifyMu(address keyData, bytes calldata mu, bytes calldata signature) internal view returns (bool) {
        return FNDSACore.verifyMuWithKeyData(LOGN, keyData, mu, signature);
    }

    function offsetOf(bytes calldata data) private pure returns (uint256 offset) {
        assembly {
            offset := data.offset
        }
    }

    function pointerOf(bytes memory data) private pure returns (uint256 pointer) {
        assembly {
            pointer := add(data, 0x20)
        }
    }
}
