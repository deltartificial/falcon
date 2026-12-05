// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// ERC-1271 contract signatures.
interface IERC1271 {
    /// Returns 0x1626ba7e (this function's selector) if `signature` is valid for `hash`.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4);
}
