// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// ERC-7913 signature verifier: keys that are not Ethereum addresses, verified by a contract.
interface IERC7913SignatureVerifier {
    /// Returns `IERC7913SignatureVerifier.verify.selector` if `signature` is valid for `hash` under
    /// `key`, any other value (0xffffffff here) otherwise.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}
