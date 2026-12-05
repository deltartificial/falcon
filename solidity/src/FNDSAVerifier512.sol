// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FNDSAVerifier} from "./FNDSAVerifier.sol";

/// FN-DSA-512 (Falcon-512) verifier contract: see FNDSAVerifier.
contract FNDSAVerifier512 is FNDSAVerifier(9) {}
