// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FNDSAVerifier} from "./FNDSAVerifier.sol";

/// FN-DSA-1024 (Falcon-1024) verifier contract: see FNDSAVerifier.
contract FNDSAVerifier1024 is FNDSAVerifier(10) {}
