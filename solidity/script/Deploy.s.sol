// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FNDSAVerifier} from "../src/FNDSAVerifier.sol";
import {FNDSAVerifier512} from "../src/FNDSAVerifier512.sol";
import {FNDSAVerifier1024} from "../src/FNDSAVerifier1024.sol";
import {Vm} from "../test/utils/Vm.sol";

/// Deploys FNDSAVerifier512 and FNDSAVerifier1024, then checks each on the first signature of its
/// degree in vectors/verify.txt ("message" under the context "domain").
///
///   forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
contract Deploy {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (FNDSAVerifier512 verifier512, FNDSAVerifier1024 verifier1024) {
        vm.startBroadcast();
        verifier512 = new FNDSAVerifier512();
        verifier1024 = new FNDSAVerifier1024();
        vm.stopBroadcast();
        check(verifier512);
        check(verifier1024);
    }

    function check(FNDSAVerifier verifier) internal view {
        (bytes memory key, bytes memory signature) = vector(verifier.logn());
        require(verifier.verify(key, "message", "domain", signature), "the vector does not verify");
        require(!verifier.verify(key, "massage", "domain", signature), "an altered message verifies");
    }

    function vector(uint256 logn) internal view returns (bytes memory key, bytes memory signature) {
        string[] memory lines = vm.split(vm.readFile("../vectors/verify.txt"), "\n");
        for (uint256 i = 0; i < lines.length; i++) {
            string[] memory fields = vm.split(lines[i], " ");
            if (fields.length == 4 && vm.parseUint(fields[0]) == logn && vm.parseUint(fields[1]) == 0) {
                return (vm.parseBytes(fields[2]), vm.parseBytes(fields[3]));
            }
        }
        revert("no vector");
    }
}
