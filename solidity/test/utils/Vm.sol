// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// The Foundry cheatcodes the tests use.
interface Vm {
    function ffi(string[] calldata command) external returns (bytes memory result);
    function readFile(string calldata path) external view returns (string memory data);
    function parseBytes(string calldata text) external pure returns (bytes memory parsed);
    function toString(uint256 value) external pure returns (string memory text);
    function toString(bytes32 value) external pure returns (string memory text);
    function split(string calldata input, string calldata delimiter) external pure returns (string[] memory outputs);
    function parseUint(string calldata text) external pure returns (uint256 parsed);
}

/// Base for the tests: cheatcodes, assertions and console output without forge-std.
abstract contract TestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant CONSOLE = 0x000000000000000000636F6e736F6c652e6c6f67;

    function log(string memory text, uint256 value) internal view {
        (bool ok,) = CONSOLE.staticcall(abi.encodeWithSignature("log(string,uint256)", text, value));
        ok;
    }

    function assertTrue(bool condition, string memory message) internal pure {
        require(condition, message);
    }

    function assertEq(bytes memory actual, bytes memory expected, string memory message) internal pure {
        require(keccak256(actual) == keccak256(expected), message);
    }

    function assertEq(uint256 actual, uint256 expected, string memory message) internal pure {
        require(actual == expected, message);
    }
}
