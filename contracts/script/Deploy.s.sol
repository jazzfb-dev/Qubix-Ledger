// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {QubixLedgerRegistry} from "../src/QubixLedgerRegistry.sol";

/// Deterministic deployment through the standard CREATE2 factory (0x4e59b448...), so the registry
/// gets the same address on every EVM chain. Re-running on a chain where it already exists is a no-op.
contract Deploy is Script {
    bytes32 constant SALT = keccak256("qubix-ledger.registry.v1");
    address constant CREATE2_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

    function predicted() public pure returns (address) {
        bytes32 h = keccak256(abi.encodePacked(bytes1(0xff), CREATE2_FACTORY, SALT, keccak256(type(QubixLedgerRegistry).creationCode)));
        return address(uint160(uint256(h)));
    }

    function run() external returns (address addr) {
        addr = predicted();
        if (addr.code.length > 0) {
            console2.log("Already deployed at", addr);
            return addr;
        }
        vm.startBroadcast();
        QubixLedgerRegistry reg = new QubixLedgerRegistry{salt: SALT}();
        vm.stopBroadcast();
        require(address(reg) == addr, "CREATE2 address mismatch");
        console2.log("QubixLedgerRegistry deployed at", addr);
    }
}
