// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../src/ObscuraProtocol.sol";

contract DeployObscura is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");

        vm.startBroadcast(deployerPrivateKey);

        Obscura token = new Obscura();

        console.log("Obscura deployed at:", address(token));
        console.log("Initial 100B minted to RECIPIENT:", token.balanceOf(token.RECIPIENT()));

        vm.stopBroadcast();
    }
}
