// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../src/ObscuraProtocol.sol";

contract DeployObscura is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        // Optional initial PQ verifier.  Defaults to address(0) which
        // keeps the contract in the fail-closed posture.  Set
        // INITIAL_PQ_VERIFIER=<address> in the env to register a
        // verifier at construction time.
        address initialPqVerifier = vm.envOr("INITIAL_PQ_VERIFIER", address(0));

        vm.startBroadcast(deployerPrivateKey);

        Obscura token = new Obscura(initialPqVerifier);

        console.log("Obscura deployed at:", address(token));
        console.log("Initial 100B minted to RECIPIENT:", token.balanceOf(token.RECIPIENT()));
        console.log("Initial PQ verifier:", token.pqVerifier());

        vm.stopBroadcast();
    }
}
