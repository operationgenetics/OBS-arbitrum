// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../src/ObscuraProtocol.sol";

contract DeployObscura is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        string memory tokenURI = vm.envOr("TOKEN_URI", string("ipfs://bafybeiecpsmhrbrw75xd2did3fhwp4ybgetah7lu3v3wy6vgrogarbq2lq"));

        uint256 basePrice = 1e15; 
        uint256 slope = 1e6;

        vm.startBroadcast(deployerPrivateKey);

        ObscuraBondingCurve curve = new ObscuraBondingCurve(
            basePrice,
            slope,
            tokenURI
        );

        console.log("ObscuraBondingCurve deployed at:", address(curve));
        console.log("Obscura Token deployed at:", address(curve.token()));
        console.log("Obscura ThresholdVault deployed at:", address(curve.vault()));

        vm.stopBroadcast();
    }
}
