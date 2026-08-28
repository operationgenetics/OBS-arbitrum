// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "forge-std/console.sol";
import "../src/ObscuraProtocol.sol";

/// @title  DeployObscura
/// @notice LOCAL-ONLY deployment script. This script REFUSES to broadcast
///         unless the environment variable `DEPLOY_CONFIRM` is set to
///         the literal string "I_UNDERSTAND_AND_ACCEPT_GAS_RISK".
///         The default `forge script` invocation will dry-run and exit
///         without sending any transaction. The repository's local
///         CI / hardening flow NEVER sets this variable, so the
///         `forge script` command in this script is a no-op by default.
contract DeployObscura is Script {
    string public constant CONFIRM_TOKEN = "I_UNDERSTAND_AND_ACCEPT_GAS_RISK";

    function run() external {
        // The constructor does not need a private key (it mints to a
        // hard-coded recipient), but we still gate the broadcast
        // behind an explicit env-var confirmation so a stray
        // `forge script ... --broadcast` cannot spend gas.
        string memory confirm = vm.envOr("DEPLOY_CONFIRM", string(""));
        require(
            keccak256(bytes(confirm)) == keccak256(bytes(CONFIRM_TOKEN)),
            "DeployObscura: deployment not confirmed. Set DEPLOY_CONFIRM=I_UNDERSTAND_AND_ACCEPT_GAS_RISK to proceed. This script is LOCAL-ONLY by default."
        );

        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        vm.startBroadcast(deployerPrivateKey);

        Obscura token = new Obscura();

        console.log("Obscura deployed at:", address(token));
        console.log("Initial 100B minted to RECIPIENT:", token.balanceOf(token.RECIPIENT()));
        console.log("MAX_SUPPLY:", token.MAX_SUPPLY());
        console.log("INITIAL_MINT:", token.INITIAL_MINT());

        vm.stopBroadcast();
    }
}
