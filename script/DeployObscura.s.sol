// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../src/ObscuraProtocol.sol";

contract DeployObscura is Script {
    /// @dev EIP-170. Arbitrum Nitro enforces it, and this contract sat
    ///      1,513 bytes over it before the verifier was split out, so the
    ///      check stays in the deployment path rather than only in tests.
    uint256 internal constant MAX_RUNTIME_CODE = 24_576;

    function run() external {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        // Optional initial PQ verifier.  Defaults to address(0) which
        // keeps the hybrid attestation path in the fail-closed posture:
        // `verifyHybridSignature` reverts and the role can never be set.
        // The native WOTS+ path is unaffected either way.
        address initialPqVerifier = vm.envOr("INITIAL_PQ_VERIFIER", address(0));

        vm.startBroadcast(deployerPrivateKey);

        Obscura token = new Obscura(initialPqVerifier);

        vm.stopBroadcast();

        address wotsVerifier = address(token.WOTS_VERIFIER());

        console.log("Obscura deployed at:              ", address(token));
        console.log("PqcWotsVerifier (self-deployed):  ", wotsVerifier);
        console.log("Initial PQ verifier:              ", token.pqVerifier());
        console.log("RECIPIENT:                        ", token.RECIPIENT());
        console.log("Initial mint to RECIPIENT:        ", token.balanceOf(token.RECIPIENT()));
        console.log("MAX_SUPPLY:                       ", token.MAX_SUPPLY());
        console.log("Runtime code size (bytes):        ", address(token).code.length);
        console.log("Verifier code size (bytes):       ", wotsVerifier.code.length);

        // Post-conditions. Any of these failing means the deployment is
        // not the artefact this repository was audited as.
        require(address(token).code.length <= MAX_RUNTIME_CODE, "Obscura exceeds EIP-170");
        require(wotsVerifier.code.length > 0 && wotsVerifier.code.length <= MAX_RUNTIME_CODE, "bad verifier");
        require(token.balanceOf(token.RECIPIENT()) == token.INITIAL_MINT(), "initial mint mismatch");
        require(token.totalSupply() == token.INITIAL_MINT(), "unexpected extra supply");
        require(token.MAX_SUPPLY() == 1_000_000_000_000 * 1e18, "cap mismatch");
        require(token.cap() == token.MAX_SUPPLY(), "ERC20Capped cap mismatch");
    }
}
