// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {PqcWotsPlus} from "./PqcWotsPlus.sol";

/**
 * @title  PqcWotsVerifier
 * @notice Stateless, immutable, on-chain WOTS+ / Merkle verification.
 *
 *         This contract holds the ~1.2 kB of hash-chain machinery that
 *         `Obscura` would otherwise carry inline. `Obscura` exceeded the
 *         EIP-170 24,576-byte runtime limit with the verifier inlined and
 *         was therefore undeployable; hoisting the crypto into its own
 *         runtime is what makes the token fit on chain.
 *
 *         TRUST MODEL — this is the important part. `Obscura` does **not**
 *         accept a verifier address from anyone. It executes
 *         `new PqcWotsVerifier()` inside its own constructor and stores the
 *         result in an `immutable`. The verifier's code is therefore fixed
 *         by `Obscura`'s own creation code, cannot be supplied by a
 *         deployer, cannot be swapped afterwards, and has no owner, no
 *         storage and no state-changing function. Splitting the code across
 *         two runtimes changes where the keccak256 work executes, not who
 *         is trusted to perform it: the post-quantum guarantee is still
 *         "keccak256 preimage resistance", with no third party in the path.
 *
 *         Every function is `external pure`, so `Obscura` reaches it with
 *         `STATICCALL` and it can never re-enter.
 */
contract PqcWotsVerifier {
    /// @notice Signature and Merkle proof both check out.
    uint8 public constant OK = 0;
    /// @notice The WOTS+ hash chains did not reproduce the public key.
    uint8 public constant ERR_CHAIN = 1;
    /// @notice The leaf commitment is not in the tree under `root`.
    uint8 public constant ERR_MERKLE = 2;

    /**
     * @notice Verify a WOTS+ signature over `actionHash` and the Merkle
     *         inclusion of its one-time public key under `root`.
     *
     *         `actionHash` is re-encoded to 128 base-4 digits here, on
     *         chain, so a caller cannot present a signature over one
     *         message as authorisation for another.
     *
     * @return A status code rather than a bool, so the caller can raise
     *         the specific error (`WotsChainMismatch` vs
     *         `MerkleProofMismatch`) without a second verification pass.
     *         Malformed input still reverts, with `BadWotsLength` or
     *         `BadWotsDigit` bubbling up from `PqcWotsPlus`.
     */
    function check(
        bytes32 actionHash,
        bytes32[] calldata sigma,
        bytes32[] calldata pk,
        bytes32[] calldata r,
        uint256 k,
        bytes32 root,
        bytes32[] calldata merkleProof,
        uint256 leafIndex
    ) external pure returns (uint8) {
        bytes32[] memory m = PqcWotsPlus.encodeMessageBase4(actionHash);
        if (!PqcWotsPlus.verifyWots(m, sigma, pk, r, k)) return ERR_CHAIN;

        bytes32 leaf = PqcWotsPlus.leafCommitment(r, k, pk);
        if (!PqcWotsPlus.verifyMerkleProof(root, leaf, merkleProof, leafIndex)) return ERR_MERKLE;

        return OK;
    }

    /**
     * @notice The Merkle leaf commitment `keccak256(r, k, pk)` for a
     *         one-time key. Exposed so a wallet can build its tree with
     *         exactly the hashing the verifier will apply, and so a DAO
     *         vault can audit a registered root off-chain.
     */
    function leafCommitment(bytes32[] calldata r, uint256 k, bytes32[] calldata pk) external pure returns (bytes32) {
        return PqcWotsPlus.leafCommitment(r, k, pk);
    }

    /// @notice The 128 base-4 digits `check` derives from an action hash.
    function encodeMessageBase4(bytes32 actionHash) external pure returns (bytes32[] memory) {
        return PqcWotsPlus.encodeMessageBase4(actionHash);
    }
}
