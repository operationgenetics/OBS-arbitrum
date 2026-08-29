// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title  PqcWotsPlus
/// @notice Stateless, on-chain Winternitz-One-Time-Signature-Plus (WOTS+)
///         verifier, parameterised as w=4, m=32 bytes (256-bit message),
///         with an XMSS-style stateless binding via a Merkle root
///         registered off-chain.
///
///         Adapted from the open-source poqeth library (ruslan-ilesik,
///         "poqeth: Efficient, post-quantum signature verification on
///         Ethereum", eprint 2025/091) with the following
///         modifications:
///           * Removed all `setPk` / `setW` storage setters.  All
///             parameters are now constants or arguments.
///           * Removed the `forge-std/console.sol` import.  The
///             on-chain verifier must be free of debugging artefacts.
///           * Renamed `verify` to `verifyWots` and made it `pure`
///             (no storage reads, no `hashed` slot).
///           * Renamed `c` to `_chain` and made it `pure`.
///           * Removed the unused `log2` helper (we hard-code the
///             array sizes for w=4, m=32).
///           * Replaced the WOTS+ hash check that originally
///             compared to a stored `hashed` slot with a Merkle
///             proof-of-inclusion check, performed by the caller
///             (Obscura), not by this library.
///
///         This file IS the on-chain post-quantum verifier.  Every
///         keccak256 in `_chain` and in the Merkle proof is real
///         cryptographic work that the EVM executes; the call's
///         success is not a function of any secp256k1 / ECDSA
///         recovery or any registered off-chain signature.
library PqcWotsPlus {
    // -----------------------------------------------------------------
    //  WOTS+ parameters
    // -----------------------------------------------------------------
    //  Winternitz parameter w = 4  (2 bits per base-w digit).
    //  Message length m = 32 bytes (256 bits).
    //  Derived: l1 = ceil(256 / log2(4)) = 128
    //           l2 = ceil(log_w(l1 * (w - 1))) = ceil(log_4(128 * 3))
    //              = ceil(log_4(384)) = ceil(4.5) = 5
    //  Total chain length l = l1 + l2 = 133.
    uint256 public constant WOTS_W = 4;
    uint256 public constant WOTS_W_MINUS_1 = 3;
    uint256 public constant WOTS_MSG_BYTES = 32;
    uint256 public constant WOTS_L1 = 128;
    uint256 public constant WOTS_L2 = 5;
    uint256 public constant WOTS_L = 133;
    /// @notice Standard tree size for on-chain PQC-WOTS+ in this
    ///         contract: 2^20 leaves (1,048,576), Merkle proof length 20.
    ///         This is the upper bound enforced by the on-chain
    ///         verifier (the user may register a tree of any
    ///         power-of-two size up to this value).
    uint256 public constant WOTS_TREE_LEAVES = 1048576;
    uint256 public constant WOTS_TREE_HEIGHT = 20;
    /// @notice Lower bound for a user-registered tree: 2^4 = 16
    ///         leaves.  Anything smaller offers no useful
    ///         one-time-signature capacity.
    uint256 public constant WOTS_TREE_LEAVES_MIN = 16;

    // -----------------------------------------------------------------
    //  Custom errors
    // -----------------------------------------------------------------
    error BadWotsLength();
    error BadMerkleLength();
    error WotsChainMismatch();
    error MerkleProofMismatch();
    error LeafAlreadyUsed();
    error LeafIndexOutOfRange();
    error BadWotsDigit();

    // -----------------------------------------------------------------
    //  View / pure helpers
    // -----------------------------------------------------------------

    /// @notice Pure WOTS+ verification for w=4, m=32.
    /// @param M          The 32-byte message, pre-encoded as 128
    ///                   base-4 digits (each element is a bytes32
    ///                   whose uint value is in [0, 3]).  Encoding
    ///                   is performed off-chain and supplied to the
    ///                   verifier.
    /// @param sigma      The 133-element WOTS+ signature.
    /// @param pk         The 133-element WOTS+ public key.
    /// @param r          The 3-element WOTS+ bit-mask randomiser.
    /// @param k          The WOTS+ key id (uint256).  Binds the
    ///                   signature to a specific leaf slot.
    /// @return ok        True iff every element of `pk` matches the
    ///                   iterated hash chain from the corresponding
    ///                   element of `sigma`, and the digit constraints
    ///                   hold.
    function verifyWots(
        bytes32[] memory M,
        bytes32[] memory sigma,
        bytes32[] memory pk,
        bytes32[] memory r,
        uint256 k
    ) internal pure returns (bool ok) {
        // Length checks
        if (M.length != WOTS_L1) revert BadWotsLength();
        if (sigma.length != WOTS_L) revert BadWotsLength();
        if (pk.length != WOTS_L) revert BadWotsLength();
        if (r.length != WOTS_W_MINUS_1) revert BadWotsLength();

        // Digit range check: each M[i] must be < w.
        for (uint256 i = 0; i < WOTS_L1; ++i) {
            if (uint256(M[i]) >= WOTS_W) revert BadWotsDigit();
        }

        // Compute the checksum: sum of (w - 1 - M[i]) over i.
        uint256 checksum = 0;
        for (uint256 i = 0; i < WOTS_L1; ++i) {
            checksum += (WOTS_W_MINUS_1 - uint256(M[i]));
        }

        // Base-w representation of the checksum into the C digits.
        bytes32[] memory B = new bytes32[](WOTS_L);
        for (uint256 i = 0; i < WOTS_L1; ++i) {
            B[i] = M[i];
        }
        for (uint256 i = 0; i < WOTS_L2; ++i) {
            B[WOTS_L1 + i] = bytes32(checksum % WOTS_W);
            checksum /= WOTS_W;
        }

        // Verify the chain: for each i, the iterated hash from
        // sigma[i] by (w - 1 - B[i]) steps must equal pk[i].
        for (uint256 i = 0; i < WOTS_L; ++i) {
            uint256 bi = uint256(B[i]);
            if (pk[i] != _chain(sigma[i], WOTS_W_MINUS_1 - bi, bi, r, k)) {
                return false;
            }
        }
        return true;
    }

    /// @notice Iterated hash chain.  Each step is
    ///         h_{j+1} = keccak256(h_j XOR r[startInd + j], k).
    ///         The XOR with the per-step bitmask `r` is the WOTS+
    ///         "randomized" chaining that prevents a Grover-style
    ///         key-recovery attack from breaking the chain.
    function _chain(
        bytes32 x,
        uint256 i,
        uint256 startInd,
        bytes32[] memory r,
        uint256 k
    ) internal pure returns (bytes32) {
        bytes32 result = x;
        for (uint256 j = 0; j < i; ++j) {
            result = keccak256(abi.encodePacked(result ^ r[startInd + j], k));
        }
        return result;
    }

    // -----------------------------------------------------------------
    //  Merkle proof of inclusion
    // -----------------------------------------------------------------
    //  The Merkle tree is computed off-chain as:
    //      leaf_i = keccak256(abi.encodePacked(r_i, k_i, pk_i))
    //      parent = keccak256(abi.encodePacked(left, right))
    //  (or keccak256(abi.encodePacked(leaf, bytes32(0))) for an odd
    //  last element).  The contract-side root is the user's
    //  registered `wotsMerkleRoot`.  All hashing is keccak256.

    /// @notice Compute the Merkle root from a leaf, a sibling path,
    ///         and a leaf index.  Returns the root; the caller
    ///         compares it to the registered root.
    function rootFromProof(
        bytes32 leaf,
        bytes32[] memory proof,
        uint256 index
    ) internal pure returns (bytes32) {
        bytes32 hash = leaf;
        for (uint256 i = 0; i < proof.length; ++i) {
            if (index & 1 == 0) {
                hash = keccak256(abi.encodePacked(hash, proof[i]));
            } else {
                hash = keccak256(abi.encodePacked(proof[i], hash));
            }
            index >>= 1;
        }
        return hash;
    }

    /// @notice Convert a 32-byte message to 128 base-4 digits
    ///         (little-endian: M[0] is the lowest 2 bits of m).
    ///         Used internally by the on-chain verifier to enforce
    ///         the action-to-M binding.
    function encodeMessageBase4(bytes32 m) internal pure returns (bytes32[] memory M) {
        M = new bytes32[](WOTS_L1);
        uint256 n = uint256(m);
        for (uint256 i = 0; i < WOTS_L1; ++i) {
            M[i] = bytes32(n % WOTS_W);
            n /= WOTS_W;
        }
    }

    /// @notice Convenience verifier.  Returns true iff the leaf is
    ///         included in the tree with the given root.
    function verifyMerkleProof(
        bytes32 root,
        bytes32 leaf,
        bytes32[] memory proof,
        uint256 index
    ) internal pure returns (bool) {
        return rootFromProof(leaf, proof, index) == root;
    }

    /// @notice Compute the WOTS+ leaf commitment:
    ///         leaf = keccak256(r, k, pk).
    ///         This is what gets stored in the user's Merkle tree.
    function leafCommitment(
        bytes32[] memory r,
        uint256 k,
        bytes32[] memory pk
    ) internal pure returns (bytes32) {
        if (r.length != WOTS_W_MINUS_1) revert BadWotsLength();
        if (pk.length != WOTS_L) revert BadWotsLength();
        return keccak256(abi.encodePacked(r, k, pk));
    }

    /// @notice End-to-end WOTS+ verification bound to a specific
    ///         actionHash.  The contract:
    ///           1. Re-derives the 128-digit base-4 encoding M of
    ///              actionHash on-chain (so the user cannot lie
    ///              about which action is being authorised).
    ///           2. Verifies the WOTS+ signature (real hash chain).
    ///           3. Recomputes the WOTS+ leaf commitment
    ///              `keccak256(r, k, pk)` and verifies the Merkle
    ///              proof against the user's registered root.
    ///         This is the canonical entry point used by Obscura
    ///         for its on-chain PQC auth path.
    /// @param merkleProof  The Merkle proof siblings.  Length must
    ///                     be in (0, WOTS_TREE_HEIGHT] and must match
    ///                     the depth of the tree the user built.
    function verifyWotsBound(
        bytes32 actionHash,
        bytes32[] memory sigma,
        bytes32[] memory pk,
        bytes32[] memory r,
        uint256 k,
        bytes32 merkleRoot,
        bytes32[] memory merkleProof,
        uint256 leafIndex
    ) internal pure returns (bool ok) {
        // (1) WOTS+ signature verification on the *actionHash*.
        bytes32[] memory M = encodeMessageBase4(actionHash);
        if (!verifyWots(M, sigma, pk, r, k)) return false;

        // (2) Merkle proof verification.
        bytes32 leaf = leafCommitment(r, k, pk);
        if (merkleRoot == bytes32(0)) return false;
        if (leafIndex >= WOTS_TREE_LEAVES) return false; // safety; caller also checks
        if (merkleProof.length == 0 || merkleProof.length > WOTS_TREE_HEIGHT) return false;
        return verifyMerkleProof(merkleRoot, leaf, merkleProof, leafIndex);
    }
}
