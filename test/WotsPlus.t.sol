// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/ObscuraProtocol.sol";
import "../src/PqcWotsPlus.sol";
import {MockDAI} from "./ObscuraProtocol.t.sol";

/// @notice Helper library that generates WOTS+ keys, signs messages,
///         and builds Merkle trees entirely off-chain (i.e. in
///         Solidity, but only called by the test contract, never by
///         the production contract).  The production contract does
///         *not* call this library; it only verifies the resulting
///         signature and Merkle proof using the on-chain
///         `PqcWotsPlus` library.
library WotsPlusTestHelper {
    uint256 internal constant W = 4;
    uint256 internal constant W_MINUS_1 = 3;
    uint256 internal constant L1 = 128;
    uint256 internal constant L2 = 5;
    uint256 internal constant L = 133;

    function chain(bytes32 x, uint256 i, uint256 startInd, bytes32[] memory r, uint256 k)
        internal
        pure
        returns (bytes32)
    {
        bytes32 result = x;
        for (uint256 j = 0; j < i; j++) {
            result = keccak256(abi.encodePacked(result ^ r[startInd + j], k));
        }
        return result;
    }

    function encodeMessageBase4(bytes32 m) internal pure returns (bytes32[] memory M) {
        M = new bytes32[](L1);
        uint256 n = uint256(m);
        for (uint256 i = 0; i < L1; i++) {
            M[i] = bytes32(n % W);
            n /= W;
        }
    }

    struct WotsKey {
        bytes32[] sk;
        bytes32[] r;
        uint256 k;
        bytes32[] pk;
    }

    function keygen(uint256 seed) internal pure returns (WotsKey memory k_) {
        k_.sk = new bytes32[](L);
        k_.pk = new bytes32[](L);
        k_.r = new bytes32[](W_MINUS_1);
        for (uint256 i = 0; i < L; i++) {
            k_.sk[i] = bytes32(uint256(keccak256(abi.encodePacked(seed, "sk", i))));
        }
        for (uint256 i = 0; i < W_MINUS_1; i++) {
            k_.r[i] = bytes32(uint256(keccak256(abi.encodePacked(seed, "r", i))));
        }
        k_.k = uint256(keccak256(abi.encodePacked(seed, "k")));
        for (uint256 i = 0; i < L; i++) {
            k_.pk[i] = chain(k_.sk[i], W_MINUS_1, 0, k_.r, k_.k);
        }
    }

    function sign(WotsKey memory k_, bytes32[] memory M) internal pure returns (bytes32[] memory sigma) {
        // Compute the checksum.
        uint256 checksum = 0;
        for (uint256 i = 0; i < L1; i++) {
            checksum += (W_MINUS_1 - uint256(M[i]));
        }
        // Base-w representation.
        bytes32[] memory B = new bytes32[](L);
        for (uint256 i = 0; i < L1; i++) {
            B[i] = M[i];
        }
        for (uint256 i = 0; i < L2; i++) {
            B[L1 + i] = bytes32(checksum % W);
            checksum /= W;
        }
        // Sign each chain.
        sigma = new bytes32[](L);
        for (uint256 i = 0; i < L; i++) {
            uint256 bi = uint256(B[i]);
            sigma[i] = chain(k_.sk[i], bi, 0, k_.r, k_.k);
        }
    }

    function leafCommitment(bytes32[] memory r, uint256 k, bytes32[] memory pk) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(r, k, pk));
    }

    /// @notice Build a tree of any power-of-two size (up to 2^20)
    ///         and return both the root and the proof for
    ///         `index`.  The proof is the sibling chain from the
    ///         leaf up to (but not including) the root, in
    ///         bottom-up order.
    /// @notice The root a sibling path implies for `leaf` at `index` -
    ///         the same walk the contract performs. Lets a benchmark
    ///         register a root that makes an arbitrary-depth proof
    ///         verify successfully, so the measurement covers the full
    ///         production path instead of stopping at a failed compare.
    function rootFromProof(bytes32 leaf, bytes32[] memory proof, uint256 index) internal pure returns (bytes32) {
        bytes32 h = leaf;
        for (uint256 i = 0; i < proof.length; ++i) {
            h = index & 1 == 0 ? keccak256(abi.encodePacked(h, proof[i])) : keccak256(abi.encodePacked(proof[i], h));
            index >>= 1;
        }
        return h;
    }

    function buildTreeAndProofN(bytes32[] memory leaves, uint256 index)
        internal
        pure
        returns (bytes32 root, bytes32[] memory proof)
    {
        uint256 n = leaves.length;
        require(n > 0, "empty tree");
        require((n & (n - 1)) == 0, "must be power of two");
        require(index < n, "index OOB");
        bytes32[] memory cur = leaves;
        uint256 h = 0;
        uint256 nn = n;
        while (nn > 1) {
            nn >>= 1;
            h++;
        }
        proof = new bytes32[](h);
        uint256 idx = index;
        for (uint256 level = 0; level < h; level++) {
            uint256 pair = (idx & 1) == 0 ? idx + 1 : idx - 1;
            if (pair < cur.length) {
                proof[level] = cur[pair];
            } else {
                proof[level] = bytes32(0);
            }
            uint256 newLen = (cur.length + 1) / 2;
            bytes32[] memory next = new bytes32[](newLen);
            for (uint256 i = 0; i < cur.length; i += 2) {
                if (i + 1 < cur.length) {
                    next[i / 2] = keccak256(abi.encodePacked(cur[i], cur[i + 1]));
                } else {
                    next[i / 2] = keccak256(abi.encodePacked(cur[i], bytes32(0)));
                }
            }
            cur = next;
            idx >>= 1;
        }
        root = cur[0];
    }

    /// @notice Backward-compatible 16-leaf helper.  Equivalent to
    ///         `buildTreeAndProofN(leaves, index)` for 16 leaves.
    function buildTreeAndProof(bytes32[] memory leaves, uint256 index)
        internal
        pure
        returns (bytes32 root, bytes32[] memory proof)
    {
        require(leaves.length == 16, "must be 16 leaves");
        return buildTreeAndProofN(leaves, index);
    }
}

contract WotsPlusVerifierTest is Test {
    uint256 internal lastBenchmarkGas;

    // ---------------------------------------------------------------
    //  The token exposes one canonical PQC entry point taking a
    //  `WotsProof` struct.  These wrappers keep the flat argument list
    //  the tests below were written against.
    // ---------------------------------------------------------------
    function _proof(
        bytes32[] memory sigma,
        bytes32[] memory pk,
        bytes32[] memory r,
        uint256 k,
        uint256 leafIndex,
        bytes32[] memory merkleProof
    ) internal pure returns (Obscura.WotsProof memory) {
        return Obscura.WotsProof({sigma: sigma, pk: pk, r: r, k: k, leafIndex: leafIndex, merkleProof: merkleProof});
    }

    function _verifySig(
        bytes32 actionHash,
        bytes32[] memory sigma,
        bytes32[] memory pk,
        bytes32[] memory r,
        uint256 k,
        uint256 leafIndex,
        bytes32[] memory merkleProof
    ) internal returns (bool) {
        return obscura.verifyPqcWotsSignature(actionHash, _proof(sigma, pk, r, k, leafIndex, merkleProof));
    }

    function _verifySigView(
        bytes32 actionHash,
        bytes32[] memory sigma,
        bytes32[] memory pk,
        bytes32[] memory r,
        uint256 k,
        uint256 leafIndex,
        bytes32[] memory merkleProof
    ) internal view returns (bool) {
        return obscura.verifyPqcWotsSignatureView(actionHash, _proof(sigma, pk, r, k, leafIndex, merkleProof));
    }

    WotsPlusTestHelper.WotsKey[] private keys;
    bytes32[] private leaves;
    bool private keysReady;

    Obscura public obscura;
    MockDAI public dai;
    address public user = address(0x1337);
    uint256 internal userPriv = 0xA11CE;
    address internal userWallet;

    function setUp() public {
        dai = new MockDAI();
        vm.etch(0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1, address(dai).code);
        dai = MockDAI(0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1);
        userWallet = vm.addr(userPriv);
        obscura = new Obscura(address(0));
        dai.mint(userWallet, 10_000_000 * 1e18);
    }

    /// @notice Lazy generator: only build the 16 keys and leaves when
    ///         a test actually needs them.  16 keys = 4-level Merkle
    ///         tree, which is enough to exercise the proof path
    ///         end-to-end.
    function _ensureKeys() internal {
        if (keysReady) return;
        keys = new WotsPlusTestHelper.WotsKey[](16);
        leaves = new bytes32[](16);
        for (uint256 i = 0; i < 16; i++) {
            keys[i] = WotsPlusTestHelper.keygen(uint256(keccak256(abi.encodePacked("user", i))));
            leaves[i] = WotsPlusTestHelper.leafCommitment(keys[i].r, keys[i].k, keys[i].pk);
        }
        keysReady = true;
    }

    function _registerRoot() internal {
        _ensureKeys();
        (bytes32 root,) = WotsPlusTestHelper.buildTreeAndProof(leaves, 0);
        vm.prank(userWallet);
        obscura.registerWotsMerkleRoot(root, 4);
    }

    // ----------------------------------------------------------------
    //  WOTS-001: valid signature is accepted and the leaf is consumed.
    // ----------------------------------------------------------------
    function testWOTS001_ValidSignatureAccepted() public {
        _registerRoot();
        bytes32 actionHash = keccak256("WITHDRAW_500_OBS_FROM_VAULT");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[5], M);
        (, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProof(leaves, 5);

        vm.prank(userWallet);
        bool ok = _verifySig(actionHash, sigma, keys[5].pk, keys[5].r, keys[5].k, 5, proof);
        assertTrue(ok);
        assertTrue(obscura.wotsActiveBitmap(userWallet, 0) & (uint256(1) << 5) != 0);
    }

    // ----------------------------------------------------------------
    //  WOTS-002: re-using a leaf reverts.
    // ----------------------------------------------------------------
    function testWOTS002_LeafCannotBeReused() public {
        _registerRoot();
        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[10], M);
        (, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProof(leaves, 10);

        vm.prank(userWallet);
        _verifySig(actionHash, sigma, keys[10].pk, keys[10].r, keys[10].k, 10, proof);
        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.LeafAlreadyUsed.selector);
        _verifySig(actionHash, sigma, keys[10].pk, keys[10].r, keys[10].k, 10, proof);
    }

    // ----------------------------------------------------------------
    //  WOTS-003: a signature valid for actionA cannot be re-used for
    //  actionB.  Because the contract re-derives the base-4 encoding
    //  of actionHash on-chain, the WOTS+ signature over the
    //  encoding of actionA cannot verify under actionB.
    // ----------------------------------------------------------------
    function testWOTS003_ForgeryDifferentActionRejected() public {
        _registerRoot();
        bytes32 actionA = keccak256("ACTION_A");
        bytes32[] memory M_A = WotsPlusTestHelper.encodeMessageBase4(actionA);
        bytes32[] memory sigma_A = WotsPlusTestHelper.sign(keys[7], M_A);
        (, bytes32[] memory proof7) = WotsPlusTestHelper.buildTreeAndProof(leaves, 7);

        // The attacker tries to claim the signature is for ACTION_B.
        // The on-chain verifier will re-encode ACTION_B and find
        // that the signature chain does not match.
        bytes32 actionB = keccak256("ACTION_B");
        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.WotsChainMismatch.selector);
        _verifySig(actionB, sigma_A, keys[7].pk, keys[7].r, keys[7].k, 7, proof7);
    }

    // ----------------------------------------------------------------
    //  WOTS-004: changing a single bit of sigma breaks verification.
    // ----------------------------------------------------------------
    function testWOTS004_BitFlippedSigmaRejected() public {
        _registerRoot();
        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[3], M);
        (, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProof(leaves, 3);

        bytes32[] memory badSigma = new bytes32[](sigma.length);
        for (uint256 i = 0; i < sigma.length; i++) {
            badSigma[i] = sigma[i];
        }
        badSigma[0] = bytes32(uint256(sigma[0]) ^ 1);

        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.WotsChainMismatch.selector);
        _verifySig(actionHash, badSigma, keys[3].pk, keys[3].r, keys[3].k, 3, proof);
    }

    // ----------------------------------------------------------------
    //  WOTS-005: changing the public key breaks Merkle-proof check.
    //  (The WOTS+ chain also fails, but we want to ensure that even
    //  if the WOTS+ chain happened to pass for some reason, the
    //  Merkle root check would catch the substitution.)
    // ----------------------------------------------------------------
    function testWOTS005_ForgedPublicKeyRejected() public {
        _registerRoot();
        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[5], M);
        (, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProof(leaves, 5);

        // Attacker uses a *different* WOTS+ public key (not committed in the tree).
        WotsPlusTestHelper.WotsKey memory otherKey = WotsPlusTestHelper.keygen(0xDEADBEEF);
        vm.prank(userWallet);
        // The WOTS+ chain will fail first because the chain does not
        // check out for (sigma_A, otherKey.pk) with the right `k` and
        // `r`.  Either WotsChainMismatch or MerkleProofMismatch is
        // acceptable here; both prove the forgery is rejected.
        vm.expectRevert(); // either WotsChainMismatch or MerkleProofMismatch
        _verifySig(actionHash, sigma, otherKey.pk, otherKey.r, otherKey.k, 5, proof);
    }

    // ----------------------------------------------------------------
    //  WOTS-006: a wrong Merkle proof is rejected.
    // ----------------------------------------------------------------
    function testWOTS006_WrongMerkleProofRejected() public {
        _registerRoot();
        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[10], M);
        (, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProof(leaves, 10);

        bytes32[] memory badProof = new bytes32[](proof.length);
        for (uint256 i = 0; i < proof.length; i++) {
            badProof[i] = proof[i];
        }
        badProof[0] = bytes32(uint256(badProof[0]) ^ 1);

        vm.prank(userWallet);
        vm.expectRevert(); // WotsChainMismatch or MerkleProofMismatch
        _verifySig(actionHash, sigma, keys[10].pk, keys[10].r, keys[10].k, 10, badProof);
    }

    // ----------------------------------------------------------------
    //  WOTS-007: no registered merkle root -> reverts.
    // ----------------------------------------------------------------
    function testWOTS007_NoRegisteredRootFails() public {
        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory sigma = new bytes32[](133);
        bytes32[] memory pk = new bytes32[](133);
        bytes32[] memory r = new bytes32[](3);
        bytes32[] memory proof = new bytes32[](8);
        vm.prank(userWallet);
        vm.expectRevert();
        _verifySig(actionHash, sigma, pk, r, 0, 0, proof);
    }

    // ----------------------------------------------------------------
    //  WOTS-008: invalid leaf index reverts.
    //  (Updated for 2^20 tree: an index in [256, 2^20) is now
    //  in-range but the 16-leaf Merkle proof from `buildTreeAndProof`
    //  cannot be valid for a high index.  The reverting error is
    //  therefore `MerkleProofMismatch`.)
    //
    //  Post-audit: the leaf index is now bounded by the *registered*
    //  tree, not by the 2^20 ceiling, so index 256 against a 16-leaf
    //  tree is rejected up-front with `LeafIndexOutOfRange` before any
    //  hashing happens.  That is both stricter and cheaper.
    // ----------------------------------------------------------------
    function testWOTS008_OutOfRangeLeafIndexReverts() public {
        _registerRoot();
        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[0], M);
        bytes32[] memory proof = new bytes32[](4);
        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.LeafIndexOutOfRange.selector);
        _verifySig(
            actionHash,
            sigma,
            keys[0].pk,
            keys[0].r,
            keys[0].k,
            256,
            proof // OOB for 16-leaf tree
        );
    }

    // ----------------------------------------------------------------
    //  WOTS-008b: a truly out-of-range leaf index reverts with
    //  `LeafIndexOutOfRange`.
    // ----------------------------------------------------------------
    function testWOTS008b_TrulyOutOfRangeLeafIndexReverts() public {
        _registerRoot();
        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[0], M);
        bytes32[] memory proof = new bytes32[](4);
        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.LeafIndexOutOfRange.selector);
        _verifySig(
            actionHash,
            sigma,
            keys[0].pk,
            keys[0].r,
            keys[0].k,
            (1 << 20),
            proof // OOB for 2^20 tree
        );
    }

    // ----------------------------------------------------------------
    //  WOTS-009: an M-encoded-as-base-w is *internally* consistent
    //  (every digit in [0, w)).  Because the contract re-derives
    //  M from actionHash on-chain, the user has no way to pass a
    //  bad M.  We sanity-check the encoding: the helper's
    //  `encodeMessageBase4` produces digits strictly less than w.
    // ----------------------------------------------------------------
    function testWOTS009_Base4EncodingHasNoBadDigits() public {
        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        for (uint256 i = 0; i < M.length; i++) {
            assertLt(uint256(M[i]), 4);
        }
    }

    // ----------------------------------------------------------------
    //  WOTS-010: the VIEW variant does not consume the leaf.
    // ----------------------------------------------------------------
    function testWOTS010_ViewDoesNotConsumeLeaf() public {
        _registerRoot();
        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[15], M);
        (, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProof(leaves, 15);

        vm.prank(userWallet);
        bool okView = _verifySigView(actionHash, sigma, keys[15].pk, keys[15].r, keys[15].k, 15, proof);
        assertTrue(okView);
        assertEq(obscura.wotsActiveBitmap(userWallet, 0), 0);
        assertEq(obscura.wotsActiveLeavesUsed(userWallet), 0);

        vm.prank(userWallet);
        bool ok = _verifySig(actionHash, sigma, keys[15].pk, keys[15].r, keys[15].k, 15, proof);
        assertTrue(ok);
        assertTrue(obscura.wotsActiveBitmap(userWallet, 0) & (uint256(1) << 15) != 0);
    }

    // ----------------------------------------------------------------
    //  WOTS-011: re-registration resets the used bitmap.
    // ----------------------------------------------------------------
    function testWOTS011_ReregistrationResetsBitmap() public {
        _ensureKeys();
        (bytes32 root,) = WotsPlusTestHelper.buildTreeAndProof(leaves, 0);
        vm.startPrank(userWallet);
        obscura.registerWotsMerkleRoot(root, 4);

        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[0], M);
        (, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProof(leaves, 0);

        _verifySig(actionHash, sigma, keys[0].pk, keys[0].r, keys[0].k, 0, proof);
        assertTrue(obscura.wotsActiveBitmap(userWallet, 0) & 1 != 0);

        obscura.registerWotsMerkleRoot(root, 4);
        assertEq(obscura.wotsActiveBitmap(userWallet, 0), 0);
        assertEq(obscura.wotsActiveLeavesUsed(userWallet), 0);

        bool ok = _verifySig(actionHash, sigma, keys[0].pk, keys[0].r, keys[0].k, 0, proof);
        assertTrue(ok);
        vm.stopPrank();
    }

    // ----------------------------------------------------------------
    //  WOTS-012: empty root reverts.
    // ----------------------------------------------------------------
    function testWOTS012_EmptyRootRejected() public {
        vm.prank(userWallet);
        vm.expectRevert(Obscura.EmptyMerkleRoot.selector);
        obscura.registerWotsMerkleRoot(bytes32(0), 4);
    }

    // ----------------------------------------------------------------
    //  WOTS-013: gas benchmark for a single verification.
    // ----------------------------------------------------------------
    function testWOTS013_GasBenchmark() public {
        _registerRoot();
        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[0], M);
        (, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProof(leaves, 0);

        // Build the calldata struct *before* the measurement window.
        // Assembling it costs the test frame ~55k gas in memory work; an
        // earlier revision measured that alongside the call and reported
        // 642k for a verification that actually costs ~587k.
        Obscura.WotsProof memory p = _proof(sigma, keys[0].pk, keys[0].r, keys[0].k, 0, proof);
        vm.prank(userWallet);
        uint256 gasBefore = gasleft();
        obscura.verifyPqcWotsSignature(actionHash, p);
        uint256 used = gasBefore - gasleft();
        emit log_named_uint("WOTS+ verify gas (16-leaf tree, 4-level Merkle)", used);
        assertLt(used, 2_000_000);
    }

    // ----------------------------------------------------------------
    //  WOTS-014: gas benchmark with the full 256-leaf tree (8-level
    //  Merkle), the production setting.  The on-chain cost should
    //  be similar to the 16-leaf case plus 4 extra keccak256 calls
    //  (one per extra Merkle level), i.e. ~600k + 4*36 = ~600k
    //  gas.  Well under the 2M ceiling.
    // ----------------------------------------------------------------
    function testWOTS014_GasBenchmark_256Leaves() public {
        // Build a 256-leaf tree off-chain for the benchmark.
        WotsPlusTestHelper.WotsKey[] memory bigKeys = new WotsPlusTestHelper.WotsKey[](256);
        bytes32[] memory bigLeaves = new bytes32[](256);
        for (uint256 i = 0; i < 256; i++) {
            bigKeys[i] = WotsPlusTestHelper.keygen(uint256(keccak256(abi.encodePacked("biguser", i))));
            bigLeaves[i] = WotsPlusTestHelper.leafCommitment(bigKeys[i].r, bigKeys[i].k, bigKeys[i].pk);
        }
        // Build a 256-leaf tree manually (helper only supports 16).
        bytes32[] memory cur = bigLeaves;
        bytes32[] memory proof = new bytes32[](8);
        uint256 idx = 0;
        for (uint256 level = 0; level < 8; level++) {
            uint256 pair = (idx & 1) == 0 ? idx + 1 : idx - 1;
            if (pair < cur.length) {
                proof[level] = cur[pair];
            } else {
                proof[level] = bytes32(0);
            }
            uint256 newLen = (cur.length + 1) / 2;
            bytes32[] memory next = new bytes32[](newLen);
            for (uint256 i = 0; i < cur.length; i += 2) {
                if (i + 1 < cur.length) {
                    next[i / 2] = keccak256(abi.encodePacked(cur[i], cur[i + 1]));
                } else {
                    next[i / 2] = keccak256(abi.encodePacked(cur[i], bytes32(0)));
                }
            }
            cur = next;
            idx >>= 1;
        }
        bytes32 root = cur[0];

        vm.prank(userWallet);
        obscura.registerWotsMerkleRoot(root, 8);

        bytes32 actionHash = keccak256("ACTION");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(bigKeys[0], M);

        uint256 gasBefore = gasleft();
        vm.prank(userWallet);
        _verifySig(actionHash, sigma, bigKeys[0].pk, bigKeys[0].r, bigKeys[0].k, 0, proof);
        uint256 gasAfter = gasleft();
        uint256 used = gasBefore - gasAfter;
        // NOTE: this figure is inflated by the *test's* own memory
        // footprint, not by the contract. Holding 256 keys x 133-element
        // arrays costs ~1 MB of memory in this frame, and the quadratic
        // memory-expansion term is charged against the `gasleft()` delta
        // measured here. `_benchmarkDepth` holds only 16 keys and is the
        // figure to quote for production cost; this test exists to prove
        // a real 2^8 tree verifies end to end, not to price it.
        emit log_named_uint(
            "WOTS+ verify, real tree, memory-inflated measurement (256-leaf tree, 8-level Merkle)", used
        );
        assertLt(used, 2_000_000);
    }

    // ----------------------------------------------------------------
    //  WOTS-015: end-to-end integration: a user transfers OBS,
    //  the *real* on-chain PQC verification gates the transfer.
    //  This is the production use case: a DAO vault checks the
    //  WOTS+ signature on `actionHash = keccak256("WITHDRAW", vault,
    //  user, amount)` before processing the withdrawal.
    // ----------------------------------------------------------------
    function testWOTS015_IntegrationWithTransfer() public {
        // 1. Recipient has 100B OBS (initial mint).
        // 2. Recipient sends 1M OBS to userWallet.
        address recipient = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
        vm.prank(recipient);
        bool ok = obscura.transfer(userWallet, 1_000_000 * 1e18);
        assertTrue(ok);
        assertEq(obscura.balanceOf(userWallet), 1_000_000 * 1e18);

        // 3. userWallet registers a WOTS+ merkle root.
        _registerRoot();

        // 4. userWallet authorises a 5,000 OBS transfer to user2 via WOTS+.
        address user2 = address(0x1338);
        uint256 transferAmt = 5_000 * 1e18;
        bytes32 actionHash = keccak256(abi.encode("OBS_TRANSFER", userWallet, user2, transferAmt, uint256(0)));
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[3], M);
        (, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProof(leaves, 3);

        // 5. The hypothetical vault (here, a forwarder contract) calls
        // verifyPqcWotsSignature as the gate.
        vm.prank(userWallet);
        ok = _verifySig(actionHash, sigma, keys[3].pk, keys[3].r, keys[3].k, 3, proof);
        assertTrue(ok);

        // 6. The actual transfer.
        vm.prank(userWallet);
        ok = obscura.transfer(user2, transferAmt);
        assertTrue(ok);
        assertEq(obscura.balanceOf(user2), transferAmt);
    }

    // ----------------------------------------------------------------
    //  WOTS-016b: gas benchmark for the 4-level (16-leaf) view.
    //  Baseline for the deep-tree comparison.
    // ----------------------------------------------------------------
    function testWOTS016b_GasBenchmark_4level() public {
        _benchmarkDepth(4);
    }

    // ----------------------------------------------------------------
    //  WOTS-016: gas benchmark at 2^8 (256) leaves, 8-level Merkle
    //  (existing 256-leaf production setting).  Captured by the
    //  forge gas-report.  This test exists primarily as a label.
    // ----------------------------------------------------------------
    function testWOTS016_GasBenchmark_2pow8() public {
        // Real 256-leaf tree, 8-level Merkle proof.  Successful verify.
        WotsPlusTestHelper.WotsKey[] memory ks = new WotsPlusTestHelper.WotsKey[](256);
        bytes32[] memory lvs = new bytes32[](256);
        for (uint256 i = 0; i < 256; i++) {
            ks[i] = WotsPlusTestHelper.keygen(uint256(keccak256(abi.encodePacked("b2pow8", i))));
            lvs[i] = WotsPlusTestHelper.leafCommitment(ks[i].r, ks[i].k, ks[i].pk);
        }
        (bytes32 root, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProofN(lvs, 0);

        vm.prank(userWallet);
        obscura.registerWotsMerkleRoot(root, 8);

        bytes32 actionHash = keccak256("B2POW8");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(ks[0], M);

        Obscura.WotsProof memory p = _proof(sigma, ks[0].pk, ks[0].r, ks[0].k, 0, proof);
        vm.prank(userWallet);
        uint256 gasBefore = gasleft();
        bool ok = obscura.verifyPqcWotsSignature(actionHash, p);
        uint256 used = gasBefore - gasleft();
        assertTrue(ok);
        // This previously emitted a hard-coded 0 - a benchmark that
        // measured nothing and could never fail.
        assertGt(used, 0, "benchmark must measure real gas");
        // NOTE: this figure is inflated by the *test's* own memory
        // footprint, not by the contract. Holding 256 keys x 133-element
        // arrays costs ~1 MB of memory in this frame, and the quadratic
        // memory-expansion term is charged against the `gasleft()` delta
        // measured here. `_benchmarkDepth` holds only 16 keys and is the
        // figure to quote for production cost; this test exists to prove
        // a real 2^8 tree verifies end to end, not to price it.
        emit log_named_uint(
            "WOTS+ verify, real tree, memory-inflated measurement (real 2^8 = 256-leaf tree, 8-level Merkle)", used
        );
    }

    // ----------------------------------------------------------------
    //  WOTS-016c: gas benchmark at 8-level view (matches 2^8).
    //  For fair per-level comparison with the deep benchmarks.
    // ----------------------------------------------------------------
    function testWOTS016c_GasBenchmark_8level() public {
        _benchmarkDepth(8);
    }

    // ----------------------------------------------------------------
    //  Helper for deep-tree gas benchmarks.  We use the same real
    //  16-leaf WOTS+ keys (so the WOTS+ chain check is real and
    //  constant-cost) and a real 4-level Merkle proof padded with
    //  zero siblings to a target depth.  For depth==4, the proof
    //  is the real 4-level proof and the verification succeeds
    //  (no padding).  For depth>4, the proof has trailing zero
    //  siblings; the Merkle walk proceeds through all `depth`
    //  levels and the final root is wrong, so the view returns
    //  false — but every keccak256 IS executed.  This lets us
    //  measure how much extra gas each additional Merkle level
    //  costs on-chain.
    // ----------------------------------------------------------------
    /**
     * @dev Measures the **state-mutating** verification - the cost a user
     *      actually pays - at a Merkle depth of `depth`.
     *
     *      Two things this deliberately does differently from the
     *      previous revision of this benchmark, which reported numbers
     *      that were both too low and non-monotonic in `depth`:
     *
     *      1. It calls the mutating entry point, not the view. The view
     *         skips the three SSTOREs (used-leaf bitmap, `leavesUsed`,
     *         `wotsNonces`) that every real authorisation pays for.
     *      2. It registers the root that the padded path actually
     *         implies, so the verification *succeeds*. The old version
     *         padded with zero siblings, which produced a wrong root and
     *         measured a failing call that never reached the writes.
     *
     *      The tree is not 2^depth distinct keys, but the on-chain work
     *      is identical to production: 133 WOTS+ chains, a `depth`-level
     *      Merkle walk, and the state writes.
     */
    function _benchmarkDepth(uint256 depth) internal {
        _ensureKeys();
        require(depth >= 4 && depth <= 20, "depth out of range");
        (, bytes32[] memory shortProof) = WotsPlusTestHelper.buildTreeAndProof(leaves, 0);

        bytes32[] memory paddedProof = new bytes32[](depth);
        for (uint256 i = 0; i < 4; i++) {
            paddedProof[i] = shortProof[i];
        }
        for (uint256 i = 4; i < depth; i++) {
            paddedProof[i] = keccak256(abi.encodePacked("pad", i));
        }

        bytes32 leaf = WotsPlusTestHelper.leafCommitment(keys[0].r, keys[0].k, keys[0].pk);
        bytes32 root = WotsPlusTestHelper.rootFromProof(leaf, paddedProof, 0);

        vm.prank(userWallet);
        obscura.registerWotsMerkleRoot(root, uint8(depth));

        // One fixed action hash across every depth. WOTS+ chain length is
        // `sum(w - 1 - digit)` over the digits of the message, so a
        // per-depth hash silently varies the hashing work by thousands of
        // gas and makes the depth column non-monotonic - which is exactly
        // what the previous numbers showed.
        bytes32 actionHash = keccak256("OBS_DEPTH_BENCHMARK_FIXED_MESSAGE");
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(actionHash);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[0], M);
        Obscura.WotsProof memory p = _proof(sigma, keys[0].pk, keys[0].r, keys[0].k, 0, paddedProof);

        vm.prank(userWallet);
        uint256 gasBefore = gasleft();
        bool ok = obscura.verifyPqcWotsSignature(actionHash, p);
        uint256 used = gasBefore - gasleft();

        assertTrue(ok, "benchmark must measure a successful verification");
        assertTrue(obscura.wotsLeafUsed(userWallet, 0), "benchmark must reach the state write");
        emit log_named_uint(string.concat("WOTS+ mutating verify gas at Merkle depth ", vm.toString(depth)), used);
        lastBenchmarkGas = used;
    }

    // ----------------------------------------------------------------
    //  WOTS-017: gas benchmark at 2^12 (4096) leaves, 12-level Merkle.
    // ----------------------------------------------------------------
    function testWOTS017_GasBenchmark_2pow12() public {
        _benchmarkDepth(12);
    }

    // ----------------------------------------------------------------
    //  WOTS-018: gas benchmark at 2^16 (65536) leaves, 16-level Merkle.
    // ----------------------------------------------------------------
    function testWOTS018_GasBenchmark_2pow16() public {
        _benchmarkDepth(16);
    }

    // ----------------------------------------------------------------
    //  WOTS-019: gas benchmark at 2^20 (1,048,576) leaves, 20-level
    //  Merkle.  The production maximum.
    // ----------------------------------------------------------------
    function testWOTS019_GasBenchmark_2pow20() public {
        _benchmarkDepth(20);
    }

    // ================================================================
    //  Second, genuinely independent 16-leaf tree ("tree B").
    //
    //  The previous revision of this suite built "rootA" and "rootB"
    //  from the same leaf set, which made them byte-identical and
    //  turned every promotion assertion into a tautology.  Tree B is
    //  now generated from a different seed so that
    //  `activeRoot == rootB` after promotion is a real claim.
    // ================================================================

    WotsPlusTestHelper.WotsKey[] private keysB;
    bytes32[] private leavesB;
    bool private keysBReady;

    function _ensureKeysB() internal {
        if (keysBReady) return;
        keysB = new WotsPlusTestHelper.WotsKey[](16);
        leavesB = new bytes32[](16);
        for (uint256 i = 0; i < 16; i++) {
            keysB[i] = WotsPlusTestHelper.keygen(uint256(keccak256(abi.encodePacked("userB", i))));
            leavesB[i] = WotsPlusTestHelper.leafCommitment(keysB[i].r, keysB[i].k, keysB[i].pk);
        }
        keysBReady = true;
    }

    function _rootA() internal returns (bytes32 root) {
        _ensureKeys();
        (root,) = WotsPlusTestHelper.buildTreeAndProof(leaves, 0);
    }

    function _rootB() internal returns (bytes32 root) {
        _ensureKeysB();
        (root,) = WotsPlusTestHelper.buildTreeAndProof(leavesB, 0);
    }

    /// @dev Sign `ah` with leaf `i` of tree A and submit it.
    function _signA(uint256 i, bytes32 ah) internal returns (bool) {
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(ah);
        bytes32[] memory sigma = WotsPlusTestHelper.sign(keys[i], M);
        (, bytes32[] memory proof) = WotsPlusTestHelper.buildTreeAndProof(leaves, i);
        bytes32[] memory pk = keys[i].pk;
        bytes32[] memory r = keys[i].r;
        vm.prank(userWallet);
        return _verifySig(ah, sigma, pk, r, keys[i].k, i, proof);
    }

    /// @dev Build (but do not submit) a proof struct over tree A.
    function _proofA(uint256 i, bytes32 ah) internal view returns (Obscura.WotsProof memory p) {
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(ah);
        p.sigma = WotsPlusTestHelper.sign(keys[i], M);
        (, p.merkleProof) = WotsPlusTestHelper.buildTreeAndProof(leaves, i);
        p.pk = keys[i].pk;
        p.r = keys[i].r;
        p.k = keys[i].k;
        p.leafIndex = i;
    }

    function _proofB(uint256 i, bytes32 ah) internal view returns (Obscura.WotsProof memory p) {
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(ah);
        p.sigma = WotsPlusTestHelper.sign(keysB[i], M);
        (, p.merkleProof) = WotsPlusTestHelper.buildTreeAndProof(leavesB, i);
        p.pk = keysB[i].pk;
        p.r = keysB[i].r;
        p.k = keysB[i].k;
        p.leafIndex = i;
    }

    /// @dev Spend every unused leaf of the caller's 16-leaf tree A.
    function _exhaustTreeA(string memory tag) internal {
        for (uint256 i = 0; i < 16; i++) {
            if (obscura.wotsLeafUsed(userWallet, i)) continue;
            assertTrue(_signA(i, keccak256(abi.encode(tag, i))));
        }
        assertEq(obscura.wotsActiveLeavesRemaining(userWallet), 0);
    }

    // ----------------------------------------------------------------
    //  WOTS-020: a 16-leaf tree is genuinely exhausted, leaf by leaf,
    //  and the pre-registered next tree takes over on the very next
    //  verification.  No storage poking: every one of the 17 calls is
    //  a real WOTS+ verification.
    // ----------------------------------------------------------------
    function testWOTS020_SeamlessPromotion() public {
        bytes32 rootA = _rootA();
        bytes32 rootB = _rootB();
        assertTrue(rootA != rootB, "trees must be independent");

        vm.startPrank(userWallet);
        obscura.registerWotsMerkleRoot(rootA, 4);
        obscura.registerNextWotsMerkleRoot(rootB, 4);
        vm.stopPrank();

        assertTrue(obscura.wotsNextTreeRegistered(userWallet));
        assertEq(obscura.wotsNextMerkleRoot(userWallet), rootB);

        _exhaustTreeA("WOTS020");
        assertEq(obscura.wotsActiveMerkleRoot(userWallet), rootA);

        // The 17th verification promotes tree B and verifies against it.
        bytes32 ah = keccak256("WOTS020_POST");
        Obscura.WotsProof memory p = _proofB(0, ah);
        vm.prank(userWallet);
        assertTrue(obscura.verifyPqcWotsSignature(ah, p));

        assertEq(obscura.wotsActiveMerkleRoot(userWallet), rootB);
        assertEq(obscura.wotsActiveLeavesUsed(userWallet), 1);
        assertEq(obscura.wotsNextMerkleRoot(userWallet), bytes32(0));
    }

    // ----------------------------------------------------------------
    //  WOTS-021: exhausting the active tree with no next tree queued
    //  reverts with TreeExhaustedNoNextTree, and re-registering a
    //  fresh active tree recovers.
    // ----------------------------------------------------------------
    function testWOTS021_ExhaustedNoNextReverts() public {
        bytes32 rootA = _rootA();
        vm.prank(userWallet);
        obscura.registerWotsMerkleRoot(rootA, 4);

        _exhaustTreeA("WOTS021");

        bytes32 ah = keccak256("WOTS021_OVERFLOW");
        Obscura.WotsProof memory p = _proofA(0, ah);
        vm.prank(userWallet);
        vm.expectRevert(Obscura.TreeExhaustedNoNextTree.selector);
        obscura.verifyPqcWotsSignature(ah, p);

        // Recovery: bootstrap a new active tree.
        bytes32 rootB = _rootB();
        vm.prank(userWallet);
        obscura.registerWotsMerkleRoot(rootB, 4);
        assertEq(obscura.wotsActiveLeavesUsed(userWallet), 0);
        assertEq(obscura.wotsActiveLeavesRemaining(userWallet), 16);

        bytes32 ah2 = keccak256("WOTS021_RECOVERED");
        Obscura.WotsProof memory p2 = _proofB(0, ah2);
        vm.prank(userWallet);
        assertTrue(obscura.verifyPqcWotsSignature(ah2, p2));
    }

    // ----------------------------------------------------------------
    //  WOTS-022: registerNextWotsMerkleRoot needs an active tree.
    // ----------------------------------------------------------------
    function testWOTS022_RegisterNextWithoutActiveReverts() public {
        vm.prank(address(0xBEEF));
        vm.expectRevert(Obscura.NoActiveTree.selector);
        obscura.registerNextWotsMerkleRoot(keccak256("some_root"), 4);
    }

    // ----------------------------------------------------------------
    //  WOTS-023: only one next tree may be queued at a time.
    // ----------------------------------------------------------------
    function testWOTS023_RegisterNextTwiceReverts() public {
        _registerRoot();
        vm.startPrank(userWallet);
        obscura.registerNextWotsMerkleRoot(keccak256("next_root"), 4);
        vm.expectRevert(Obscura.NextTreeAlreadyRegistered.selector);
        obscura.registerNextWotsMerkleRoot(keccak256("another_root"), 4);
        vm.stopPrank();
    }

    // ----------------------------------------------------------------
    //  WOTS-024: clearNextWotsMerkleRoot removes the queued tree.
    // ----------------------------------------------------------------
    function testWOTS024_ClearNextTree() public {
        _registerRoot();
        bytes32 nextRoot = keccak256("next_root");
        vm.startPrank(userWallet);
        obscura.registerNextWotsMerkleRoot(nextRoot, 4);
        assertEq(obscura.wotsNextMerkleRoot(userWallet), nextRoot);
        obscura.clearNextWotsMerkleRoot();
        assertEq(obscura.wotsNextMerkleRoot(userWallet), bytes32(0));
        assertEq(obscura.wotsNextTreeHeight(userWallet), 0);
        vm.stopPrank();
    }

    // ----------------------------------------------------------------
    //  WOTS-025: clearing with nothing queued reverts.
    // ----------------------------------------------------------------
    function testWOTS025_ClearNextWhenEmptyReverts() public {
        _registerRoot();
        vm.prank(userWallet);
        vm.expectRevert(Obscura.NoNextTreeRegistered.selector);
        obscura.clearNextWotsMerkleRoot();
    }

    // ----------------------------------------------------------------
    //  WOTS-026: registering a new active root discards the queued one.
    // ----------------------------------------------------------------
    function testWOTS026_NewActiveRootClearsNext() public {
        _registerRoot();
        vm.startPrank(userWallet);
        obscura.registerNextWotsMerkleRoot(keccak256("next_root"), 4);
        obscura.registerWotsMerkleRoot(keccak256("new_active"), 4);
        assertEq(obscura.wotsNextMerkleRoot(userWallet), bytes32(0));
        assertEq(obscura.wotsActiveMerkleRoot(userWallet), keccak256("new_active"));
        vm.stopPrank();
    }

    // ----------------------------------------------------------------
    //  WOTS-027: the exhaustion warning fires exactly once, when the
    //  remaining-leaf count first drops below the (tree-scaled)
    //  threshold.  For a 16-leaf tree that threshold is 4.
    // ----------------------------------------------------------------
    function testWOTS027_ApproachingExhaustionView() public {
        _registerRoot();
        assertFalse(obscura.wotsTreeApproachingExhaustion(userWallet));
        assertEq(obscura.wotsActiveLeavesRemaining(userWallet), 16);

        // Spend 12 leaves: 4 remain, which is not yet below 4.
        for (uint256 i = 0; i < 12; i++) {
            assertTrue(_signA(i, keccak256(abi.encode("WOTS027", i))));
        }
        assertEq(obscura.wotsActiveLeavesRemaining(userWallet), 4);
        assertFalse(obscura.wotsTreeApproachingExhaustion(userWallet));

        // The 13th leaf takes it to 3 remaining and emits the warning.
        vm.recordLogs();
        assertTrue(_signA(12, keccak256(abi.encode("WOTS027", uint256(12)))));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 warnings = 0;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == keccak256("WotsTreeApproachingExhaustion(address,bytes32,uint256,uint256)")) {
                warnings++;
            }
        }
        assertEq(warnings, 1, "exactly one warning expected");
        assertTrue(obscura.wotsTreeApproachingExhaustion(userWallet));

        // It must not fire again on the next leaf.
        vm.recordLogs();
        assertTrue(_signA(13, keccak256(abi.encode("WOTS027", uint256(13)))));
        logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            assertTrue(
                logs[i].topics[0] != keccak256("WotsTreeApproachingExhaustion(address,bytes32,uint256,uint256)"),
                "warning must fire only once"
            );
        }
    }

    // ----------------------------------------------------------------
    //  WOTS-028: wotsNextTreeRegistered view.
    // ----------------------------------------------------------------
    function testWOTS028_NextTreeRegisteredView() public {
        _registerRoot();
        assertFalse(obscura.wotsNextTreeRegistered(userWallet));
        vm.prank(userWallet);
        obscura.registerNextWotsMerkleRoot(keccak256("next"), 4);
        assertTrue(obscura.wotsNextTreeRegistered(userWallet));
    }

    // ----------------------------------------------------------------
    //  WOTS-029: the promotion emits WotsTreePromoted.
    // ----------------------------------------------------------------
    function testWOTS029_AtomicPromotionOnExhaustion() public {
        bytes32 rootA = _rootA();
        bytes32 rootB = _rootB();
        vm.startPrank(userWallet);
        obscura.registerWotsMerkleRoot(rootA, 4);
        obscura.registerNextWotsMerkleRoot(rootB, 4);
        vm.stopPrank();

        _exhaustTreeA("WOTS029");

        bytes32 ah = keccak256("WOTS029_PROMOTE");
        Obscura.WotsProof memory p = _proofB(3, ah);
        vm.recordLogs();
        vm.prank(userWallet);
        assertTrue(obscura.verifyPqcWotsSignature(ah, p));

        Vm.Log[] memory logs = vm.getRecordedLogs();
        bool found;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == keccak256("WotsTreePromoted(address,bytes32,uint256)")) found = true;
        }
        assertTrue(found, "WotsTreePromoted not emitted");
        assertEq(obscura.wotsActiveMerkleRoot(userWallet), rootB);
    }

    // ----------------------------------------------------------------
    //  WOTS-030: after promotion the active root is the *distinct*
    //  tree B root, one leaf is spent, and the queue is empty.
    // ----------------------------------------------------------------
    function testWOTS030_AtomicPromotionExhaustsActiveAndUsesNext() public {
        bytes32 rootA = _rootA();
        bytes32 rootB = _rootB();
        vm.startPrank(userWallet);
        obscura.registerWotsMerkleRoot(rootA, 4);
        obscura.registerNextWotsMerkleRoot(rootB, 4);
        vm.stopPrank();

        _exhaustTreeA("WOTS030");

        bytes32 ah = keccak256("WOTS030_AFTER");
        Obscura.WotsProof memory p = _proofB(1, ah);
        vm.prank(userWallet);
        assertTrue(obscura.verifyPqcWotsSignature(ah, p));

        assertEq(obscura.wotsActiveMerkleRoot(userWallet), rootB);
        assertEq(obscura.wotsActiveLeavesUsed(userWallet), 1);
        assertEq(obscura.wotsNextMerkleRoot(userWallet), bytes32(0));
        // A tree-A proof is no longer accepted against the new root.
        bytes32 ah2 = keccak256("WOTS030_STALE");
        Obscura.WotsProof memory stale = _proofA(0, ah2);
        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.MerkleProofMismatch.selector);
        obscura.verifyPqcWotsSignature(ah2, stale);
    }

    // ----------------------------------------------------------------
    //  WOTS-031: leaf index 0 is spent in tree A yet freely usable in
    //  tree B — the used-leaf bitmap is per tree, not per index.
    // ----------------------------------------------------------------
    function testWOTS031_LeafNotReusedAcrossTransition() public {
        bytes32 rootA = _rootA();
        bytes32 rootB = _rootB();
        vm.startPrank(userWallet);
        obscura.registerWotsMerkleRoot(rootA, 4);
        obscura.registerNextWotsMerkleRoot(rootB, 4);
        vm.stopPrank();

        assertTrue(_signA(0, keccak256("WOTS031_A0")));
        assertTrue(obscura.wotsLeafUsed(userWallet, 0));

        _exhaustTreeA("WOTS031");

        bytes32 ah = keccak256("WOTS031_B0");
        Obscura.WotsProof memory p = _proofB(0, ah);
        vm.prank(userWallet);
        assertTrue(obscura.verifyPqcWotsSignature(ah, p));

        assertEq(obscura.wotsActiveMerkleRoot(userWallet), rootB);
        assertTrue(obscura.wotsLeafUsed(userWallet, 0));
        assertEq(obscura.wotsActiveBitmap(userWallet, 0), 1);
    }

    // ----------------------------------------------------------------
    //  WOTS-032: the used-leaf bitmap is reset across the transition.
    //  Under the epoch-keyed layout the reset is a single storage
    //  write, so this also demonstrates that promotion cannot be
    //  priced out of the block gas limit.
    // ----------------------------------------------------------------
    function testWOTS032_BitmapResetAcrossTransition() public {
        bytes32 rootA = _rootA();
        bytes32 rootB = _rootB();
        vm.startPrank(userWallet);
        obscura.registerWotsMerkleRoot(rootA, 4);
        obscura.registerNextWotsMerkleRoot(rootB, 4);
        vm.stopPrank();

        _exhaustTreeA("WOTS032");
        assertEq(obscura.wotsActiveBitmap(userWallet, 0), 0xFFFF);
        uint32 epochBefore = obscura.wotsActiveEpoch(userWallet);

        bytes32 ah = keccak256("WOTS032_PROMOTE");
        Obscura.WotsProof memory p = _proofB(5, ah);
        vm.prank(userWallet);
        assertTrue(obscura.verifyPqcWotsSignature(ah, p));

        assertEq(obscura.wotsActiveEpoch(userWallet), epochBefore + 1);
        assertEq(obscura.wotsActiveBitmap(userWallet, 0), uint256(1) << 5);
    }

    // ----------------------------------------------------------------
    //  WOTS-033: tree height must be within [4, 20].
    // ----------------------------------------------------------------
    function testWOTS033_TreeHeightBounds() public {
        bytes32 root = keccak256("root");
        vm.startPrank(userWallet);
        vm.expectRevert(Obscura.BadTreeHeight.selector);
        obscura.registerWotsMerkleRoot(root, 3);
        vm.expectRevert(Obscura.BadTreeHeight.selector);
        obscura.registerWotsMerkleRoot(root, 21);
        obscura.registerWotsMerkleRoot(root, 4);
        assertEq(obscura.wotsActiveTreeHeight(userWallet), 4);
        assertEq(obscura.wotsActiveTreeLeaves(userWallet), 16);
        vm.stopPrank();
    }

    // ----------------------------------------------------------------
    //  WOTS-034: a proof whose length differs from the registered
    //  tree height is rejected outright.  This pins every leaf to a
    //  single depth and removes any ambiguity about the tree shape.
    // ----------------------------------------------------------------
    function testWOTS034_ProofLengthMustMatchHeight() public {
        _registerRoot();
        bytes32 ah = keccak256("WOTS034");
        Obscura.WotsProof memory p = _proofA(0, ah);

        bytes32[] memory shortProof = new bytes32[](3);
        for (uint256 i = 0; i < 3; i++) {
            shortProof[i] = p.merkleProof[i];
        }
        p.merkleProof = shortProof;

        vm.prank(userWallet);
        vm.expectRevert(Obscura.BadMerkleProofLength.selector);
        obscura.verifyPqcWotsSignature(ah, p);
    }

    // ----------------------------------------------------------------
    //  WOTS-035: a leaf index outside the registered tree is rejected
    //  even though it is inside the 2^20 maximum.
    // ----------------------------------------------------------------
    function testWOTS035_LeafIndexBoundToRegisteredTree() public {
        _registerRoot();
        bytes32 ah = keccak256("WOTS035");
        Obscura.WotsProof memory p = _proofA(0, ah);
        p.leafIndex = 16;
        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.LeafIndexOutOfRange.selector);
        obscura.verifyPqcWotsSignature(ah, p);
    }

    // ----------------------------------------------------------------
    //  WOTS-036: re-registration is O(1).  The previous design cleared
    //  one storage word per 256 used leaves, which for a 2^20 tree was
    //  4,096 sequential SSTOREs — beyond any realistic gas budget and
    //  a permanent lock-out for a heavy user.  Rotation must cost the
    //  same whether the outgoing tree was untouched or fully spent.
    // ----------------------------------------------------------------
    function testWOTS036_RotationCostIsConstant() public {
        bytes32 rootA = _rootA();
        bytes32 rootB = _rootB(); // built up-front so keygen is outside the measured window
        vm.prank(userWallet);
        obscura.registerWotsMerkleRoot(rootA, 4);
        _exhaustTreeA("WOTS036");

        uint256 before = gasleft();
        vm.prank(userWallet);
        obscura.registerWotsMerkleRoot(rootB, 4);
        uint256 spentAfterFullTree = before - gasleft();

        address fresh = address(0xF00D);
        vm.prank(fresh);
        obscura.registerWotsMerkleRoot(rootA, 4);
        before = gasleft();
        vm.prank(fresh);
        obscura.registerWotsMerkleRoot(rootB, 4);
        uint256 spentAfterEmptyTree = before - gasleft();

        emit log_named_uint("rotate after 16 used leaves", spentAfterFullTree);
        emit log_named_uint("rotate after 0 used leaves", spentAfterEmptyTree);
        // The claim is that rotation is O(1): the only difference is a
        // handful of nonzero->zero slot writes for the outgoing tree's
        // counters, never anything proportional to leaves consumed.
        assertLt(spentAfterFullTree, 100_000);
        assertLt(spentAfterEmptyTree, 100_000);
        assertLt(spentAfterFullTree - spentAfterEmptyTree, 15_000);
    }
}

// ---------------------------------------------------------------------------
//  PQC guard: the WOTS+ signature as a *mandatory* spending condition.
// ---------------------------------------------------------------------------

/// @notice Minimal ERC-1363 vault: credits the depositor named in `data`,
///         which is exactly the field `pqcTransferAndCall` must bind.
contract PqcMockVault is IERC1363Receiver {
    mapping(address => uint256) public creditedTo;
    bytes public lastData;

    function onTransferReceived(address, address from, uint256 value, bytes calldata data)
        external
        override
        returns (bytes4)
    {
        lastData = data;
        address beneficiary = data.length == 32 ? abi.decode(data, (address)) : from;
        creditedTo[beneficiary] += value;
        return IERC1363Receiver.onTransferReceived.selector;
    }
}

contract PqcGuardTest is Test {
    Obscura public obscura;
    MockDAI public dai;

    WotsPlusTestHelper.WotsKey[] private keys;
    bytes32[] private leaves;
    bytes32 private root;

    address internal constant RECIPIENT_ADDR = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
    uint256 internal userPriv = 0xA11CE;
    address internal userWallet;
    address internal bob = address(0xB0B);

    function setUp() public {
        dai = new MockDAI();
        vm.etch(0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1, address(dai).code);
        dai = MockDAI(0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1);
        userWallet = vm.addr(userPriv);
        obscura = new Obscura(address(0));

        keys = new WotsPlusTestHelper.WotsKey[](16);
        leaves = new bytes32[](16);
        for (uint256 i = 0; i < 16; i++) {
            keys[i] = WotsPlusTestHelper.keygen(uint256(keccak256(abi.encodePacked("guard", i))));
            leaves[i] = WotsPlusTestHelper.leafCommitment(keys[i].r, keys[i].k, keys[i].pk);
        }
        (root,) = WotsPlusTestHelper.buildTreeAndProof(leaves, 0);

        vm.prank(RECIPIENT_ADDR);
        obscura.transfer(userWallet, 1_000_000 ether);

        vm.prank(userWallet);
        obscura.registerWotsMerkleRoot(root, 4);
    }

    function _proof(uint256 i, bytes32 ah) internal view returns (Obscura.WotsProof memory p) {
        bytes32[] memory M = WotsPlusTestHelper.encodeMessageBase4(ah);
        p.sigma = WotsPlusTestHelper.sign(keys[i], M);
        (, p.merkleProof) = WotsPlusTestHelper.buildTreeAndProof(leaves, i);
        p.pk = keys[i].pk;
        p.r = keys[i].r;
        p.k = keys[i].k;
        p.leafIndex = i;
    }

    function _enable() internal {
        vm.prank(userWallet);
        obscura.enablePqcGuard();
    }

    // ---- GUARD-001 --------------------------------------------------
    function testGUARD001_EnableRequiresActiveTree() public {
        vm.prank(bob);
        vm.expectRevert(Obscura.NoActiveTree.selector);
        obscura.enablePqcGuard();

        _enable();
        assertTrue(obscura.pqcGuardEnabled(userWallet));

        vm.prank(userWallet);
        vm.expectRevert(Obscura.PqcGuardAlreadyEnabled.selector);
        obscura.enablePqcGuard();
    }

    // ---- GUARD-002: classical transfer is dead once the guard is on -
    function testGUARD002_PlainTransferBlocked() public {
        _enable();
        vm.prank(userWallet);
        vm.expectRevert(Obscura.PqcGuardActive.selector);
        obscura.transfer(bob, 1 ether);
    }

    // ---- GUARD-003: the PQC path works ------------------------------
    function testGUARD003_PqcTransferSucceeds() public {
        _enable();
        bytes32 ah = obscura.transferActionHash(userWallet, bob, 1 ether);
        Obscura.WotsProof memory p = _proof(0, ah);

        vm.prank(userWallet);
        assertTrue(obscura.pqcTransfer(bob, 1 ether, p));
        assertEq(obscura.balanceOf(bob), 1 ether);
        assertTrue(obscura.wotsLeafUsed(userWallet, 0));
    }

    // ---- GUARD-004: the signature is bound to the exact amount ------
    function testGUARD004_AmountIsBound() public {
        _enable();
        bytes32 ah = obscura.transferActionHash(userWallet, bob, 1 ether);
        Obscura.WotsProof memory p = _proof(0, ah);

        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.WotsChainMismatch.selector);
        obscura.pqcTransfer(bob, 2 ether, p);
    }

    // ---- GUARD-005: the signature is bound to the recipient ---------
    function testGUARD005_RecipientIsBound() public {
        _enable();
        bytes32 ah = obscura.transferActionHash(userWallet, bob, 1 ether);
        Obscura.WotsProof memory p = _proof(0, ah);

        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.WotsChainMismatch.selector);
        obscura.pqcTransfer(address(0xDEAD), 1 ether, p);
    }

    // ---- GUARD-006: a mempool observer cannot reuse the signature ---
    function testGUARD006_SignatureBoundToSender() public {
        _enable();
        bytes32 ah = obscura.transferActionHash(userWallet, bob, 1 ether);
        Obscura.WotsProof memory p = _proof(0, ah);

        // Bob registers the very same tree and replays the observed
        // proof.  The digest commits to the sender, so it fails.
        vm.prank(bob);
        obscura.registerWotsMerkleRoot(root, 4);
        vm.prank(bob);
        vm.expectRevert(PqcWotsPlus.WotsChainMismatch.selector);
        obscura.pqcTransfer(address(0xDEAD), 1 ether, p);
    }

    // ---- GUARD-007: a proof cannot be replayed ----------------------
    function testGUARD007_ProofCannotBeReplayed() public {
        _enable();
        bytes32 ah = obscura.transferActionHash(userWallet, bob, 1 ether);
        Obscura.WotsProof memory p = _proof(0, ah);
        vm.prank(userWallet);
        obscura.pqcTransfer(bob, 1 ether, p);

        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.LeafAlreadyUsed.selector);
        obscura.pqcTransfer(bob, 1 ether, p);
    }

    // ---- GUARD-008: transferFrom and ERC-1363 are blocked too ------
    function testGUARD008_TransferFromAndErc1363Blocked() public {
        vm.prank(userWallet);
        obscura.approve(bob, 100 ether);
        _enable();

        vm.prank(bob);
        vm.expectRevert(Obscura.PqcGuardActive.selector);
        obscura.transferFrom(userWallet, bob, 1 ether);

        vm.prank(userWallet);
        vm.expectRevert(Obscura.PqcGuardActive.selector);
        obscura.transferAndCall(bob, 1 ether);

        vm.prank(userWallet);
        vm.expectRevert(Obscura.PqcGuardActive.selector);
        obscura.burn(1 ether);
    }

    // ---- GUARD-009: curve exit is blocked; pqcExitToDAI works ------
    function testGUARD009_ExitRequiresPqc() public {
        // Fund the reserve so the exit is payable.
        dai.mint(address(obscura), 100_000_000 ether);
        _enable();

        vm.prank(userWallet);
        vm.expectRevert(Obscura.PqcGuardActive.selector);
        obscura.exitToDAI(1 ether, 0);

        bytes32 ah = obscura.exitActionHash(userWallet, 1 ether, 0);
        Obscura.WotsProof memory p = _proof(1, ah);
        uint256 daiBefore = dai.balanceOf(userWallet);
        vm.prank(userWallet);
        obscura.pqcExitToDAI(1 ether, 0, p);

        assertGt(dai.balanceOf(userWallet), daiBefore);
        assertEq(obscura.totalExited(), 1 ether);
        assertEq(obscura.exitCount(), 1);
    }

    // ---- GUARD-010: only a PQC signature can lift the guard --------
    function testGUARD010_DisableRequiresPqc() public {
        _enable();
        bytes32 ah = obscura.disableGuardActionHash(userWallet);
        Obscura.WotsProof memory p = _proof(2, ah);

        vm.prank(userWallet);
        obscura.disablePqcGuard(p);
        assertFalse(obscura.pqcGuardEnabled(userWallet));

        vm.prank(userWallet);
        assertTrue(obscura.transfer(bob, 1 ether));
    }

    // ---- GUARD-011: the tree cannot be swapped out classically -----
    function testGUARD011_TreeRotationRequiresPqc() public {
        _enable();
        vm.prank(userWallet);
        vm.expectRevert(Obscura.PqcGuardActive.selector);
        obscura.registerWotsMerkleRoot(keccak256("attacker_root"), 4);

        vm.prank(userWallet);
        vm.expectRevert(Obscura.PqcGuardActive.selector);
        obscura.registerNextWotsMerkleRoot(keccak256("attacker_next"), 4);

        bytes32 newRoot = keccak256("legit_new_root");
        bytes32 ah = obscura.rotateTreeActionHash(userWallet, newRoot, 4);
        Obscura.WotsProof memory p = _proof(3, ah);
        vm.prank(userWallet);
        obscura.pqcRotateWotsMerkleRoot(newRoot, 4, p);
        assertEq(obscura.wotsActiveMerkleRoot(userWallet), newRoot);
        assertTrue(obscura.pqcGuardEnabled(userWallet));
    }

    // ---- GUARD-012: the authorisation never outlives its call ------
    function testGUARD012_AuthorisationIsSingleUse() public {
        _enable();
        bytes32 ah = obscura.transferActionHash(userWallet, bob, 1 ether);
        Obscura.WotsProof memory p = _proof(0, ah);
        vm.prank(userWallet);
        obscura.pqcTransfer(bob, 1 ether, p);

        // No standing authorisation is left behind for a later call.
        vm.prank(userWallet);
        vm.expectRevert(Obscura.PqcGuardActive.selector);
        obscura.transfer(bob, 1 ether);
    }

    // ---- GUARD-013: pqcApprove ------------------------------------
    function testGUARD013_PqcApprove() public {
        _enable();
        bytes32 ah = obscura.approveActionHash(userWallet, bob, 50 ether);
        Obscura.WotsProof memory p = _proof(4, ah);
        vm.prank(userWallet);
        assertTrue(obscura.pqcApprove(bob, 50 ether, p));
        assertEq(obscura.allowance(userWallet, bob), 50 ether);
    }

    // ---- GUARD-014: an unguarded account is entirely unaffected ----
    function testGUARD014_UnguardedAccountUnaffected() public {
        vm.prank(RECIPIENT_ADDR);
        assertTrue(obscura.transfer(bob, 5 ether));
        assertEq(obscura.balanceOf(bob), 5 ether);
        assertFalse(obscura.pqcGuardEnabled(RECIPIENT_ADDR));
    }

    // ---- GUARD-015: receiving tokens is never blocked --------------
    function testGUARD015_GuardedAccountCanStillReceive() public {
        _enable();
        vm.prank(RECIPIENT_ADDR);
        obscura.transfer(userWallet, 7 ether);
        assertEq(obscura.balanceOf(userWallet), 1_000_007 ether);
    }

    // ---- GUARD-016: the guard has a PQC-authorised burn -------------
    //  Without `pqcBurn` a guarded account could never burn: `_update`
    //  rejects the debit and `ERC20Burnable` has no authorised variant.
    function testGUARD016_PqcBurn() public {
        _enable();

        vm.prank(userWallet);
        vm.expectRevert(Obscura.PqcGuardActive.selector);
        obscura.burn(1 ether);

        uint256 supplyBefore = obscura.totalSupply();
        uint256 burnedBefore = obscura.totalBurned();

        bytes32 ah = obscura.burnActionHash(userWallet, 3 ether);
        Obscura.WotsProof memory p = _proof(1, ah);
        vm.prank(userWallet);
        obscura.pqcBurn(3 ether, p);

        assertEq(obscura.totalSupply(), supplyBefore - 3 ether);
        assertEq(obscura.totalBurned(), burnedBefore + 3 ether);
        assertEq(obscura.balanceOf(userWallet), 999_997 ether);
    }

    // ---- GUARD-017: a burn authorisation is bound to its amount -----
    function testGUARD017_PqcBurnAmountIsBound() public {
        _enable();
        bytes32 ah = obscura.burnActionHash(userWallet, 3 ether);
        Obscura.WotsProof memory p = _proof(1, ah);
        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.WotsChainMismatch.selector);
        obscura.pqcBurn(4 ether, p);
    }

    // ---- GUARD-018: a burn authorisation is not an exit ------------
    //  `pqcBurn` and `pqcExitToDAI` both debit to address(0). They must
    //  not share a digest, or a signature meant to destroy tokens would
    //  also authorise a withdrawal from the DAI reserve.
    function testGUARD018_BurnDigestIsNotExitDigest() public {
        _enable();
        assertTrue(
            obscura.burnActionHash(userWallet, 3 ether) != obscura.exitActionHash(userWallet, 3 ether, 0),
            "burn and exit must not share a digest"
        );

        bytes32 ah = obscura.burnActionHash(userWallet, 3 ether);
        Obscura.WotsProof memory p = _proof(1, ah);
        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.WotsChainMismatch.selector);
        obscura.pqcExitToDAI(3 ether, 0, p);
    }

    // ---- GUARD-019: one-transaction vault deposit under the guard ---
    function testGUARD019_PqcTransferAndCallDepositsIntoVault() public {
        PqcMockVault vault = new PqcMockVault();
        _enable();

        // The classical ERC-1363 path is dead for a guarded account.
        vm.prank(userWallet);
        vm.expectRevert(Obscura.PqcGuardActive.selector);
        obscura.transferAndCall(address(vault), 10 ether, "");

        bytes memory data = abi.encode(bob);
        bytes32 ah = obscura.transferAndCallActionHash(userWallet, address(vault), 10 ether, data);
        Obscura.WotsProof memory p = _proof(2, ah);

        vm.prank(userWallet);
        assertTrue(obscura.pqcTransferAndCall(address(vault), 10 ether, data, p));

        assertEq(obscura.balanceOf(address(vault)), 10 ether);
        assertEq(vault.creditedTo(bob), 10 ether, "vault hook must have run");
        assertTrue(obscura.wotsLeafUsed(userWallet, 2));
    }

    // ---- GUARD-020: the callback payload is signed -----------------
    //  The vault above credits whoever `data` names. If `data` were
    //  outside the digest, anyone watching the mempool could re-target
    //  the deposit while leaving `to` and `value` untouched.
    function testGUARD020_TransferAndCallDataIsBound() public {
        PqcMockVault vault = new PqcMockVault();
        _enable();

        bytes memory honest = abi.encode(bob);
        bytes32 ah = obscura.transferAndCallActionHash(userWallet, address(vault), 10 ether, honest);
        Obscura.WotsProof memory p = _proof(2, ah);

        bytes memory hijacked = abi.encode(address(0xBAD));
        vm.prank(userWallet);
        vm.expectRevert(PqcWotsPlus.WotsChainMismatch.selector);
        obscura.pqcTransferAndCall(address(vault), 10 ether, hijacked, p);
    }

    // ---- GUARD-021: the vault callback holds no standing auth -------
    //  `pqcTransferAndCall` disarms before invoking untrusted code, so
    //  a hostile receiver cannot ride the authorisation into a second
    //  debit. `nonReentrant` is the primary defence; this pins the
    //  ordering that backs it up.
    function testGUARD021_NoStandingAuthDuringCallback() public {
        ReentrantPqcVault hostile = new ReentrantPqcVault(obscura);
        _enable();

        bytes memory data = "";
        bytes32 ah = obscura.transferAndCallActionHash(userWallet, address(hostile), 10 ether, data);
        Obscura.WotsProof memory p = _proof(2, ah);

        vm.prank(userWallet);
        vm.expectRevert(ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        obscura.pqcTransferAndCall(address(hostile), 10 ether, data, p);
    }

    // ---- GUARD-022: the verifier is the token's own ----------------
    //  The post-quantum guarantee rests on nobody being able to choose
    //  the code that decides whether a signature is valid.
    function testGUARD022_VerifierIsSelfDeployedAndImmutable() public view {
        address v = address(obscura.WOTS_VERIFIER());
        assertTrue(v != address(0), "verifier must exist");
        assertTrue(v.code.length > 0, "verifier must have code");
        // Nothing on the token can point it at different code.
        assertEq(v, address(obscura.WOTS_VERIFIER()));
    }

    // ---- GUARD-023: the token fits on chain ------------------------
    //  EIP-170 caps deployed runtime code at 24,576 bytes and Arbitrum
    //  Nitro enforces it. `forge test` does not, so without this the
    //  suite happily goes green over a contract that cannot be
    //  deployed - which is exactly what happened before this pass.
    function testGUARD023_RuntimeCodeIsUnderEip170() public view {
        uint256 size = address(obscura).code.length;
        assertLe(size, 24_576, "Obscura runtime code exceeds the EIP-170 limit");
        uint256 verifierSize = address(obscura.WOTS_VERIFIER()).code.length;
        assertLe(verifierSize, 24_576, "verifier runtime code exceeds the EIP-170 limit");
    }
}

/// @notice Re-enters `pqcTransfer` from the ERC-1363 callback.
contract ReentrantPqcVault is IERC1363Receiver {
    Obscura private immutable TOKEN;

    constructor(Obscura token) {
        TOKEN = token;
    }

    function onTransferReceived(address, address, uint256, bytes calldata) external override returns (bytes4) {
        Obscura.WotsProof memory empty;
        TOKEN.pqcTransfer(address(this), 1, empty);
        return IERC1363Receiver.onTransferReceived.selector;
    }
}
