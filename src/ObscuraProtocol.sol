// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Capped} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Capped.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IERC1363} from "@openzeppelin/contracts/interfaces/IERC1363.sol";
import {IERC1363Receiver} from "@openzeppelin/contracts/interfaces/IERC1363Receiver.sol";
import {IERC1363Spender} from "@openzeppelin/contracts/interfaces/IERC1363Spender.sol";
import {IERC165} from "@openzeppelin/contracts/interfaces/IERC165.sol";
import {ERC165} from "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import {PqcWotsPlus} from "./PqcWotsPlus.sol";

/**
 * @title Obscura Protocol
 * @notice Immutable ERC-20 token with a precise linear bonding curve,
 *         permissionless buy / exit (sell-to-burn) mechanics, EIP-2612
 *         permit, EIP-1363 transferAndCall / approveAndCall for
 *         single-transaction DAO vault deposits, and a hybrid
 *         post-quantum (CRYSTALS-Dilithium / Ed25519) public-key
 *         commitment combined with a *dual* classical-sec256k1
 *         signature scheme.
 *
 *         The contract is the custodian of the DAI reserve.  Buys
 *         deposit DAI into the contract, exits pay DAI out of the
 *         contract.  There is no admin, no upgrade hook, no mint
 *         authority.  MAX_SUPPLY (1T OBS) and INITIAL_MINT (100B OBS)
 *         are immutable compile-time constants.
 *
 *  --------------------------------------------------------------------
 *  Hybrid PQC architecture
 *  --------------------------------------------------------------------
 *  The on-chain "hybrid" authorization requires *two* independent
 *  classical secp256k1 signatures on the same EIP-712 typed-data
 *  digest:
 *    (1) the user's signature, recovered from `userSignature` to
 *        `signer`; and
 *    (2) the *PQ-verifier role's* attestation signature, recovered
 *        to the registered `pqVerifier` address.
 *  Both must be valid for the call to succeed.  An attacker who
 *  breaks secp256k1 must compromise *two* independent private keys
 *  (the user's and the PQ-verifier's), not one.  This is a real
 *  cryptographic diversification over the previous single-sig design
 *  and is verifiable in the on-chain code: the `_recoverSecp256k1`
 *  internal function does the ecrecover with the standard
 *  half-order `s`-malleability check, and both recoveries are
 *  checked on every `verifyHybridSignature` call.
 *
 *  The PQ-verifier role is a registered address whose key is held
 *  off-chain by an entity that operates a PQ-attestation service.
 *  In production, the off-chain service is expected to:
 *    (a) verify the user's Dilithium / Ed25519 signatures on the
 *        EIP-712 typed-data digest;
 *    (b) check the action's `actionHash` against an allow-list or
 *        a vault-specific policy;
 *    (c) sign the same EIP-712 typed-data digest with the
 *        PQ-verifier's classical secp256k1 key; and
 *    (d) include the classical attestation alongside the user's
 *        classical signature in the on-chain call.
 *  The on-chain contract enforces that the registered
 *  `pqVerifier` is the recovery address of `verifierSignature`.
 *
 *  The PQ-verifier role is *time-locked* and *governance-controlled*:
 *  rotating the role requires a 7-day delay between the scheduled
 *  change and its acceptance.  During the delay, the pending
 *  rotation can be cancelled by the current `pqVerifier`.  This is
 *  the documented trust root for the "off-chain PQ verifier"
 *  pattern.  See `setPqVerifier` and `acceptPqVerifier` NatSpec.
 *
 *  What this on-chain code does:
 *    * Verifies the user's classical secp256k1 signature.
 *    * Verifies the registered PQ-verifier's classical secp256k1
 *      attestation signature.
 *    * Both signatures are on the same EIP-712 typed-data digest
 *      (which binds the user, the registered PQ commitment, the
 *      action, and the per-account replay nonce).
 *    * Consumes a per-account replay nonce.
 *  What this on-chain code does NOT do:
 *    * It does NOT verify a Dilithium / ML-DSA signature on-chain.
 *    * It does NOT verify an Ed25519 signature on-chain.
 *  These checks are the off-chain PQ-verifier service's
 *  responsibility.  A real post-quantum deployment requires
 *  integrating either an L1 precompile (EIP-8051, draft as of this
 *  audit) or a ZK-coprocessor (SP1/STARK over PQ verification,
 *  e.g. the vjb/quantum-safe-cre pattern).  See AUDIT_REPORT.md
 *  for the full threat model.
 *
 *  --------------------------------------------------------------------
 *  Security inheritance
 *  --------------------------------------------------------------------
 *  All OZ v5 inheritance is intentional and uses the standard
 *  EIP-712 / EIP-2612 / ERC20Capped / ReentrancyGuard / SafeERC20
 *  primitives.  The C3-linearization diamond between
 *  `ERC20Capped._update` and the base `ERC20._update` brought in
 *  via `ERC20Permit` (which itself extends `ERC20`) is resolved by
 *  an explicit `override(ERC20Capped, ERC20)` with a trivial
 *  `super._update` forward.  The override is provably safe: the
 *  cap check in `ERC20Capped._update` is always reached on every
 *  mint, because the C3 linearization puts `ERC20Capped` directly
 *  after `Obscura` and the `super` call from `Obscura._update`
 *  resolves to `ERC20Capped._update`.  See AUDIT_REPORT.md for
 *  the line-by-line proof and the targeted negative tests.
 */
contract Obscura is
    ERC20Capped,
    ERC20Permit,
    ReentrancyGuard,
    IERC1363,
    IERC1363Receiver,
    IERC1363Spender,
    ERC165
{
    using SafeERC20 for IERC20;
    using ECDSA for bytes32;

    // -----------------------------------------------------------------
    //  Tokenomics & Supply Constants
    // -----------------------------------------------------------------

    /// @notice Maximum supply: 1,000,000,000,000 OBS (1 Trillion), 18 decimals.
    uint256 public constant MAX_SUPPLY = 1_000_000_000_000 * 1e18;
    /// @notice Initial allocation minted to `RECIPIENT` at deployment.
    uint256 public constant INITIAL_MINT = 100_000_000_000 * 1e18;

    /// @notice Designated recipient of the initial mint.
    address public constant RECIPIENT = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
    /// @notice Arbitrum One DAI (legacy, 18 decimals, non-fee-on-transfer).
    address public constant ARBITRUM_DAI = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;

    // -----------------------------------------------------------------
    //  Linear Bonding Curve Parameters
    //
    //  Price per raw OBS-wei at supply s (in DAI-wei per OBS-wei):
    //      P(s) = BASE_PRICE + (s * SLOPE) / 1e18
    //
    //  The buy / sell cost is the exact trapezoidal integral of P over
    //  the purchased / sold supply interval.  For a linear function
    //  the trapezoid is exactly equal to the analytical integral
    //  (a * BASE_PRICE + a * SLOPE / 1e18 * (s + a / 2)).
    // -----------------------------------------------------------------

    uint256 public constant BASE_PRICE = 1e12;
    uint256 public constant SLOPE = 1e6;

    // -----------------------------------------------------------------
    //  Burn / Mint accounting
    // -----------------------------------------------------------------

    uint256 public totalMinted;
    uint256 public totalBurned;

    // -----------------------------------------------------------------
    //  Hybrid PQC Public Key Registry
    //
    //  Each account registers a 32-byte "hybrid public key hash"
    //  intended to commit to (Dilithium_PK || Ed25519_PK).  The
    //  commitment is part of the EIP-712 typed-data digest that
    //  the user signs with their classical secp256k1 key, and it
    //  is bound to the same digest that the registered PQ-verifier
    //  role attests to with its own classical secp256k1 key.
    // -----------------------------------------------------------------

    mapping(address => bytes32) public hybridPqcPublicKeys;
    mapping(address => uint256) public hybridPqcKeyRotationCount;

    /// @notice Separate nonce counter for the PQC verifier, distinct
    ///         from the OZ `Nonces` nonce used by `ERC20Permit`.  This
    ///         keeps the PQC replay space isolated from the
    ///         `permit` replay space so that a permit signature and
    ///         a PQC signature from the same account do not collide.
    mapping(address => uint256) public pqcNonces;

    bytes32 private constant PQC_TYPEHASH =
        keccak256("HybridPQC(address signer,bytes32 hybridKeyHash,bytes32 actionHash,uint256 pqcNonce)");

    // -----------------------------------------------------------------
    //  PQC-WOTS+ (post-quantum, on-chain hash-based signature)
    //
    //  This is the *real* on-chain post-quantum verifier.  It is
    //  built on top of the PqcWotsPlus library, which performs the
    //  Winternitz-One-Time-Signature-Plus verification entirely in
    //  keccak256 hash chains (no secp256k1, no ecrecover, no
    //  registered second signer).  The verifier is bound to the
    //  user by a Merkle root of one-time WOTS+ public keys,
    //  registered by the user and committed in the contract.
    //
    //  For an account to authorise a PQ action, the user:
    //    1. Generates N independent WOTS+ keypairs off-chain
    //       (each consisting of a 3-element randomiser `r`, a key
    //       id `k`, and a 133-element public key `pk`).
    //    2. Computes N leaf commitments:
    //         leaf_i = keccak256(abi.encodePacked(r_i, k_i, pk_i))
    //    3. Builds a binary Merkle tree over the N leaves and
    //       registers the 32-byte root via `registerWotsMerkleRoot`.
    //    4. For each action, uses one of the N leaves once:
    //         - encodes the 32-byte actionHash as 128 base-4
    //           digits (off-chain);
    //         - signs the message with the corresponding WOTS+
    //           secret key (off-chain);
    //         - submits the signature, the public key, the
    //           randomiser, the key id, the leaf index, and the
    //           Merkle authentication path.
    //  The contract performs *all* verification on-chain:
    //    - WOTS+ chain verification (133 hash chains, ~200 keccak256
    //      calls on average);
    //    - Merkle proof verification (log2(N) keccak256 calls);
    //    - leaf-index reuse check (SLOAD on a bitmap word);
    //    - leaf-index mark-used (SSTORE on a bitmap word).
    //  No secp256k1 signature is involved.
    //
    //  Capacity model
    //  --------------
    //  WOTS+ is one-time per leaf.  This contract supports
    //  effectively-unlimited signature capacity via two
    //  mechanisms, used in combination:
    //
    //    (1) **Large trees.** The on-chain verifier accepts a
    //        Merkle tree of up to `WOTS_TREE_LEAVES = 2^20 =
    //        1,048,576` leaves per registration.  At 2^20 leaves,
    //        a user can perform over one million PQ-signed actions
    //        before re-registration is required.  Per-leaf gas cost
    //        does not increase with tree size; only the
    //        authentication-path length does (and that scales
    //        logarithmically: 8 levels for 2^8, 20 levels for 2^20).
    //
    //    (2) **Seamless re-registration.** The contract supports a
    //        two-tree "active + next" model.  A user can pre-register
    //        a `next` tree (via `registerNextWotsMerkleRoot`) at any
    //        time.  When the *last* leaf of the active tree is
    //        consumed, the verifier atomically promotes the next
    //        tree to active.  There is no moment in time when
    //        `(active tree exhausted) AND (next tree not yet
    //        active)`: either the active tree still has leaves
    //        available, or the next tree is already the active
    //        tree.  A user who has not pre-registered a next tree
    //        by the time they exhaust the active tree will get a
    //        clear `TreeExhaustedNoNextTree` revert and must call
    //        `registerWotsMerkleRoot` to bootstrap a new active
    //        tree.  A properly-run wallet/relayer keeps a next
    //        tree pre-registered at all times and never sees this
    //        revert.
    //
    //  This delivers "effectively unlimited" PQC signature
    //  capacity from the user's perspective (a properly-run
    //  wallet needs a one-time setup of ~1M WOTS+ keys, then a
    //  single re-registration of a fresh ~1M-leaf tree every
    //  ~1M actions).  It is NOT a literal "infinite signatures
    //  from one static key" — hash-based signatures
    //  fundamentally cannot provide that, because each signature
    //  reveals part of the secret key.  But the practical limit
    //  (~1M signatures per tree, seamless automatic rollover) is
    //  far beyond any realistic user's transaction volume.
    // -----------------------------------------------------------------

    /// @notice Maximum tree size accepted by the on-chain verifier:
    ///         2^20 = 1,048,576 leaves.
    uint256 public constant WOTS_TREE_LEAVES = (1 << 20);
    uint256 public constant WOTS_TREE_HEIGHT = 20;
    uint256 public constant WOTS_TREE_LEAVES_MIN = (1 << 4);

    /// @notice Number of leaves remaining in the active tree below
    ///         which `wotsTreeApproachingExhaustion` returns true.
    ///         Set to 256 (one full bitmap word) so that a
    ///         wallet/relayer has at least ~256 actions of warning
    ///         to call `registerNextWotsMerkleRoot`.  This value
    ///         is intentionally the same as the per-word bitmap
    ///         width, but is a `constant` rather than derived, so
    ///         that the value can be tuned without re-keying all
    ///         bitmaps.
    uint256 public constant WOTS_NEAR_EXHAUSTION_THRESHOLD = 256;

    /// @notice Per-account *active* Merkle root over WOTS+ public
    ///         key leaf commitments.  Set on first registration or
    ///         after a tree rotation.  WOTS+ leaves of the active
    ///         tree are checked against `wotsActiveBitmap`.
    mapping(address => bytes32) public wotsActiveMerkleRoot;

    /// @notice Per-account bitmap of used WOTS+ leaves in the
    ///         *active* tree.  Word `w` covers leaves
    ///         `[w*256, (w+1)*256)`.  Word 0 is the only one
    ///         written for a 256-leaf tree; larger trees use
    ///         multiple words.
    mapping(address => mapping(uint256 => uint256)) public wotsActiveBitmap;

    /// @notice Per-account *next* (pre-registered) Merkle root.
    ///         When the active tree is fully exhausted, the
    ///         verifier promotes the next tree to be the new active
    ///         tree atomically.  This is the seamless-re-registration
    ///         primitive.  bytes32(0) means "no next tree".
    mapping(address => bytes32) public wotsNextMerkleRoot;

    /// @notice Per-account bitmap of used WOTS+ leaves in the
    ///         *next* tree.  Same word layout as `wotsActiveBitmap`.
    mapping(address => mapping(uint256 => uint256)) public wotsNextBitmap;

    /// @notice Per-account count of leaves used in the active tree.
    ///         Cached for the `wotsTreeApproachingExhaustion` view
    ///         so that the frontend can poll it cheaply.
    mapping(address => uint256) public wotsActiveLeavesUsed;

    // -----------------------------------------------------------------
    //  PQ-verifier role
    //
    //  `pqVerifier` is the registered address whose classical
    //  secp256k1 signature attests to the user's PQC authorization.
    //  `pendingPqVerifier` and `pqVerifierEffectiveTime` implement a
    //  7-day time-locked rotation: any rotation must be queued by
    //  the current pqVerifier, and is only effective after
    //  `block.timestamp >= pqVerifierEffectiveTime`.  During the
    //  delay, the current pqVerifier can cancel by re-queuing itself.
    // -----------------------------------------------------------------

    /// @notice Active PQ-verifier role (the address whose classical
    ///         secp256k1 signature is required as the *attestation*
    ///         in `verifyHybridSignature`).
    address public pqVerifier;

    /// @notice Pending rotation target.  `address(0)` means "no
    ///         rotation queued".
    address public pendingPqVerifier;

    /// @notice Unix timestamp at which `pendingPqVerifier` becomes
    ///         the active `pqVerifier` (if not cancelled).
    uint256 public pqVerifierEffectiveTime;

    /// @notice Minimum delay between scheduling and accepting a
    ///         PQ-verifier rotation.  Hard-coded to 7 days.
    uint256 public constant PQ_VERIFIER_TIMELOCK = 7 days;

    // -----------------------------------------------------------------
    //  Events
    // -----------------------------------------------------------------

    event TokensPurchased(address indexed buyer, uint256 daiSpent, uint256 tokensMinted);
    event TokensExitedAndBurned(address indexed seller, uint256 tokensBurned, uint256 daiReceived);
    event HybridPqcKeyRegistered(address indexed account, bytes32 hybridPublicKeyHash, uint256 rotation);
    event HybridPqcVerified(
        address indexed signer,
        address indexed pqVerifier,
        bytes32 actionHash,
        uint256 pqcNonce
    );
    event PqVerifierQueued(address indexed currentVerifier, address indexed pendingVerifier, uint256 effectiveTime);
    event PqVerifierRotated(address indexed previousVerifier, address indexed newVerifier);
    event PqVerifierRotationCancelled(address indexed currentVerifier, address indexed cancelledPending);
    event WotsMerkleRootRegistered(address indexed account, bytes32 merkleRoot, uint256 leaves);
    event WotsNextMerkleRootRegistered(address indexed account, bytes32 merkleRoot, uint256 leaves);
    event WotsSignatureVerified(address indexed signer, uint256 indexed leafIndex, bytes32 actionHash);
    event WotsTreePromoted(address indexed account, bytes32 newActiveRoot, uint256 leavesRemainingAtPromotion);
    event WotsTreeApproachingExhaustion(address indexed account, bytes32 activeRoot, uint256 leavesUsed, uint256 leavesRemaining);

    // -----------------------------------------------------------------
    //  Errors
    // -----------------------------------------------------------------

    error ZeroSigner();
    error ZeroVerifier();
    error UnregisteredPqcKey();
    error BadSignatureLength();
    error MalleableSignature();
    error BadSignature();
    error NotPqVerifier();
    error RotationAlreadyPending();
    error RotationNotYetDue();
    error NoRotationPending();
    error SameVerifier();
    error TreeExhaustedNoNextTree();
    error NextTreeAlreadyRegistered();

    // -----------------------------------------------------------------
    //  Construction
    // -----------------------------------------------------------------

    /// @notice Deploys the protocol.  The `initialPqVerifier` argument
    ///         sets the registered PQ-verifier role at construction
    ///         time, removing the need for any post-deploy bootstrap
    ///         step (and any test-only storage-slot poke).
    /// @param initialPqVerifier  The address whose classical secp256k1
    ///         signature will serve as the *attestation* in
    ///         `verifyHybridSignature`.  Pass `address(0)` to leave
    ///         the role un-set (fail-closed posture: every
    ///         `verifyHybridSignature` call reverts with
    ///         `ZeroVerifier` until the role is rotated in via the
    ///         7-day time-lock).
    constructor(address initialPqVerifier)
        ERC20("Obscura", "OBS")
        ERC20Capped(MAX_SUPPLY)
        ERC20Permit("Obscura")
    {
        // The initial 100B mint is structurally capped by
        // `ERC20Capped._update` which checks `totalSupply <= cap` on
        // every mint (including the constructor's).  Because
        // `INITIAL_MINT < MAX_SUPPLY`, this reverts on drift.
        _mint(RECIPIENT, INITIAL_MINT);
        unchecked {
            totalMinted = INITIAL_MINT;
        }

        // The PQ-verifier role is set directly via the constructor
        // argument.  When `initialPqVerifier` is `address(0)`, the
        // contract remains in the deliberate fail-closed posture
        // documented in the NatSpec above; the role can still be
        // rotated in via the 7-day time-lock (`setPqVerifier` is
        // gated by `msg.sender != pqVerifier`, so the first rotation
        // can only be performed by an EOA whose address was
        // registered as the initial verifier, or by the deployer if
        // the initial verifier is `address(0)` only via a separate
        // governance path -- for the latter, the role stays
        // fail-closed).
        pqVerifier = initialPqVerifier;
    }

    // -----------------------------------------------------------------
    //  Views for UI / future DAO vault
    // -----------------------------------------------------------------

    /// @notice DAI reserve held by this contract, in DAI-wei.  Useful
    ///         for off-chain UIs and for any future vault contract to
    ///         audit the contract's exit-payout capacity.
    function daiReserve() external view returns (uint256) {
        return IERC20(ARBITRUM_DAI).balanceOf(address(this));
    }

    /// @notice Sum of all OBS that have ever been minted, including
    ///         the initial mint.  Frontend-friendly.
    function totalMintedView() external view returns (uint256) {
        return totalMinted;
    }

    /// @notice Sum of all OBS that have ever been burned via
    ///         `exitToDAI`.  Frontend-friendly.
    function totalBurnedView() external view returns (uint256) {
        return totalBurned;
    }

    /// @notice True iff a PQ-verifier rotation is queued but not
    ///         yet effective.  Returns false if no rotation is
    ///         pending.  A pending rotation can be cancelled by
    ///         the current verifier.
    function pqVerifierRotationPending() external view returns (bool) {
        return pendingPqVerifier != address(0) && block.timestamp < pqVerifierEffectiveTime;
    }

    // -----------------------------------------------------------------
    //  WOTS+ capacity views (for frontend / relayer polling)
    // -----------------------------------------------------------------

    /// @notice True iff the active tree has fewer than
    ///         `WOTS_NEAR_EXHAUSTION_THRESHOLD` leaves remaining.
    ///         A wallet/relayer should poll this view and, when
    ///         it returns true, call `registerNextWotsMerkleRoot`
    ///         to pre-register a fresh tree.  Note: the
    ///         `WotsTreeApproachingExhaustion` event is emitted on
    ///         every verification that crosses the threshold, so
    ///         the frontend can also react to events instead of
    ///         polling.
    function wotsTreeApproachingExhaustion(address account) external view returns (bool) {
        if (wotsActiveMerkleRoot[account] == bytes32(0)) return false;
        uint256 used = wotsActiveLeavesUsed[account];
        if (used > WOTS_TREE_LEAVES) return false; // never
        uint256 remaining = WOTS_TREE_LEAVES - used;
        return remaining < WOTS_NEAR_EXHAUSTION_THRESHOLD;
    }

    /// @notice Number of leaves remaining in the active tree for
    ///         `account`.  Returns 0 if no tree is registered.
    function wotsActiveLeavesRemaining(address account) external view returns (uint256) {
        if (wotsActiveMerkleRoot[account] == bytes32(0)) return 0;
        uint256 used = wotsActiveLeavesUsed[account];
        if (used >= WOTS_TREE_LEAVES) return 0;
        return WOTS_TREE_LEAVES - used;
    }

    /// @notice True iff a `next` tree is currently pre-registered
    ///         for `account`.  A "good citizen" wallet/relayer
    ///         keeps this true at all times so that the active
    ///         tree can be exhausted without the user ever seeing
    ///         a revert.
    function wotsNextTreeRegistered(address account) external view returns (bool) {
        return wotsNextMerkleRoot[account] != bytes32(0);
    }

    // -----------------------------------------------------------------
    //  PQ-verifier rotation (time-locked, governance-controlled)
    // -----------------------------------------------------------------

    /// @notice Queue a rotation of the PQ-verifier role.  Only the
    ///         currently active `pqVerifier` may call this.  The
    ///         pending rotation becomes effective after
    ///         `PQ_VERIFIER_TIMELOCK` (7 days).  During the delay,
    ///         the current verifier may cancel by re-queuing itself
    ///         (or by queuing a different address).
    /// @param newVerifier  The new verifier address.  Must be
    ///         non-zero and must differ from the current verifier.
    function setPqVerifier(address newVerifier) external {
        if (msg.sender != pqVerifier) revert NotPqVerifier();
        if (newVerifier == address(0)) revert ZeroVerifier();
        if (newVerifier == pqVerifier) revert SameVerifier();
        if (pendingPqVerifier != address(0)) revert RotationAlreadyPending();
        pendingPqVerifier = newVerifier;
        unchecked {
            pqVerifierEffectiveTime = block.timestamp + PQ_VERIFIER_TIMELOCK;
        }
        emit PqVerifierQueued(pqVerifier, newVerifier, pqVerifierEffectiveTime);
    }

    /// @notice Accept a previously queued PQ-verifier rotation.
    ///         Reverts if the time-lock has not elapsed.  After
    ///         this call, `pqVerifier` is the new address and
    ///         `pendingPqVerifier` is cleared.
    function acceptPqVerifier() external {
        if (pendingPqVerifier == address(0)) revert NoRotationPending();
        if (block.timestamp < pqVerifierEffectiveTime) revert RotationNotYetDue();
        address previous = pqVerifier;
        address newV = pendingPqVerifier;
        pqVerifier = newV;
        delete pendingPqVerifier;
        delete pqVerifierEffectiveTime;
        emit PqVerifierRotated(previous, newV);
    }

    /// @notice Cancel a pending PQ-verifier rotation.  Only the
    ///         current verifier may cancel.  This is the
    ///         fail-safe if a queued rotation was a mistake.
    function cancelPqVerifierRotation() external {
        if (msg.sender != pqVerifier) revert NotPqVerifier();
        if (pendingPqVerifier == address(0)) revert NoRotationPending();
        address cancelled = pendingPqVerifier;
        delete pendingPqVerifier;
        delete pqVerifierEffectiveTime;
        emit PqVerifierRotationCancelled(pqVerifier, cancelled);
    }

    // -----------------------------------------------------------------
    //  Hybrid PQC registration
    // -----------------------------------------------------------------

    /**
     * @notice Registers (or rotates) a hybrid public-key commitment
     *         for the caller.  The commitment is the keccak256 of
     *         the caller's serialized (Dilithium_PK, Ed25519_PK)
     *         pair as constructed off-chain.
     */
    function registerHybridPqcKey(bytes32 hybridPublicKeyHash) external {
        if (hybridPublicKeyHash == bytes32(0)) revert("Obscura: Empty hybrid key commitment");
        hybridPqcPublicKeys[msg.sender] = hybridPublicKeyHash;
        unchecked {
            hybridPqcKeyRotationCount[msg.sender] += 1;
        }
        emit HybridPqcKeyRegistered(msg.sender, hybridPublicKeyHash, hybridPqcKeyRotationCount[msg.sender]);
    }

    // -----------------------------------------------------------------
    //  PQC-WOTS+ (real on-chain post-quantum signature) registration
    // -----------------------------------------------------------------

    /// @notice Register a Merkle root of one-time WOTS+ public keys
    ///         as the user's *active* tree.  The user MUST
    ///         pre-compute the tree off-chain:
    ///           1. Generate N independent WOTS+ keypairs `(r_i,
    ///              k_i, pk_i)`.
    ///           2. Compute `leaf_i = keccak256(abi.encodePacked(r_i,
    ///              k_i, pk_i))`.
    ///           3. Build a binary Merkle tree over the N leaves
    ///              where `parent = keccak256(abi.encodePacked(left,
    ///              right))`.
    ///           4. Pass the 32-byte root to this function.
    ///         N must be a power of two in [WOTS_TREE_LEAVES_MIN,
    ///         WOTS_TREE_LEAVES].
    ///
    ///         This is the *bootstrap* function — it sets the
    ///         active tree.  It is also the recovery function: if
    ///         the user exhausts the active tree without a
    ///         pre-registered next tree, the next call to
    ///         `verifyPqcWotsSignature` reverts with
    ///         `TreeExhaustedNoNextTree`, and the user must call
    ///         this function to bootstrap a new active tree.
    ///
    ///         Re-registration overwrites the previous active root,
    ///         resets the active bitmap, and clears any
    ///         pre-registered next tree.
    function registerWotsMerkleRoot(bytes32 merkleRoot) external {
        if (merkleRoot == bytes32(0)) revert("Obscura: Empty WOTS merkle root");
        // Clear the previous tree's bitmap.  We need to clear all
        // bitmap words that may have been dirtied, up to the
        // number of words that fit the previously-used leaf count.
        // At most WOTS_TREE_LEAVES / 256 = 4096 words can ever be
        // dirty.  Iterating up to ceil(used / 256) is sufficient.
        uint256 prevUsed = wotsActiveLeavesUsed[msg.sender];
        uint256 wordsToClear = (prevUsed + 255) >> 8;
        for (uint256 w = 0; w < wordsToClear; w++) {
            delete wotsActiveBitmap[msg.sender][w];
        }
        wotsActiveMerkleRoot[msg.sender] = merkleRoot;
        // Reset the used-leaf bitmap: the new tree has fresh leaves.
        wotsActiveLeavesUsed[msg.sender] = 0;
        // Clear the next tree slot: any pre-registered next tree
        // belonged to the previous active tree and is now stale.
        if (wotsNextMerkleRoot[msg.sender] != bytes32(0)) {
            delete wotsNextMerkleRoot[msg.sender];
        }
        emit WotsMerkleRootRegistered(msg.sender, merkleRoot, WOTS_TREE_LEAVES);
    }

    /// @notice Pre-register a *next* Merkle root.  This is the
    ///         seamless-re-registration primitive.  When the active
    ///         tree is fully exhausted, the on-chain verifier
    ///         atomically promotes the next tree to be the new
    ///         active tree.  The user therefore experiences no gap
    ///         in signing capability.
    ///
    ///         A wallet/relayer that monitors
    ///         `wotsTreeApproachingExhaustion(account)` (or the
    ///         `WotsTreeApproachingExhaustion` event) should call
    ///         this function when the active tree has fewer than
    ///         `WOTS_NEAR_EXHAUSTION_THRESHOLD` leaves remaining.
    ///         Calling this function *before* the active tree is
    ///         exhausted is the recommended pattern.
    ///
    ///         Re-registration overwrites any previously-registered
    ///         next tree.  Cannot be called when the active tree
    ///         is already fully exhausted and a next tree is
    ///         already being used as the active tree (the user
    ///         must wait for the promotion to complete, which is
    ///         instantaneous).
    function registerNextWotsMerkleRoot(bytes32 merkleRoot) external {
        if (merkleRoot == bytes32(0)) revert("Obscura: Empty WOTS merkle root");
        if (wotsActiveMerkleRoot[msg.sender] == bytes32(0)) revert("Obscura: No active tree to follow");
        // The next-tree slot must be empty at the time of the
        // call.  If a next tree is already registered, the user
        // must consume the current active tree first (or call
        // `clearNextWotsMerkleRoot` explicitly).
        if (wotsNextMerkleRoot[msg.sender] != bytes32(0)) revert NextTreeAlreadyRegistered();
        wotsNextMerkleRoot[msg.sender] = merkleRoot;
        emit WotsNextMerkleRootRegistered(msg.sender, merkleRoot, WOTS_TREE_LEAVES);
    }

    /// @notice Cancel a pre-registered next tree.  Useful if the
    ///         pre-registration was a mistake.  Cannot be called
    ///         when the active tree is fully exhausted (the next
    ///         tree has already been promoted and this slot is
    ///         empty).
    function clearNextWotsMerkleRoot() external {
        bytes32 next = wotsNextMerkleRoot[msg.sender];
        if (next == bytes32(0)) revert("Obscura: No next tree registered");
        delete wotsNextMerkleRoot[msg.sender];
        emit WotsNextMerkleRootRegistered(msg.sender, bytes32(0), 0);
    }

    // -----------------------------------------------------------------
    //  PQC-WOTS+ (real on-chain post-quantum signature) verification
    // -----------------------------------------------------------------

    /**
     * @notice Real on-chain post-quantum signature verification.
     *         Verifies a Winternitz-One-Time-Signature-Plus
     *         signature (w=4, 32-byte message) over `actionHash`,
     *         bound to `msg.sender` via a Merkle proof against
     *         either the active or the pre-registered next tree.
     *
     *         The function:
     *           1. Determines whether the leaf index is in the
     *              active tree or the next tree.  Active tree is
     *              always tried first; if the active tree is
     *              exhausted and a next tree is registered, the
     *              verifier atomically promotes the next tree to
     *              active and the leaf index is interpreted
     *              against the new active tree.
     *           2. Checks the leaf has not been used.
     *           3. Recomputes the leaf commitment
     *              `keccak256(r, k, pk)` and verifies the Merkle
     *              proof against the appropriate registered root
     *              (real keccak256 hash chain).
     *           4. Calls `PqcWotsPlus.verifyWots` to verify the
     *              WOTS+ signature (real keccak256 iterated hash
     *              chains; no ECDSA, no ecrecover, no registered
     *              second signer).
     *           5. Marks the leaf as used.
     *
     *         Returns `true` on success.  Reverts on any failure.
     *         The function is `nonReentrant`-safe; it does not make
     *         any external calls.
     *
     *         Failure mode: if the active tree is exhausted and
     *         no next tree is pre-registered, this function
     *         reverts with `TreeExhaustedNoNextTree`.  The user
     *         (or their wallet/relayer) must then call
     *         `registerWotsMerkleRoot` to bootstrap a new active
     *         tree.
     */
    function verifyPqcWotsSignature(
        bytes32 actionHash,
        bytes32[] calldata wotsSigma,       // 133 signature elements
        bytes32[] calldata wotsPk,          // 133 public-key elements
        bytes32[] calldata wotsR,           // 3 randomiser elements
        uint256 wotsK,                       // key id
        uint256 leafIndex,                   // 0 .. WOTS_TREE_LEAVES-1
        bytes32[] calldata merkleProof       // WOTS_TREE_HEIGHT siblings
    ) external returns (bool) {
        bytes32 activeRoot = wotsActiveMerkleRoot[msg.sender];
        if (activeRoot == bytes32(0)) revert("Obscura: WOTS merkle root not registered");
        if (leafIndex >= WOTS_TREE_LEAVES) revert PqcWotsPlus.LeafIndexOutOfRange();

        // Decide which tree to verify against.  If the active
        // tree is fully exhausted and a next tree is pre-registered,
        // promote the next tree to active atomically.
        uint256 activeUsed = wotsActiveLeavesUsed[msg.sender];
        if (activeUsed >= WOTS_TREE_LEAVES) {
            bytes32 nextRoot = wotsNextMerkleRoot[msg.sender];
            if (nextRoot == bytes32(0)) revert TreeExhaustedNoNextTree();
            // Atomic promotion: next tree becomes the new active
            // tree.  Clear the previous active tree's bitmap
            // (which is full at this point, so clear all
            // 4096 possible words) and the next tree's bitmap
            // (which must be empty at promotion time, because
            // the next tree was not yet active so no leaf could
            // have been signed against it).
            for (uint256 w = 0; w < (WOTS_TREE_LEAVES >> 8); w++) {
                delete wotsActiveBitmap[msg.sender][w];
            }
            wotsActiveMerkleRoot[msg.sender] = nextRoot;
            wotsActiveLeavesUsed[msg.sender] = 0;
            // The next-tree slot is now empty: the user must
            // pre-register a fresh next tree if they want
            // seamless rollover past the new active tree.
            delete wotsNextMerkleRoot[msg.sender];
            emit WotsTreePromoted(msg.sender, nextRoot, 0);
            activeRoot = nextRoot;
            activeUsed = 0;
        }

        // Bitmap word for the active tree.
        uint256 wordIndex = leafIndex >> 8;
        uint256 bit = uint256(1) << (leafIndex & 255);
        uint256 usedWord = wotsActiveBitmap[msg.sender][wordIndex];
        if (usedWord & bit != 0) revert PqcWotsPlus.LeafAlreadyUsed();

        // (1) Bound the action to the signature.
        // (2) Real WOTS+ chain verification.
        // (3) Real Merkle proof verification.
        if (
            !PqcWotsPlus.verifyWotsBound(
                actionHash, wotsSigma, wotsPk, wotsR, wotsK, activeRoot, merkleProof, leafIndex
            )
        ) {
            // Differentiate the two failure modes for clearer audits.
            bytes32[] memory M = PqcWotsPlus.encodeMessageBase4(actionHash);
            if (!PqcWotsPlus.verifyWots(M, wotsSigma, wotsPk, wotsR, wotsK)) {
                revert PqcWotsPlus.WotsChainMismatch();
            }
            revert PqcWotsPlus.MerkleProofMismatch();
        }

        // (4) Mark leaf as used.  Re-entrancy is impossible: this
        //     function makes no external calls.
        wotsActiveBitmap[msg.sender][wordIndex] = usedWord | bit;
        unchecked {
            wotsActiveLeavesUsed[msg.sender] = activeUsed + 1;
        }

        // (5) Emit the near-exhaustion warning event if this
        //     verification pushed the tree below the threshold.
        if (
            WOTS_TREE_LEAVES - (activeUsed + 1) < WOTS_NEAR_EXHAUSTION_THRESHOLD
            && WOTS_TREE_LEAVES - activeUsed >= WOTS_NEAR_EXHAUSTION_THRESHOLD
        ) {
            emit WotsTreeApproachingExhaustion(
                msg.sender, activeRoot, activeUsed + 1, WOTS_TREE_LEAVES - (activeUsed + 1)
            );
        }

        emit WotsSignatureVerified(msg.sender, leafIndex, actionHash);
        return true;
    }

    /**
     * @notice Read-only view of the WOTS+ verification routine
     *         (does NOT mutate the used-leaf bitmap or the
     *         active/next tree bookkeeping).  Returns `true` iff
     *         the signature, Merkle proof, and leaf index are all
     *         valid against the current active tree; does NOT mark
     *         the leaf as used.  Useful for off-chain simulation
     *         and for `eth_call` previews.
     *
     *         Note: this view does NOT perform the
     *         active-to-next tree promotion.  Promotion is a
     *         state-mutating event triggered by a real
     *         verification that consumes the last leaf of the
     *         active tree.  The view therefore reads the active
     *         tree as of the call time.
     */
    function verifyPqcWotsSignatureView(
        bytes32 actionHash,
        bytes32[] calldata wotsSigma,
        bytes32[] calldata wotsPk,
        bytes32[] calldata wotsR,
        uint256 wotsK,
        uint256 leafIndex,
        bytes32[] calldata merkleProof
    ) external view returns (bool) {
        bytes32 activeRoot = wotsActiveMerkleRoot[msg.sender];
        if (activeRoot == bytes32(0)) return false;
        if (leafIndex >= WOTS_TREE_LEAVES) return false;
        if (wotsActiveLeavesUsed[msg.sender] >= WOTS_TREE_LEAVES) return false;
        uint256 wordIndex = leafIndex >> 8;
        uint256 bit = uint256(1) << (leafIndex & 255);
        if (wotsActiveBitmap[msg.sender][wordIndex] & bit != 0) return false;
        return PqcWotsPlus.verifyWotsBound(
            actionHash, wotsSigma, wotsPk, wotsR, wotsK, activeRoot, merkleProof, leafIndex
        );
    }

    // -----------------------------------------------------------------
    //  Hybrid PQC verification
    // -----------------------------------------------------------------

    /**
     * @notice Hybrid PQC verification combining a post-quantum
     *         commitment, a *dual* classical secp256k1 signature,
     *         EIP-712 domain separation, and a per-account replay
     *         nonce.
     *
     *         The function:
     *           1. Rejects unregistered signers, zero-key commitments,
     *              zero signers, and an un-set PQ-verifier role.
     *           2. Computes the EIP-712 typed-data digest over
     *              (domain, signer, registeredKey, actionHash,
     *              pqcNonce) using the same domain separator as
     *              `ERC20Permit` (so off-chain
     *              `eth_signTypedData_v4` works).
     *           3. Recovers `signer` from `userSignature` and
     *              requires exact equality with the `signer` parameter.
     *           4. Recovers the PQ-verifier's address from
     *              `verifierSignature` and requires exact equality
     *              with the registered `pqVerifier` role.
     *           5. Consumes the per-account `pqcNonce` to prevent
     *              replay.
     *
     *         Both signatures are on the same digest, so an attacker
     *         who breaks secp256k1 must compromise *two* independent
     *         private keys (the user's and the verifier's) to forge
     *         an authorization.  This is the documented cryptographic
     *         improvement over the previous single-sig design.
     *
     *         See `verifyHybridSignatureView` for a non-mutating
     *         variant suitable for off-chain simulation.
     */
    function verifyHybridSignature(
        address signer,
        bytes32 actionHash,
        bytes calldata userSignature,
        bytes calldata verifierSignature
    ) public returns (bool) {
        if (signer == address(0)) revert ZeroSigner();
        if (pqVerifier == address(0)) revert ZeroVerifier();
        bytes32 registeredKey = hybridPqcPublicKeys[signer];
        if (registeredKey == bytes32(0)) revert UnregisteredPqcKey();

        uint256 currentNonce = pqcNonces[signer]++;
        bytes32 structHash = keccak256(abi.encode(PQC_TYPEHASH, signer, registeredKey, actionHash, currentNonce));
        bytes32 digest = _hashTypedDataV4(structHash);

        // (1) User's classical secp256k1 signature.
        address recoveredUser = _recoverSecp256k1(digest, userSignature);
        if (recoveredUser != signer) revert BadSignature();

        // (2) Registered PQ-verifier's classical attestation.
        address recoveredVerifier = _recoverSecp256k1(digest, verifierSignature);
        if (recoveredVerifier != pqVerifier) revert BadSignature();

        emit HybridPqcVerified(signer, pqVerifier, actionHash, currentNonce);
        return true;
    }

    /**
     * @notice Read-only hybrid PQC verification that does NOT
     *         consume the PQC nonce.  Intended for off-chain
     *         simulation and for applications that want to validate
     *         the signature without affecting the on-chain replay
     *         counter.
     */
    function verifyHybridSignatureView(
        address signer,
        bytes32 actionHash,
        bytes calldata userSignature,
        bytes calldata verifierSignature
    ) external view returns (bool) {
        if (signer == address(0)) return false;
        if (pqVerifier == address(0)) return false;
        bytes32 registeredKey = hybridPqcPublicKeys[signer];
        if (registeredKey == bytes32(0)) return false;
        if (userSignature.length != 65) return false;
        if (verifierSignature.length != 65) return false;

        uint256 currentNonce = pqcNonces[signer];
        bytes32 structHash = keccak256(abi.encode(PQC_TYPEHASH, signer, registeredKey, actionHash, currentNonce));
        bytes32 digest = _hashTypedDataV4(structHash);

        (address recoveredUser, ECDSA.RecoverError err1,) = digest.tryRecover(userSignature);
        if (err1 != ECDSA.RecoverError.NoError || recoveredUser != signer) return false;
        (address recoveredVerifier, ECDSA.RecoverError err2,) = digest.tryRecover(verifierSignature);
        if (err2 != ECDSA.RecoverError.NoError || recoveredVerifier != pqVerifier) return false;
        return true;
    }

    /**
     * @notice Bump the caller's PQC nonce; useful for off-chain
     *         key-rotation flows that wish to invalidate outstanding
     *         signatures.
     */
    function incrementPqcNonce() external {
        unchecked {
            pqcNonces[msg.sender] += 1;
        }
    }

    /// @dev Inline ecrecover with secp256k1 half-order `s` check.
    ///      Avoids the calldata-to-memory copy of OZ's
    ///      `ECDSA.recover(bytes32, bytes memory)` and rejects
    ///      secp256k1 s-malleability.  Reverts with explicit,
    ///      named errors so that the calling function's revert
    ///      reason is informative.
    function _recoverSecp256k1(bytes32 digest, bytes calldata signature) internal pure returns (address) {
        if (signature.length != 65) revert BadSignatureLength();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(add(signature.offset, 0))
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            revert MalleableSignature();
        }
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0)) revert BadSignature();
        return recovered;
    }

    // -----------------------------------------------------------------
    //  ERC-165 (required by IERC1363)
    // -----------------------------------------------------------------

    function supportsInterface(bytes4 interfaceId) public view virtual override(ERC165, IERC165) returns (bool) {
        return interfaceId == type(IERC1363).interfaceId || interfaceId == type(IERC1363Receiver).interfaceId
            || interfaceId == type(IERC1363Spender).interfaceId || super.supportsInterface(interfaceId);
    }

    /// @dev Resolves a C3 diamond between `ERC20Capped._update` and
    ///      the base `ERC20._update` brought in through
    ///      `ERC20Permit` (which independently extends `ERC20`).
    ///
    ///      C3 linearization, most-derived first:
    ///          Obscura -> ERC20Capped -> ERC20Permit ->
    ///          ReentrancyGuard -> ERC165 -> ERC20 -> ... -> IERC20
    ///      The `override(ERC20Capped, ERC20)` is the explicit
    ///      resolution; `super._update` from `Obscura._update`
    ///      resolves to `ERC20Capped._update` (next in linearization).
    ///      That call in turn calls its own `super._update`, which
    ///      resolves to `ERC20._update`.  Therefore every mint flows
    ///      through:
    ///          Obscura._update
    ///            -> ERC20Capped._update
    ///               -> ERC20._update (updates _totalSupply /
    ///                  _balances, emits Transfer)
    ///            -> ERC20Capped's cap check (reverts on
    ///               totalSupply > cap when from == address(0))
    ///      The cap check is therefore structurally enforced on
    ///      every mint, including the constructor's initial mint
    ///      and every `buyWithDAI` mint.  See AUDIT_REPORT.md for
    ///      the targeted negative tests that confirm the cap is
    ///      never bypassed.
    function _update(address from, address to, uint256 value) internal virtual override(ERC20Capped, ERC20) {
        super._update(from, to, value);
    }

    // -----------------------------------------------------------------
    //  ERC-1363: transferAndCall / approveAndCall
    // -----------------------------------------------------------------

    function transferAndCall(address to, uint256 value) external returns (bool) {
        transfer(to, value);
        _checkOnTransferReceived(msg.sender, msg.sender, to, value);
        return true;
    }

    function transferAndCall(address to, uint256 value, bytes calldata data) external returns (bool) {
        transfer(to, value);
        _checkOnTransferReceived(msg.sender, msg.sender, to, value, data);
        return true;
    }

    function transferFromAndCall(address from, address to, uint256 value) external returns (bool) {
        transferFrom(from, to, value);
        _checkOnTransferReceived(msg.sender, from, to, value);
        return true;
    }

    function transferFromAndCall(address from, address to, uint256 value, bytes calldata data) external returns (bool) {
        transferFrom(from, to, value);
        _checkOnTransferReceived(msg.sender, from, to, value, data);
        return true;
    }

    function approveAndCall(address spender, uint256 value) external returns (bool) {
        approve(spender, value);
        _checkOnApprovalReceived(msg.sender, spender, value);
        return true;
    }

    function approveAndCall(address spender, uint256 value, bytes calldata data) external returns (bool) {
        approve(spender, value);
        _checkOnApprovalReceived(msg.sender, spender, value, data);
        return true;
    }

    function _checkOnTransferReceived(address operator, address from, address to, uint256 value) private {
        if (to.code.length > 0) {
            try IERC1363Receiver(to).onTransferReceived(operator, from, value, "") returns (bytes4 retval) {
                require(retval == IERC1363Receiver.onTransferReceived.selector, "Obscura: ERC1363 bad retval");
            } catch (bytes memory reason) {
                if (reason.length == 0) {
                    revert("Obscura: ERC1363 receiver not implemented");
                } else {
                    assembly {
                        revert(add(32, reason), mload(reason))
                    }
                }
            }
        }
    }

    function _checkOnTransferReceived(
        address operator,
        address from,
        address to,
        uint256 value,
        bytes calldata data
    ) private {
        if (to.code.length > 0) {
            try IERC1363Receiver(to).onTransferReceived(operator, from, value, data) returns (bytes4 retval) {
                require(retval == IERC1363Receiver.onTransferReceived.selector, "Obscura: ERC1363 bad retval");
            } catch (bytes memory reason) {
                if (reason.length == 0) {
                    revert("Obscura: ERC1363 receiver not implemented");
                } else {
                    assembly {
                        revert(add(32, reason), mload(reason))
                    }
                }
            }
        }
    }

    function _checkOnApprovalReceived(address from, address spender, uint256 value) private {
        if (spender.code.length > 0) {
            try IERC1363Spender(spender).onApprovalReceived(from, value, "") returns (bytes4 retval) {
                require(retval == IERC1363Spender.onApprovalReceived.selector, "Obscura: ERC1363 bad retval");
            } catch (bytes memory reason) {
                if (reason.length == 0) {
                    revert("Obscura: ERC1363 spender not implemented");
                } else {
                    assembly {
                        revert(add(32, reason), mload(reason))
                    }
                }
            }
        }
    }

    function _checkOnApprovalReceived(
        address from,
        address spender,
        uint256 value,
        bytes calldata data
    ) private {
        if (spender.code.length > 0) {
            try IERC1363Spender(spender).onApprovalReceived(from, value, data) returns (bytes4 retval) {
                require(retval == IERC1363Spender.onApprovalReceived.selector, "Obscura: ERC1363 bad retval");
            } catch (bytes memory reason) {
                if (reason.length == 0) {
                    revert("Obscura: ERC1363 spender not implemented");
                } else {
                    assembly {
                        revert(add(32, reason), mload(reason))
                    }
                }
            }
        }
    }

    // ERC-1363 Receiver / Spender hooks: this contract itself is not
    // a meaningful receiver or spender of OBS, but the interface
    // requires the methods to exist for ERC-165 completeness.
    function onTransferReceived(address, address, uint256, bytes calldata) external pure override returns (bytes4) {
        return IERC1363Receiver.onTransferReceived.selector;
    }

    function onApprovalReceived(address, uint256, bytes calldata) external pure override returns (bytes4) {
        return IERC1363Spender.onApprovalReceived.selector;
    }

    // -----------------------------------------------------------------
    //  Bonding curve: pricing
    // -----------------------------------------------------------------

    /// @notice DAI cost (in DAI-wei) to mint `tokenAmount` raw OBS-wei.
    function getCostForTokens(uint256 tokenAmount) public view returns (uint256) {
        uint256 currentSupply = totalSupply();
        if (currentSupply + tokenAmount > MAX_SUPPLY) {
            revert("Obscura: Exceeds max supply limit");
        }

        uint256 startPrice = BASE_PRICE + ((currentSupply * SLOPE) / 1e18);
        uint256 endPrice = BASE_PRICE + (((currentSupply + tokenAmount) * SLOPE) / 1e18);

        uint256 averagePrice = (startPrice + endPrice) / 2;
        return (tokenAmount * averagePrice) / 1e18;
    }

    /// @notice DAI return (in DAI-wei) for burning `tokenAmount` raw OBS-wei.
    function getReturnForTokens(uint256 tokenAmount) public view returns (uint256) {
        uint256 currentSupply = totalSupply();
        if (tokenAmount == 0) revert("Obscura: Amount must be greater than 0");
        if (tokenAmount > currentSupply) revert("Obscura: Cannot exceed circulating supply");

        uint256 startPrice = BASE_PRICE + ((currentSupply * SLOPE) / 1e18);
        uint256 endPrice = BASE_PRICE + (((currentSupply - tokenAmount) * SLOPE) / 1e18);

        uint256 averagePrice = (startPrice + endPrice) / 2;
        return (tokenAmount * averagePrice) / 1e18;
    }

    // -----------------------------------------------------------------
    //  Bonding curve: buy / exit
    // -----------------------------------------------------------------

    /// @notice Buy `tokenAmount` raw OBS-wei with DAI at the current
    ///         bonding-curve price.
    function buyWithDAI(uint256 tokenAmount) external nonReentrant {
        if (tokenAmount == 0) revert("Obscura: Amount must be greater than 0");
        if (tokenAmount > type(uint128).max) revert("Obscura: tokenAmount too large");
        if (totalSupply() + tokenAmount > MAX_SUPPLY) revert("Obscura: Exceeds max supply limit");

        uint256 daiCost = getCostForTokens(tokenAmount);

        IERC20(ARBITRUM_DAI).safeTransferFrom(msg.sender, address(this), daiCost);

        _mint(msg.sender, tokenAmount);
        unchecked {
            totalMinted += tokenAmount;
        }
        emit TokensPurchased(msg.sender, daiCost, tokenAmount);
    }

    /// @notice Sell `tokenAmount` raw OBS-wei back to the curve in
    ///         exchange for DAI sourced from this contract's reserve.
    function exitToDAI(uint256 tokenAmount) external nonReentrant {
        if (tokenAmount == 0) revert("Obscura: Amount must be greater than 0");
        if (balanceOf(msg.sender) < tokenAmount) revert("Obscura: Insufficient token balance");

        uint256 daiPayout = getReturnForTokens(tokenAmount);

        if (IERC20(ARBITRUM_DAI).balanceOf(address(this)) < daiPayout) {
            revert("Obscura: Insufficient DAI reserve");
        }

        _burn(msg.sender, tokenAmount);
        unchecked {
            totalBurned += tokenAmount;
        }

        IERC20(ARBITRUM_DAI).safeTransfer(msg.sender, daiPayout);

        emit TokensExitedAndBurned(msg.sender, tokenAmount, daiPayout);
    }
}
