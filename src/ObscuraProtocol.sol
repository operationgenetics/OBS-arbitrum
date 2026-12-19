// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Burnable} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import {ERC20Capped} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Capped.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {ERC20Votes} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Votes.sol";
import {Nonces} from "@openzeppelin/contracts/utils/Nonces.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {IERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Permit.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IERC1363} from "@openzeppelin/contracts/interfaces/IERC1363.sol";
import {IERC1363Receiver} from "@openzeppelin/contracts/interfaces/IERC1363Receiver.sol";
import {IERC1363Spender} from "@openzeppelin/contracts/interfaces/IERC1363Spender.sol";
import {IERC165} from "@openzeppelin/contracts/interfaces/IERC165.sol";
import {IVotes} from "@openzeppelin/contracts/governance/utils/IVotes.sol";
import {ERC165} from "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import {PqcWotsPlus} from "./PqcWotsPlus.sol";
import {PqcWotsVerifier} from "./PqcWotsVerifier.sol";

/**
 * @title  Obscura Protocol (OBS) — Arbitrum One
 * @notice Immutable, admin-less ERC-20 with:
 *
 *         * OpenZeppelin v5 `ERC20` / `ERC20Capped` / `ERC20Burnable` /
 *           `ERC20Permit` (EIP-2612) / `ERC20Votes` (ERC-5805 + ERC-6372)
 *           — the complete token surface a future DAO vault needs:
 *           `transfer`, `transferFrom`, `approve`, `allowance`,
 *           `permit`, `burn`, `burnFrom`, `delegate`, `getPastVotes`,
 *           and EIP-1363 `transferAndCall` / `approveAndCall` for
 *           single-transaction vault deposits.
 *         * A precise linear bonding curve denominated in Arbitrum One
 *           DAI, with explicit slippage bounds on both legs.
 *         * A **real, native, on-chain post-quantum signature scheme**
 *           (WOTS+ over keccak256, Merkle-anchored) that can be turned
 *           into a *mandatory* authorisation for every debit from an
 *           account — the `PQC guard`.
 *         * A hybrid (dual classical secp256k1) attestation path for
 *           integrations that prefer an off-chain PQ oracle.
 *
 *         MAX_SUPPLY (1 T OBS), INITIAL_MINT (100 B OBS) and RECIPIENT
 *         are immutable compile-time constants. There is no owner, no
 *         admin, no mint authority, no upgrade hook, no pause.
 *
 *  ====================================================================
 *  1.  Post-quantum security model  (WHAT IS ACTUALLY ON CHAIN)
 *  ====================================================================
 *
 *  Two independent mechanisms are implemented. They are deliberately
 *  described separately because they have *very* different trust
 *  assumptions.
 *
 *  ---- 1a. PQC-WOTS+  (native, on-chain, no trusted third party) ----
 *
 *  `PqcWotsPlus` verifies a Winternitz One-Time Signature Plus
 *  (w = 4, 32-byte message, l = 133 chains) entirely inside the EVM
 *  using keccak256 hash chains, plus a Merkle inclusion proof against
 *  a root the account registered itself. Nothing in this path touches
 *  secp256k1, `ecrecover`, or any registered third-party signer. Its
 *  security rests only on the collision / preimage resistance of
 *  keccak256, which Grover's algorithm reduces to ~2^128 work — i.e.
 *  it is post-quantum secure at the 128-bit level.
 *
 *  `enablePqcGuard()` makes that signature **mandatory**: once the
 *  guard is on, `_update` rejects *every* debit from the account
 *  (transfer, transferFrom, ERC-1363 transferAndCall, burn, and the
 *  bonding-curve exit) unless a WOTS+ signature over the exact
 *  (action, sender, recipient, amount, nonce) tuple was verified in
 *  the same call. Stealing the account's secp256k1 key — including
 *  by a cryptographically-relevant quantum computer — is then not
 *  sufficient to move the tokens. Disabling the guard, rotating the
 *  Merkle root, and managing the pre-registered `next` tree are
 *  themselves PQC-authorised while the guard is on, so there is no
 *  classical-only escape hatch.
 *
 *  WARNING: the guard is irreversible without the WOTS+ secret keys.
 *  An account that enables it and then loses its WOTS+ key material
 *  can never move its tokens again. See `enablePqcGuard`.
 *
 *  ---- 1b. Hybrid dual-secp256k1 attestation (trusted role) ---------
 *
 *  `verifyHybridSignature` requires *two* independent secp256k1
 *  signatures over the same EIP-712 digest: the user's, and the
 *  registered `pqVerifier` role's attestation. The role is expected
 *  to check a Dilithium/ML-DSA + Ed25519 signature off chain before
 *  attesting. This is NOT post-quantum on its own — it is a
 *  key-diversification measure and an integration hook, and it is
 *  documented as such. Integrators who need real on-chain PQ
 *  security must use 1a, not 1b.
 *
 *  ====================================================================
 *  2.  Reserve / solvency disclosure  (READ BEFORE INTEGRATING)
 *  ====================================================================
 *
 *  The 100 B INITIAL_MINT is created at construction with **zero DAI
 *  backing**. The bonding curve prices exits against `totalSupply()`,
 *  so the notional DAI claim of the full supply
 *  (`curveLiabilities()`) exceeds the actual reserve (`daiReserve()`)
 *  by the whole un-backed allocation. `exitToDAI` is therefore
 *  first-come-first-served against the reserve and reverts with
 *  `InsufficientReserve` once the reserve is drained. This is an
 *  intentional tokenomic choice of the deployer, not a bug, but it
 *  is a material risk to buyers and is surfaced on chain via
 *  `reserveBackingRatioBps()` so any UI or vault can display it.
 */
contract Obscura is
    ERC20Capped,
    ERC20Burnable,
    ERC20Permit,
    ERC20Votes,
    ReentrancyGuard,
    ERC165,
    IERC1363,
    IERC1363Receiver,
    IERC1363Spender
{
    using SafeERC20 for IERC20;
    using ECDSA for bytes32;

    // =================================================================
    //  Tokenomics & supply constants
    // =================================================================

    /// @notice Maximum supply: 1,000,000,000,000 OBS (1 trillion), 18 decimals.
    uint256 public constant MAX_SUPPLY = 1_000_000_000_000 * 1e18;

    /// @notice Initial allocation minted to `RECIPIENT` at deployment:
    ///         100,000,000,000 OBS (100 billion).
    uint256 public constant INITIAL_MINT = 100_000_000_000 * 1e18;

    /// @notice Designated recipient of the initial mint.
    address public constant RECIPIENT = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;

    /// @notice Arbitrum One DAI (18 decimals, no fee-on-transfer, no rebase).
    address public constant ARBITRUM_DAI = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;

    // =================================================================
    //  Linear bonding curve
    //
    //  Price of one *whole* OBS at supply s (s in OBS-wei), in DAI-wei:
    //      P(s) = BASE_PRICE + (s * SLOPE) / 1e18
    //
    //  Cost of minting `a` OBS-wei from supply `s` is the exact integral
    //  of P over [s, s + a]; because P is affine the trapezoid
    //  ((P(s) + P(s+a)) / 2) * a is exactly that integral. The same
    //  expression over [s - a, s] is the exit return, so the two legs
    //  integrate the identical interval and there is no spread beyond
    //  rounding.
    //
    //  Rounding is deliberately asymmetric: buys round **up**, payouts
    //  round **down**. See `_integralUp`. A round trip therefore loses at
    //  most 1 DAI-wei (1e-18 DAI) rather than being exactly neutral,
    //  which is the safe direction for the reserve.
    //
    //  With BASE_PRICE = 1e12 and SLOPE = 1e6 the price of 1 whole OBS
    //  runs from 0.000001 DAI at zero supply, through 0.1 DAI at the
    //  100 B initial supply, to 1.0 DAI at the 1 T cap.
    // =================================================================

    uint256 public constant BASE_PRICE = 1e12;
    uint256 public constant SLOPE = 1e6;
    /// @notice IPFS URI for token image metadata.
    ///         Set at construction as a constant (in creation bytecode only,
    ///         does not increase runtime code size under EIP-170).
    string public constant URI = "ipfs://bafybeiecpsmhrbrw75xd2did3fhwp4ybgetah7lu3v3wy6vgrogarbq2lq";

    /// @dev `2 * 1e18 * 1e18`: the trapezoid's halving, the price scale and
    ///      the OBS-wei scale, applied as one division so the integral
    ///      rounds exactly once and never at an intermediate step.
    uint256 private constant INTEGRAL_DENOMINATOR = 2 * 1e18 * 1e18;

    // =================================================================
    //  Supply / burn ("exit") accounting — UI counters
    //
    //  `totalMinted` and `totalBurned` are maintained inside `_update`,
    //  so they are correct for *every* mint and burn path that exists
    //  now or could be added later (curve buys, curve exits,
    //  `ERC20Burnable.burn`, `burnFrom`), and can never double-count
    //  or drift from `totalSupply()`. The invariant
    //      totalMinted - totalBurned == totalSupply()
    //  holds unconditionally.
    // =================================================================

    /// @notice Every OBS-wei ever minted, including the initial mint.
    uint256 public totalMinted;

    /// @notice Every OBS-wei ever burned, by any path.
    uint256 public totalBurned;

    /// @notice OBS-wei burned specifically through the bonding-curve
    ///         exit (`exitToDAI` / `pqcExitToDAI`). Always <= totalBurned.
    uint256 public totalExited;

    /// @notice Number of successful bonding-curve exit calls.
    uint256 public exitCount;

    /// @notice Cumulative DAI-wei paid out through the exit path.
    uint256 public totalDaiPaidOut;

    /// @notice Cumulative DAI-wei taken in through the buy path.
    uint256 public totalDaiCollected;

    /// @notice Per-account exit totals, for account-level UI panels.
    mapping(address => uint256) public exitedOf;
    mapping(address => uint256) public exitCountOf;

    // =================================================================
    //  PQC-WOTS+ registry (the real on-chain post-quantum path)
    // =================================================================

    /**
     * @notice The stateless WOTS+ / Merkle verifier this token uses.
     *
     *         Deployed by this contract's own constructor, never supplied
     *         by the deployer and never replaceable, so the verifier's code
     *         is pinned by `Obscura`'s creation code. It exists as a
     *         separate runtime only because the two together exceed the
     *         EIP-170 24,576-byte limit; the split is a bytecode-layout
     *         decision, not a trust boundary. Exposed publicly so a DAO
     *         vault can verify against exactly the same code path.
     */
    PqcWotsVerifier public immutable WOTS_VERIFIER;

    /// @notice Smallest tree an account may register: 2^4 = 16 leaves.
    uint8 public constant WOTS_MIN_TREE_HEIGHT = 4;

    /// @notice Largest tree the verifier accepts: 2^20 = 1,048,576 leaves.
    uint8 public constant WOTS_MAX_TREE_HEIGHT = 20;

    /// @notice Legacy alias for the maximum tree height / leaf count.
    uint256 public constant WOTS_TREE_HEIGHT = 20;
    uint256 public constant WOTS_TREE_LEAVES = (1 << 20);
    uint256 public constant WOTS_TREE_LEAVES_MIN = (1 << 4);

    /// @notice Remaining-leaf count below which
    ///         `wotsTreeApproachingExhaustion` flips to true and the
    ///         `WotsTreeApproachingExhaustion` event fires once. For
    ///         trees smaller than 4x this value the threshold is
    ///         scaled down to one quarter of the tree so that small
    ///         trees do not signal exhaustion from their first use.
    uint256 public constant WOTS_NEAR_EXHAUSTION_THRESHOLD = 256;

    /**
     * @dev  Active WOTS+ tree for an account.
     *
     *       `epoch` is the key innovation over a naive design: used-leaf
     *       bitmaps are stored under (account, epoch, word), so
     *       registering a new root or promoting the pre-registered
     *       `next` tree is a single increment. The previous design
     *       cleared up to 4,096 storage words in a loop, which for a
     *       2^20 tree exceeded any realistic gas budget and would have
     *       permanently bricked the PQC path for a heavy user.
     */
    struct WotsTree {
        bytes32 root;
        uint8 height;
        uint32 epoch;
        uint256 leavesUsed;
        bool exhaustionWarned;
    }

    mapping(address => WotsTree) private _activeTree;

    /// @dev account => epoch => word index => 256-bit used-leaf bitmap.
    mapping(address => mapping(uint256 => mapping(uint256 => uint256))) private _wotsBitmap;

    /// @dev Pre-registered "next" tree, promoted atomically when the
    ///      active tree's last leaf is consumed.
    mapping(address => bytes32) public wotsNextMerkleRoot;
    mapping(address => uint8) public wotsNextTreeHeight;

    /// @notice Monotonic per-account counter mixed into every PQC
    ///         action hash. Leaf-reuse already prevents replay; the
    ///         nonce additionally guarantees that two structurally
    ///         identical actions never share a digest.
    mapping(address => uint256) public wotsNonces;

    /// @notice When true, every debit from the account requires a
    ///         WOTS+ authorisation verified in the same call.
    mapping(address => bool) public pqcGuardEnabled;

    /**
     * @dev One-shot authorisation slot, written immediately before the
     *      guarded `_transfer` / `_burn` and consumed by `_update`.
     *      It never survives a transaction: `_update` clears it on
     *      consumption and every entry point clears it again on the
     *      way out, so a partially-executed call cannot leave a
     *      standing authorisation behind.
     */
    struct PqcAuth {
        bool armed;
        address from;
        address to;
        uint256 value;
    }

    PqcAuth private _pqcAuth;

    // ---- PQC action domain tags -------------------------------------
    bytes32 public constant PQC_ACTION_TRANSFER = keccak256("OBS_PQC_TRANSFER_V1");
    bytes32 public constant PQC_ACTION_EXIT = keccak256("OBS_PQC_EXIT_V1");
    bytes32 public constant PQC_ACTION_APPROVE = keccak256("OBS_PQC_APPROVE_V1");
    bytes32 public constant PQC_ACTION_DISABLE_GUARD = keccak256("OBS_PQC_DISABLE_GUARD_V1");
    bytes32 public constant PQC_ACTION_ROTATE_TREE = keccak256("OBS_PQC_ROTATE_TREE_V1");
    bytes32 public constant PQC_ACTION_REGISTER_NEXT = keccak256("OBS_PQC_REGISTER_NEXT_V1");
    bytes32 public constant PQC_ACTION_CLEAR_NEXT = keccak256("OBS_PQC_CLEAR_NEXT_V1");
    bytes32 public constant PQC_ACTION_BURN = keccak256("OBS_PQC_BURN_V1");
    bytes32 public constant PQC_ACTION_TRANSFER_AND_CALL = keccak256("OBS_PQC_TRANSFER_AND_CALL_V1");

    /**
     * @notice A complete WOTS+ authorisation. Passed as a calldata
     *         struct so that the guarded entry points stay within the
     *         EVM's stack limits and so that integrators have one
     *         stable ABI type to build against.
     * @param sigma       133 signature chain elements.
     * @param pk          133 public-key chain elements.
     * @param r           3 chaining bitmasks.
     * @param k           WOTS+ key id, bound into the leaf commitment.
     * @param leafIndex   Index of the one-time key inside the tree.
     * @param merkleProof Sibling path, bottom-up. Its length MUST equal
     *                    the registered tree height.
     */
    struct WotsProof {
        bytes32[] sigma;
        bytes32[] pk;
        bytes32[] r;
        uint256 k;
        uint256 leafIndex;
        bytes32[] merkleProof;
    }

    // =================================================================
    //  Hybrid (dual secp256k1) attestation registry
    // =================================================================

    mapping(address => bytes32) public hybridPqcPublicKeys;
    mapping(address => uint256) public hybridPqcKeyRotationCount;

    /// @notice Replay counter for `verifyHybridSignature`, deliberately
    ///         separate from the `Nonces` counter used by `permit` and
    ///         `delegateBySig` so the two replay spaces cannot collide.
    mapping(address => uint256) public pqcNonces;

    bytes32 private constant PQC_TYPEHASH =
        keccak256("HybridPQC(address signer,bytes32 hybridKeyHash,bytes32 actionHash,uint256 pqcNonce)");

    /// @notice Address whose secp256k1 attestation `verifyHybridSignature`
    ///         requires alongside the user's own signature.
    address public pqVerifier;

    /// @notice Queued rotation target; `address(0)` means none queued.
    address public pendingPqVerifier;

    /// @notice Timestamp at which `pendingPqVerifier` may be accepted.
    uint256 public pqVerifierEffectiveTime;

    /// @notice Mandatory delay between queuing and accepting a rotation.
    uint256 public constant PQ_VERIFIER_TIMELOCK = 7 days;

    // =================================================================
    //  Events
    // =================================================================

    event TokensPurchased(address indexed buyer, uint256 daiSpent, uint256 tokensMinted);
    event TokensExitedAndBurned(address indexed seller, uint256 tokensBurned, uint256 daiReceived);

    event HybridPqcKeyRegistered(address indexed account, bytes32 hybridPublicKeyHash, uint256 rotation);
    event HybridPqcVerified(address indexed signer, address indexed pqVerifier, bytes32 actionHash, uint256 pqcNonce);
    event PqVerifierQueued(address indexed currentVerifier, address indexed pendingVerifier, uint256 effectiveTime);
    event PqVerifierRotated(address indexed previousVerifier, address indexed newVerifier);
    event PqVerifierRotationCancelled(address indexed currentVerifier, address indexed cancelledPending);

    event WotsMerkleRootRegistered(address indexed account, bytes32 merkleRoot, uint256 leaves);
    event WotsNextMerkleRootRegistered(address indexed account, bytes32 merkleRoot, uint256 leaves);
    event WotsNextMerkleRootCleared(address indexed account, bytes32 clearedRoot);
    event WotsSignatureVerified(address indexed signer, uint256 indexed leafIndex, bytes32 actionHash);
    event WotsTreePromoted(address indexed account, bytes32 newActiveRoot, uint256 leaves);
    event WotsTreeApproachingExhaustion(
        address indexed account, bytes32 activeRoot, uint256 leavesUsed, uint256 leavesRemaining
    );
    event PqcGuardEnabled(address indexed account, bytes32 activeRoot);
    event PqcGuardDisabled(address indexed account);

    // =================================================================
    //  Errors
    // =================================================================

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
    error NoNextTreeRegistered();
    error NoActiveTree();
    error EmptyMerkleRoot();
    error EmptyKeyCommitment();
    error BadTreeHeight();
    error BadMerkleProofLength();
    error PqcGuardActive();
    error PqcGuardNotEnabled();
    error PqcGuardAlreadyEnabled();

    error ZeroAmount();
    error AmountTooLarge();
    error ExceedsMaxSupply();
    error ExceedsCirculatingSupply();
    error InsufficientBalance();
    error InsufficientReserve();
    error SlippageExceeded(uint256 expected, uint256 bound);
    error BadErc1363Return();
    error Erc1363ReceiverNotImplemented();
    error Erc1363SpenderNotImplemented();

    // =================================================================
    //  Construction
    // =================================================================

    /**
     * @param initialPqVerifier Address registered as the hybrid
     *        attestation role. Pass `address(0)` for the fail-closed
     *        posture: `verifyHybridSignature` then reverts with
     *        `ZeroVerifier` on every call and the role can never be
     *        set (rotation is gated on the current role holder), which
     *        is the correct choice for a deployment that relies solely
     *        on the native PQC-WOTS+ path.
     */
    constructor(address initialPqVerifier) ERC20("Obscura", "OBS") ERC20Capped(MAX_SUPPLY) ERC20Permit("Obscura") {
        // Created here, not passed in: nobody — deployer included — gets
        // to choose the code that decides whether a post-quantum
        // signature is valid.
        WOTS_VERIFIER = new PqcWotsVerifier();

        // `_update` records `totalMinted`; the cap is enforced by both
        // `ERC20Capped._update` and `ERC20Votes._update`.
        _mint(RECIPIENT, INITIAL_MINT);
        pqVerifier = initialPqVerifier;
    }

    // =================================================================
    //  ERC-6372 clock — timestamp based
    //
    //  Arbitrum One's `block.number` reports an *estimate* of the L1
    //  block height and advances irregularly with respect to L2 time,
    //  which makes it unsuitable as a governance clock. OZ's guidance
    //  for L2s is to switch the `Votes` clock to timestamps; doing so
    //  here means any future DAO built on `getPastVotes` measures
    //  voting periods in real seconds.
    // =================================================================

    function clock() public view override returns (uint48) {
        return uint48(block.timestamp);
    }

    // solhint-disable-next-line func-name-mixedcase
    function CLOCK_MODE() public pure override returns (string memory) {
        return "mode=timestamp";
    }

    // =================================================================
    //  OZ override resolution
    // =================================================================

    /**
     * @dev C3 linearisation, most-derived first:
     *        Obscura -> ERC20Votes -> ERC20Permit -> ERC20Burnable
     *                -> ERC20Capped -> ERC20 -> ...
     *      so `super._update` here reaches `ERC20Votes._update`, which
     *      calls through to `ERC20Capped._update`, which calls
     *      `ERC20._update`. Both supply ceilings (the 1 T cap and the
     *      uint208 checkpoint ceiling) and the voting-unit transfer
     *      therefore execute on every single balance change, including
     *      the constructor mint.
     */
    function _update(address from, address to, uint256 value) internal override(ERC20Capped, ERC20Votes, ERC20) {
        // ---- PQC guard: every debit from a guarded account must be
        //      backed by a WOTS+ authorisation armed in this same call.
        if (from != address(0) && pqcGuardEnabled[from]) {
            PqcAuth memory auth = _pqcAuth;
            if (!auth.armed || auth.from != from || auth.to != to || auth.value != value) {
                revert PqcGuardActive();
            }
            delete _pqcAuth;
        }

        super._update(from, to, value);

        if (from == address(0)) {
            unchecked {
                totalMinted += value;
            }
        }
        if (to == address(0)) {
            unchecked {
                totalBurned += value;
            }
        }
    }

    function _maxSupply() internal pure override returns (uint256) {
        return MAX_SUPPLY;
    }

    function nonces(address owner) public view override(ERC20Permit, Nonces) returns (uint256) {
        return super.nonces(owner);
    }

    // =================================================================
    //  Views for UI / future DAO vault
    // =================================================================

    /// @notice DAI-wei held by this contract and available to pay exits.
    function daiReserve() public view returns (uint256) {
        return IERC20(ARBITRUM_DAI).balanceOf(address(this));
    }

    /// @notice Total OBS-wei ever minted. Frontend alias for `totalMinted`.
    function totalMintedView() external view returns (uint256) {
        return totalMinted;
    }

    /// @notice Total OBS-wei ever burned. Frontend alias for `totalBurned`.
    function totalBurnedView() external view returns (uint256) {
        return totalBurned;
    }

    /// @notice OBS-wei still mintable before the 1 T cap is reached.
    function remainingMintable() public view returns (uint256) {
        uint256 s = totalSupply();
        return s >= MAX_SUPPLY ? 0 : MAX_SUPPLY - s;
    }

    /// @notice Burned supply as a fraction of everything ever minted,
    ///         in basis points (10000 = 100%). Zero before the first burn.
    function burnedRatioBps() public view returns (uint256) {
        uint256 minted = totalMinted;
        if (minted == 0) return 0;
        return (totalBurned * 10_000) / minted;
    }

    /**
     * @notice One call that returns everything an exit / burn counter
     *         UI needs. Reading it costs a single `eth_call`.
     * @return burned            OBS-wei burned by any path.
     * @return exitedViaCurve    OBS-wei burned specifically via the exit path.
     * @return exits             Number of successful exit calls.
     * @return daiPaidOut        DAI-wei paid out to exiting holders.
     * @return circulating       Current `totalSupply()`.
     * @return minted            OBS-wei ever minted.
     * @return burnedBps         `burnedRatioBps()`.
     * @return reserve           Current DAI reserve.
     */
    function exitStats()
        external
        view
        returns (
            uint256 burned,
            uint256 exitedViaCurve,
            uint256 exits,
            uint256 daiPaidOut,
            uint256 circulating,
            uint256 minted,
            uint256 burnedBps,
            uint256 reserve
        )
    {
        return (
            totalBurned,
            totalExited,
            exitCount,
            totalDaiPaidOut,
            totalSupply(),
            totalMinted,
            burnedRatioBps(),
            daiReserve()
        );
    }

    /**
     * @notice Notional DAI-wei the curve would owe if the entire
     *         circulating supply exited at once — the integral of the
     *         price curve from 0 to `totalSupply()`.
     */
    function curveLiabilities() public view returns (uint256) {
        uint256 s = totalSupply();
        if (s == 0) return 0;
        // The same integral the curve itself charges, taken over [0, s].
        // This used to re-implement the trapezoid inline, and carried the
        // same truncate-the-mean-first error `_integral` did - which
        // understated liabilities and so overstated
        // `reserveBackingRatioBps()`, the one number that discloses the
        // un-backed initial mint.
        return _integral(0, s, s);
    }

    /**
     * @notice Reserve coverage of `curveLiabilities()` in basis points.
     *         Values far below 10000 are expected and are a direct
     *         consequence of the un-backed 100 B initial mint; see the
     *         solvency disclosure in the contract NatSpec. Returns
     *         `type(uint256).max` when there are no liabilities.
     */
    function reserveBackingRatioBps() external view returns (uint256) {
        uint256 liabilities = curveLiabilities();
        if (liabilities == 0) return type(uint256).max;
        return (daiReserve() * 10_000) / liabilities;
    }

    /// @notice True while a PQ-verifier rotation is queued but not yet due.
    function pqVerifierRotationPending() external view returns (bool) {
        return pendingPqVerifier != address(0) && block.timestamp < pqVerifierEffectiveTime;
    }

    // =================================================================
    //  WOTS+ capacity views
    // =================================================================

    function wotsActiveMerkleRoot(address account) public view returns (bytes32) {
        return _activeTree[account].root;
    }

    function wotsActiveTreeHeight(address account) public view returns (uint8) {
        return _activeTree[account].height;
    }

    /// @notice Number of leaves in the account's active tree (2^height),
    ///         or 0 if no tree is registered.
    function wotsActiveTreeLeaves(address account) public view returns (uint256) {
        WotsTree storage t = _activeTree[account];
        if (t.root == bytes32(0)) return 0;
        return uint256(1) << t.height;
    }

    function wotsActiveEpoch(address account) external view returns (uint32) {
        return _activeTree[account].epoch;
    }

    function wotsActiveLeavesUsed(address account) public view returns (uint256) {
        return _activeTree[account].leavesUsed;
    }

    /// @notice Used-leaf bitmap word `word` of the account's *current*
    ///         tree epoch. Retained for parity with the previous ABI.
    function wotsActiveBitmap(address account, uint256 word) external view returns (uint256) {
        return _wotsBitmap[account][_activeTree[account].epoch][word];
    }

    function wotsLeafUsed(address account, uint256 leafIndex) external view returns (bool) {
        uint256 epoch = _activeTree[account].epoch;
        return _wotsBitmap[account][epoch][leafIndex >> 8] & (uint256(1) << (leafIndex & 255)) != 0;
    }

    function wotsActiveLeavesRemaining(address account) public view returns (uint256) {
        uint256 leaves = wotsActiveTreeLeaves(account);
        if (leaves == 0) return 0;
        uint256 used = _activeTree[account].leavesUsed;
        return used >= leaves ? 0 : leaves - used;
    }

    /// @dev Warning threshold, clamped so that small trees do not warn
    ///      from their very first signature.
    function _exhaustionThreshold(uint256 leaves) private pure returns (uint256) {
        uint256 quarter = leaves >> 2;
        return quarter < WOTS_NEAR_EXHAUSTION_THRESHOLD ? quarter : WOTS_NEAR_EXHAUSTION_THRESHOLD;
    }

    /// @notice True once the active tree drops below its warning
    ///         threshold. Wallets should call
    ///         `registerNextWotsMerkleRoot` when this turns true.
    function wotsTreeApproachingExhaustion(address account) external view returns (bool) {
        uint256 leaves = wotsActiveTreeLeaves(account);
        if (leaves == 0) return false;
        return wotsActiveLeavesRemaining(account) < _exhaustionThreshold(leaves);
    }

    function wotsNextTreeRegistered(address account) external view returns (bool) {
        return wotsNextMerkleRoot[account] != bytes32(0);
    }

    // =================================================================
    //  WOTS+ tree registration
    // =================================================================

    /**
     * @notice Register the caller's *active* Merkle root of one-time
     *         WOTS+ public keys.
     *
     *         Off-chain preparation, per leaf `i`:
     *           1. Generate an independent WOTS+ keypair `(r_i, k_i, pk_i)`
     *              where `r_i` is 3 bitmasks, `k_i` a uint256 key id and
     *              `pk_i` 133 chain endpoints.
     *           2. `leaf_i = keccak256(abi.encodePacked(r_i, k_i, pk_i))`.
     *           3. Build a binary Merkle tree with
     *              `parent = keccak256(abi.encodePacked(left, right))`
     *              over exactly `2**height` leaves.
     *
     * @param merkleRoot Root of that tree.
     * @param height     Tree height, in [4, 20] — i.e. 16 to 1,048,576
     *                   one-time signatures. The height is stored and
     *                   every later proof must be exactly this long,
     *                   which pins each leaf to a single position and
     *                   removes any ambiguity about the tree's shape.
     *
     *         Registering rotates the epoch, so the previous tree's
     *         used-leaf bitmap is discarded in O(1) and every leaf of
     *         the new tree starts unused. Any pre-registered `next`
     *         tree belonged to the old chain of trees and is cleared.
     *
     *         While the caller's PQC guard is enabled this function
     *         reverts: use `pqcRotateWotsMerkleRoot`, which requires a
     *         signature from the tree being replaced. Otherwise a
     *         stolen secp256k1 key could simply install a fresh tree
     *         and walk straight past the guard.
     */
    function registerWotsMerkleRoot(bytes32 merkleRoot, uint8 height) public {
        if (pqcGuardEnabled[msg.sender]) revert PqcGuardActive();
        _setActiveTree(msg.sender, merkleRoot, height);
    }

    /**
     * @notice Rotate the active tree while the PQC guard is on.
     *         Authorised by a WOTS+ signature from the *outgoing*
     *         tree, so possession of the current post-quantum secret
     *         is required to install a successor.
     */
    function pqcRotateWotsMerkleRoot(bytes32 merkleRoot, uint8 height, WotsProof calldata proof) external {
        if (!pqcGuardEnabled[msg.sender]) revert PqcGuardNotEnabled();
        bytes32 actionHash = rotateTreeActionHash(msg.sender, merkleRoot, height);
        _consumeWotsProof(msg.sender, actionHash, proof);
        _setActiveTree(msg.sender, merkleRoot, height);
    }

    function _setActiveTree(address account, bytes32 merkleRoot, uint8 height) private {
        if (merkleRoot == bytes32(0)) revert EmptyMerkleRoot();
        if (height < WOTS_MIN_TREE_HEIGHT || height > WOTS_MAX_TREE_HEIGHT) revert BadTreeHeight();

        WotsTree storage t = _activeTree[account];
        // O(1) invalidation of the outgoing tree's used-leaf bitmap.
        uint32 nextEpoch = t.epoch + 1;
        t.root = merkleRoot;
        t.height = height;
        t.epoch = nextEpoch;
        t.leavesUsed = 0;
        t.exhaustionWarned = false;

        if (wotsNextMerkleRoot[account] != bytes32(0)) {
            delete wotsNextMerkleRoot[account];
            delete wotsNextTreeHeight[account];
        }

        emit WotsMerkleRootRegistered(account, merkleRoot, uint256(1) << height);
    }

    /**
     * @notice Pre-register the tree that will replace the active one
     *         the instant its last leaf is consumed. Promotion happens
     *         inside the verification that spends that last leaf, so a
     *         wallet that always keeps a `next` tree registered never
     *         experiences a gap in signing capability.
     *
     *         Only one `next` tree may be queued at a time; call
     *         `clearNextWotsMerkleRoot` to replace a queued one.
     */
    function registerNextWotsMerkleRoot(bytes32 merkleRoot, uint8 height) public {
        if (pqcGuardEnabled[msg.sender]) revert PqcGuardActive();
        _setNextTree(msg.sender, merkleRoot, height);
    }

    /// @notice PQC-authorised variant of `registerNextWotsMerkleRoot`.
    function pqcRegisterNextWotsMerkleRoot(bytes32 merkleRoot, uint8 height, WotsProof calldata proof) external {
        if (!pqcGuardEnabled[msg.sender]) revert PqcGuardNotEnabled();
        bytes32 actionHash = registerNextActionHash(msg.sender, merkleRoot, height);
        _consumeWotsProof(msg.sender, actionHash, proof);
        _setNextTree(msg.sender, merkleRoot, height);
    }

    function _setNextTree(address account, bytes32 merkleRoot, uint8 height) private {
        if (merkleRoot == bytes32(0)) revert EmptyMerkleRoot();
        if (height < WOTS_MIN_TREE_HEIGHT || height > WOTS_MAX_TREE_HEIGHT) revert BadTreeHeight();
        if (_activeTree[account].root == bytes32(0)) revert NoActiveTree();
        if (wotsNextMerkleRoot[account] != bytes32(0)) revert NextTreeAlreadyRegistered();

        wotsNextMerkleRoot[account] = merkleRoot;
        wotsNextTreeHeight[account] = height;
        emit WotsNextMerkleRootRegistered(account, merkleRoot, uint256(1) << height);
    }

    /// @notice Withdraw a queued `next` tree.
    function clearNextWotsMerkleRoot() public {
        if (pqcGuardEnabled[msg.sender]) revert PqcGuardActive();
        _clearNextTree(msg.sender);
    }

    /// @notice PQC-authorised variant of `clearNextWotsMerkleRoot`.
    function pqcClearNextWotsMerkleRoot(WotsProof calldata proof) external {
        if (!pqcGuardEnabled[msg.sender]) revert PqcGuardNotEnabled();
        bytes32 actionHash = clearNextActionHash(msg.sender);
        _consumeWotsProof(msg.sender, actionHash, proof);
        _clearNextTree(msg.sender);
    }

    function _clearNextTree(address account) private {
        bytes32 next = wotsNextMerkleRoot[account];
        if (next == bytes32(0)) revert NoNextTreeRegistered();
        delete wotsNextMerkleRoot[account];
        delete wotsNextTreeHeight[account];
        emit WotsNextMerkleRootCleared(account, next);
    }

    // =================================================================
    //  WOTS+ verification core
    // =================================================================

    /**
     * @dev The single place where a WOTS+ authorisation is checked and
     *      consumed. Ordering is deliberate: cheap structural checks,
     *      then the used-leaf test, then the ~400-keccak256 signature
     *      and Merkle verification, then the state write. No external
     *      call is made anywhere in this path, so it cannot re-enter.
     */
    /**
     * @dev Single implementation of "is this WOTS+ authorisation valid
     *      for `actionHash` under `root`", shared by the mutating and
     *      the simulation paths.
     *
     *      Keeping it in one place matters for more than tidiness: an
     *      earlier revision verified and then, on failure, re-ran the
     *      verifier to classify the error, which inlined the 133-chain
     *      check twice over. Bytecode size is the binding constraint on
     *      this contract — see `WOTS_VERIFIER` — so the classification
     *      now comes back as a status code from a single pass.
     *
     *      `actionHash` is re-encoded to base-4 on chain, so the caller
     *      cannot substitute a message for the one they signed.
     */
    function _checkWots(bytes32 actionHash, WotsProof calldata proof, bytes32 root, bool doRevert)
        private
        view
        returns (bool)
    {
        // STATICCALL into the immutable verifier: no storage, no state
        // change, no re-entrancy surface. Malformed input (`BadWotsLength`,
        // `BadWotsDigit`) reverts inside the verifier and bubbles up here
        // with its selector intact.
        uint8 code = WOTS_VERIFIER.check(
            actionHash, proof.sigma, proof.pk, proof.r, proof.k, root, proof.merkleProof, proof.leafIndex
        );
        if (code == 0) return true;
        if (doRevert) {
            if (code == 1) revert PqcWotsPlus.WotsChainMismatch();
            revert PqcWotsPlus.MerkleProofMismatch();
        }
        return false;
    }

    function _consumeWotsProof(address account, bytes32 actionHash, WotsProof calldata proof) private {
        WotsTree storage t = _activeTree[account];
        bytes32 root = t.root;
        if (root == bytes32(0)) revert NoActiveTree();

        uint256 height = t.height;
        uint256 leaves = uint256(1) << height;
        uint256 used = t.leavesUsed;
        uint32 epoch = t.epoch;

        // Atomic promotion of the pre-registered next tree.
        if (used >= leaves) {
            bytes32 nextRoot = wotsNextMerkleRoot[account];
            if (nextRoot == bytes32(0)) revert TreeExhaustedNoNextTree();
            uint8 nextHeight = wotsNextTreeHeight[account];

            epoch += 1;
            root = nextRoot;
            height = nextHeight;
            leaves = uint256(1) << nextHeight;
            used = 0;

            t.root = nextRoot;
            t.height = nextHeight;
            t.epoch = epoch;
            t.leavesUsed = 0;
            t.exhaustionWarned = false;
            delete wotsNextMerkleRoot[account];
            delete wotsNextTreeHeight[account];

            emit WotsTreePromoted(account, nextRoot, leaves);
        }

        if (proof.leafIndex >= leaves) revert PqcWotsPlus.LeafIndexOutOfRange();
        if (proof.merkleProof.length != height) revert BadMerkleProofLength();

        uint256 word = proof.leafIndex >> 8;
        uint256 bit = uint256(1) << (proof.leafIndex & 255);
        uint256 bitmapWord = _wotsBitmap[account][epoch][word];
        if (bitmapWord & bit != 0) revert PqcWotsPlus.LeafAlreadyUsed();

        _checkWots(actionHash, proof, root, true);

        _wotsBitmap[account][epoch][word] = bitmapWord | bit;
        uint256 newUsed;
        unchecked {
            newUsed = used + 1;
            wotsNonces[account] += 1;
        }
        t.leavesUsed = newUsed;

        uint256 remaining = leaves - newUsed;
        if (!t.exhaustionWarned && remaining < _exhaustionThreshold(leaves)) {
            t.exhaustionWarned = true;
            emit WotsTreeApproachingExhaustion(account, root, newUsed, remaining);
        }

        emit WotsSignatureVerified(account, proof.leafIndex, actionHash);
    }

    /**
     * @notice Verify and consume a WOTS+ authorisation over an
     *         arbitrary `actionHash` for `msg.sender`. Exposed so that
     *         an external contract — a DAO vault, a treasury module —
     *         can require the same post-quantum authorisation this
     *         token uses, without re-implementing the verifier.
     *
     *         Reverts on any failure; returns `true` on success.
     */

    function verifyPqcWotsSignature(bytes32 actionHash, WotsProof calldata proof) external returns (bool) {
        _consumeWotsProof(msg.sender, actionHash, proof);
        return true;
    }

    /**
     * @notice Non-mutating simulation of `verifyPqcWotsSignature`
     *         against the caller's *current* active tree. Does not
     *         perform next-tree promotion and does not consume the
     *         leaf. Returns false instead of reverting.
     */

    function verifyPqcWotsSignatureView(bytes32 actionHash, WotsProof calldata proof) external view returns (bool) {
        WotsTree storage t = _activeTree[msg.sender];
        bytes32 root = t.root;
        if (root == bytes32(0)) return false;
        uint256 leaves = uint256(1) << t.height;
        if (t.leavesUsed >= leaves) return false;
        if (proof.leafIndex >= leaves) return false;
        if (proof.merkleProof.length != t.height) return false;
        if (_wotsBitmap[msg.sender][t.epoch][proof.leafIndex >> 8] & (uint256(1) << (proof.leafIndex & 255)) != 0) {
            return false;
        }
        return _checkWots(actionHash, proof, root, false);
    }

    // =================================================================
    //  PQC action hashes — exactly what the wallet must sign
    // =================================================================
    //
    //  Every digest binds the chain id and this contract's address (so
    //  a signature cannot be replayed on another chain or another
    //  deployment), the acting account (so a signature observed in the
    //  mempool cannot be reused by anyone else), the full action
    //  parameters, and the account's `wotsNonces` counter.
    // =================================================================

    function transferActionHash(address from, address to, uint256 value) public view returns (bytes32) {
        return
            keccak256(abi.encode(PQC_ACTION_TRANSFER, block.chainid, address(this), from, to, value, wotsNonces[from]));
    }

    function exitActionHash(address from, uint256 tokenAmount, uint256 minDaiOut) public view returns (bytes32) {
        return keccak256(
            abi.encode(PQC_ACTION_EXIT, block.chainid, address(this), from, tokenAmount, minDaiOut, wotsNonces[from])
        );
    }

    function approveActionHash(address owner, address spender, uint256 value) public view returns (bytes32) {
        return keccak256(
            abi.encode(PQC_ACTION_APPROVE, block.chainid, address(this), owner, spender, value, wotsNonces[owner])
        );
    }

    function disableGuardActionHash(address account) public view returns (bytes32) {
        return
            keccak256(abi.encode(PQC_ACTION_DISABLE_GUARD, block.chainid, address(this), account, wotsNonces[account]));
    }

    function rotateTreeActionHash(address account, bytes32 newRoot, uint8 height) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                PQC_ACTION_ROTATE_TREE, block.chainid, address(this), account, newRoot, height, wotsNonces[account]
            )
        );
    }

    function registerNextActionHash(address account, bytes32 newRoot, uint8 height) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                PQC_ACTION_REGISTER_NEXT, block.chainid, address(this), account, newRoot, height, wotsNonces[account]
            )
        );
    }

    /// @notice Digest for `pqcBurn`. Distinct from `exitActionHash`, so an
    ///         authorisation to burn cannot be replayed as an authorisation
    ///         to drain the DAI reserve.
    function burnActionHash(address from, uint256 value) public view returns (bytes32) {
        return keccak256(abi.encode(PQC_ACTION_BURN, block.chainid, address(this), from, value, wotsNonces[from]));
    }

    /// @notice Digest for `pqcTransferAndCall`. `data` is committed to by
    ///         hash: a vault reads that payload to decide who gets credited,
    ///         so leaving it unsigned would let anyone who sees the
    ///         authorisation in the mempool redirect the deposit while
    ///         keeping `to` and `value` intact.
    function transferAndCallActionHash(address from, address to, uint256 value, bytes calldata data)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                PQC_ACTION_TRANSFER_AND_CALL,
                block.chainid,
                address(this),
                from,
                to,
                value,
                keccak256(data),
                wotsNonces[from]
            )
        );
    }

    function clearNextActionHash(address account) public view returns (bytes32) {
        return keccak256(abi.encode(PQC_ACTION_CLEAR_NEXT, block.chainid, address(this), account, wotsNonces[account]));
    }

    // =================================================================
    //  PQC guard
    // =================================================================

    /**
     * @notice Make a WOTS+ signature mandatory for every debit from
     *         `msg.sender`: transfers, `transferFrom` spends of the
     *         caller's balance, ERC-1363 calls, burns, and curve exits.
     *
     *         Requires an active tree with at least one unused leaf,
     *         because disabling the guard is itself PQC-authorised.
     *
     *         IRREVERSIBLE WITHOUT THE WOTS+ SECRET KEYS. If the
     *         account exhausts its tree with no `next` tree queued and
     *         cannot produce a signature from the active tree, its
     *         balance is permanently immobile. Wallets integrating
     *         this feature must keep a `next` tree registered at all
     *         times and must back up the WOTS+ seed with the same care
     *         as the account's private key.
     */
    function enablePqcGuard() external {
        if (pqcGuardEnabled[msg.sender]) revert PqcGuardAlreadyEnabled();
        WotsTree storage t = _activeTree[msg.sender];
        if (t.root == bytes32(0)) revert NoActiveTree();
        if (t.leavesUsed >= (uint256(1) << t.height) && wotsNextMerkleRoot[msg.sender] == bytes32(0)) {
            revert TreeExhaustedNoNextTree();
        }
        pqcGuardEnabled[msg.sender] = true;
        emit PqcGuardEnabled(msg.sender, t.root);
    }

    /// @notice Turn the guard off. Requires a WOTS+ signature, so a
    ///         compromised secp256k1 key cannot lift the protection.
    function disablePqcGuard(WotsProof calldata proof) external {
        if (!pqcGuardEnabled[msg.sender]) revert PqcGuardNotEnabled();
        bytes32 actionHash = disableGuardActionHash(msg.sender);
        _consumeWotsProof(msg.sender, actionHash, proof);
        pqcGuardEnabled[msg.sender] = false;
        emit PqcGuardDisabled(msg.sender);
    }

    function _armPqcAuth(address from, address to, uint256 value) private {
        _pqcAuth = PqcAuth({armed: true, from: from, to: to, value: value});
    }

    function _disarmPqcAuth() private {
        if (_pqcAuth.armed) delete _pqcAuth;
    }

    /**
     * @notice Post-quantum authorised transfer. The only way to move
     *         tokens out of a guarded account.
     */
    function pqcTransfer(address to, uint256 value, WotsProof calldata proof) external nonReentrant returns (bool) {
        bytes32 actionHash = transferActionHash(msg.sender, to, value);
        _consumeWotsProof(msg.sender, actionHash, proof);
        _armPqcAuth(msg.sender, to, value);
        _transfer(msg.sender, to, value);
        _disarmPqcAuth();
        return true;
    }

    /**
     * @notice Post-quantum authorised allowance update. Approvals do
     *         not move tokens — the guard already blocks the resulting
     *         `transferFrom` — but a guarded account will usually want
     *         its allowances under the same key, so the entry point is
     *         provided for completeness.
     */
    function pqcApprove(address spender, uint256 value, WotsProof calldata proof) external returns (bool) {
        bytes32 actionHash = approveActionHash(msg.sender, spender, value);
        _consumeWotsProof(msg.sender, actionHash, proof);
        _approve(msg.sender, spender, value);
        return true;
    }

    /**
     * @notice Post-quantum authorised burn. Without this a guarded
     *         account could never call `burn` / `burnFrom` at all: the
     *         guard rejects the debit and, unlike every other debit path,
     *         `ERC20Burnable` had no PQC-authorised counterpart.
     */
    function pqcBurn(uint256 value, WotsProof calldata proof) external nonReentrant {
        bytes32 actionHash = burnActionHash(msg.sender, value);
        _consumeWotsProof(msg.sender, actionHash, proof);
        _armPqcAuth(msg.sender, address(0), value);
        _burn(msg.sender, value);
        _disarmPqcAuth();
    }

    /**
     * @notice Post-quantum authorised ERC-1363 deposit — the single
     *         transaction that moves OBS into a DAO vault *and* notifies
     *         it, for accounts that have turned the guard on. Plain
     *         `transferAndCall` reverts under the guard, which would
     *         otherwise leave the accounts with the most to protect
     *         unable to use the vault-deposit path at all.
     *
     *         The recipient hook runs only after the authorisation has
     *         been disarmed and the leaf consumed, so the untrusted
     *         callback has no standing authorisation to exploit.
     */
    function pqcTransferAndCall(address to, uint256 value, bytes calldata data, WotsProof calldata proof)
        external
        nonReentrant
        returns (bool)
    {
        bytes32 actionHash = transferAndCallActionHash(msg.sender, to, value, data);
        _consumeWotsProof(msg.sender, actionHash, proof);
        _armPqcAuth(msg.sender, to, value);
        _transfer(msg.sender, to, value);
        _disarmPqcAuth();
        _checkOnTransferReceived(msg.sender, msg.sender, to, value, data);
        return true;
    }

    // =================================================================
    //  Hybrid dual-secp256k1 attestation
    // =================================================================

    /// @notice Register or rotate the caller's commitment to a
    ///         serialised (Dilithium_PK, Ed25519_PK) pair.
    function registerHybridPqcKey(bytes32 hybridPublicKeyHash) external {
        if (hybridPublicKeyHash == bytes32(0)) revert EmptyKeyCommitment();
        hybridPqcPublicKeys[msg.sender] = hybridPublicKeyHash;
        uint256 rotation;
        unchecked {
            rotation = ++hybridPqcKeyRotationCount[msg.sender];
        }
        emit HybridPqcKeyRegistered(msg.sender, hybridPublicKeyHash, rotation);
    }

    /**
     * @notice Verify a user signature and the registered verifier's
     *         attestation over the same EIP-712 digest, then consume
     *         the signer's `pqcNonces` entry.
     *
     *         Forging this requires two independent secp256k1 keys,
     *         which is strictly better than one — but it is a
     *         classical assumption. It is NOT post-quantum. Use
     *         `pqcTransfer` / the PQC guard for that.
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

        if (_recoverSecp256k1(digest, userSignature) != signer) revert BadSignature();
        if (_recoverSecp256k1(digest, verifierSignature) != pqVerifier) revert BadSignature();

        emit HybridPqcVerified(signer, pqVerifier, actionHash, currentNonce);
        return true;
    }

    /// @notice Non-mutating form of `verifyHybridSignature`.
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
        if (userSignature.length != 65 || verifierSignature.length != 65) return false;

        bytes32 structHash = keccak256(abi.encode(PQC_TYPEHASH, signer, registeredKey, actionHash, pqcNonces[signer]));
        bytes32 digest = _hashTypedDataV4(structHash);

        (address recoveredUser, ECDSA.RecoverError err1,) = digest.tryRecover(userSignature);
        if (err1 != ECDSA.RecoverError.NoError || recoveredUser != signer) return false;
        (address recoveredVerifier, ECDSA.RecoverError err2,) = digest.tryRecover(verifierSignature);
        if (err2 != ECDSA.RecoverError.NoError || recoveredVerifier != pqVerifier) return false;
        return true;
    }

    /// @notice Invalidate every outstanding hybrid signature for the caller.
    function incrementPqcNonce() external {
        unchecked {
            pqcNonces[msg.sender] += 1;
        }
    }

    /// @dev `ecrecover` with the EIP-2 half-order `s` restriction, read
    ///      straight from calldata to avoid a memory copy.
    function _recoverSecp256k1(bytes32 digest, bytes calldata signature) private pure returns (address) {
        if (signature.length != 65) revert BadSignatureLength();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := calldataload(signature.offset)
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

    // =================================================================
    //  PQ-verifier role rotation (7-day time lock)
    // =================================================================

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

    function cancelPqVerifierRotation() external {
        if (msg.sender != pqVerifier) revert NotPqVerifier();
        if (pendingPqVerifier == address(0)) revert NoRotationPending();
        address cancelled = pendingPqVerifier;
        delete pendingPqVerifier;
        delete pqVerifierEffectiveTime;
        emit PqVerifierRotationCancelled(pqVerifier, cancelled);
    }

    // =================================================================
    //  ERC-165
    // =================================================================

    function supportsInterface(bytes4 interfaceId) public view virtual override(ERC165, IERC165) returns (bool) {
        return interfaceId == type(IERC20).interfaceId || interfaceId == type(IERC20Metadata).interfaceId
            || interfaceId == type(IERC20Permit).interfaceId || interfaceId == type(IVotes).interfaceId
            || interfaceId == type(IERC1363).interfaceId || interfaceId == type(IERC1363Receiver).interfaceId
            || interfaceId == type(IERC1363Spender).interfaceId || super.supportsInterface(interfaceId);
    }

    // =================================================================
    //  ERC-1363 — one-transaction deposits into a DAO vault
    //
    //  Each of these performs the ERC-20 movement first and only then
    //  calls the counterparty, so the callback observes final balances.
    //  All six are `nonReentrant`: the callback is untrusted code and
    //  must not be able to re-enter the curve or another 1363 call
    //  mid-flight.
    // =================================================================

    function transferAndCall(address to, uint256 value) external nonReentrant returns (bool) {
        _transfer(msg.sender, to, value);
        _checkOnTransferReceived(msg.sender, msg.sender, to, value, "");
        return true;
    }

    function transferAndCall(address to, uint256 value, bytes calldata data) external nonReentrant returns (bool) {
        _transfer(msg.sender, to, value);
        _checkOnTransferReceived(msg.sender, msg.sender, to, value, data);
        return true;
    }

    function transferFromAndCall(address from, address to, uint256 value) external nonReentrant returns (bool) {
        _spendAllowance(from, msg.sender, value);
        _transfer(from, to, value);
        _checkOnTransferReceived(msg.sender, from, to, value, "");
        return true;
    }

    function transferFromAndCall(address from, address to, uint256 value, bytes calldata data)
        external
        nonReentrant
        returns (bool)
    {
        _spendAllowance(from, msg.sender, value);
        _transfer(from, to, value);
        _checkOnTransferReceived(msg.sender, from, to, value, data);
        return true;
    }

    function approveAndCall(address spender, uint256 value) external nonReentrant returns (bool) {
        _approve(msg.sender, spender, value);
        _checkOnApprovalReceived(msg.sender, spender, value, "");
        return true;
    }

    function approveAndCall(address spender, uint256 value, bytes calldata data) external nonReentrant returns (bool) {
        _approve(msg.sender, spender, value);
        _checkOnApprovalReceived(msg.sender, spender, value, data);
        return true;
    }

    function _checkOnTransferReceived(address operator, address from, address to, uint256 value, bytes memory data)
        private
    {
        if (to.code.length == 0) return;
        try IERC1363Receiver(to).onTransferReceived(operator, from, value, data) returns (bytes4 retval) {
            if (retval != IERC1363Receiver.onTransferReceived.selector) revert BadErc1363Return();
        } catch (bytes memory reason) {
            if (reason.length == 0) revert Erc1363ReceiverNotImplemented();
            assembly ("memory-safe") {
                revert(add(32, reason), mload(reason))
            }
        }
    }

    function _checkOnApprovalReceived(address owner, address spender, uint256 value, bytes memory data) private {
        if (spender.code.length == 0) return;
        try IERC1363Spender(spender).onApprovalReceived(owner, value, data) returns (bytes4 retval) {
            if (retval != IERC1363Spender.onApprovalReceived.selector) revert BadErc1363Return();
        } catch (bytes memory reason) {
            if (reason.length == 0) revert Erc1363SpenderNotImplemented();
            assembly ("memory-safe") {
                revert(add(32, reason), mload(reason))
            }
        }
    }

    /// @dev ERC-1363 receiver/spender hooks. The token itself is never
    ///      a meaningful recipient of OBS; the methods exist so the
    ///      advertised ERC-165 interfaces are honest.
    function onTransferReceived(address, address, uint256, bytes calldata) external pure override returns (bytes4) {
        return IERC1363Receiver.onTransferReceived.selector;
    }

    function onApprovalReceived(address, uint256, bytes calldata) external pure override returns (bytes4) {
        return IERC1363Spender.onApprovalReceived.selector;
    }

    // =================================================================
    //  Bonding curve — pricing
    // =================================================================

    /// @notice DAI-wei required to mint `tokenAmount` OBS-wei right now.
    ///         Reverts if the purchase would breach the 1 T cap.
    function getCostForTokens(uint256 tokenAmount) public view returns (uint256) {
        uint256 currentSupply = totalSupply();
        if (currentSupply + tokenAmount > MAX_SUPPLY) revert ExceedsMaxSupply();
        return _integralUp(currentSupply, currentSupply + tokenAmount, tokenAmount);
    }

    /// @notice DAI-wei returned for burning `tokenAmount` OBS-wei right now.
    function getReturnForTokens(uint256 tokenAmount) public view returns (uint256) {
        uint256 currentSupply = totalSupply();
        if (tokenAmount == 0) revert ZeroAmount();
        if (tokenAmount > currentSupply) revert ExceedsCirculatingSupply();
        return _integral(currentSupply - tokenAmount, currentSupply, tokenAmount);
    }

    /**
     * @dev Numerator of the exact integral of the price curve over
     *      [`lo`, `hi`], before the single division by
     *      `INTEGRAL_DENOMINATOR`:
     *
     *          integral = amount * (2*BASE_PRICE*1e18 + SLOPE*(lo + hi))
     *                     ---------------------------------------------
     *                                   2 * 1e18 * 1e18
     *
     *      Nothing is rounded before that division. This matters more than
     *      it looks. Evaluating `P(x) = BASE_PRICE + x*SLOPE/1e18` at each
     *      endpoint first floors the price, which turns `P` into a step
     *      function — and the trapezoid identity
     *      `I(a,b) + I(b,c) == I(a,c)` holds for an affine `P`, not for a
     *      step function. Under the endpoint-flooring form, splitting a
     *      purchase and redeeming it whole broke that identity by up to
     *      `amount / 2e18` DAI-wei in the buyer's favour — dust, but the
     *      reserve leaking in the wrong direction, and it is what
     *      `testFuzz_ExitNeverExceedsBuyCost` caught.
     *
     *      Overflow: `lo + hi <= 2 * MAX_SUPPLY = 2e30`, so the bracket is
     *      at most `2e30 + 1e6 * 2e30 ~= 2e36`, and `amount <= 1e30` puts
     *      the product at ~2e66 — comfortably inside uint256 (~1.16e77).
     */
    function _integralNumerator(uint256 lo, uint256 hi, uint256 amount) private pure returns (uint256) {
        return amount * ((2 * BASE_PRICE * 1e18) + (SLOPE * (lo + hi)));
    }

    /// @dev Integral rounded **down**. Used wherever the contract pays out
    ///      or discloses a liability.
    function _integral(uint256 lo, uint256 hi, uint256 amount) private pure returns (uint256) {
        return _integralNumerator(lo, hi, amount) / INTEGRAL_DENOMINATOR;
    }

    /**
     * @dev Integral rounded **up**. Used for the price a buyer pays.
     *
     *      The direction matters. With both legs rounded down, splitting a
     *      purchase into `n` pieces truncates `n` times while redeeming the
     *      whole position truncates once, and
     *      `floor(x) + floor(y) <= floor(x + y)` — so the redemption could
     *      return up to `n - 1` DAI-wei more than the purchases paid in.
     *      Found by `testFuzz_ExitNeverExceedsBuyCost`: two buys totalling
     *      250 wei redeemed for 251.
     *
     *      Dust, and far cheaper to leave than to farm at Arbitrum gas
     *      prices — but it is the reserve leaking in the wrong direction,
     *      and the fix is free. Charging `ceil` on the way in makes
     *      `ceil(x) + ceil(y) >= ceil(x + y) >= floor(x + y)` hold for any
     *      split, so no sequence of buys can be unwound for a profit.
     *
     *      The cost is that a buy-then-exit round trip now loses at most
     *      1 DAI-wei (1e-18 DAI) to rounding instead of being exactly
     *      neutral. That is the safe direction for the reserve.
     */
    function _integralUp(uint256 lo, uint256 hi, uint256 amount) private pure returns (uint256) {
        uint256 numerator = _integralNumerator(lo, hi, amount);
        return (numerator + INTEGRAL_DENOMINATOR - 1) / INTEGRAL_DENOMINATOR;
    }

    /// @notice Non-reverting quote for a buy. `ok` is false when the
    ///         purchase would exceed the cap, so a UI can grey out the
    ///         button instead of catching a revert.
    function quoteBuy(uint256 tokenAmount) external view returns (bool ok, uint256 daiCost) {
        uint256 currentSupply = totalSupply();
        if (tokenAmount == 0 || currentSupply + tokenAmount > MAX_SUPPLY) return (false, 0);
        return (true, _integralUp(currentSupply, currentSupply + tokenAmount, tokenAmount));
    }

    /// @notice Non-reverting quote for an exit. `ok` is false when the
    ///         amount exceeds circulating supply or the DAI reserve
    ///         cannot cover the payout.
    function quoteExit(uint256 tokenAmount) external view returns (bool ok, uint256 daiReturn) {
        uint256 currentSupply = totalSupply();
        if (tokenAmount == 0 || tokenAmount > currentSupply) return (false, 0);
        uint256 out = _integral(currentSupply - tokenAmount, currentSupply, tokenAmount);
        return (out <= daiReserve(), out);
    }

    /// @notice Current marginal price of one whole OBS, in DAI-wei.
    function currentPrice() external view returns (uint256) {
        return BASE_PRICE + ((totalSupply() * SLOPE) / 1e18);
    }

    // =================================================================
    //  Bonding curve — buy / exit
    // =================================================================

    /**
     * @notice Buy `tokenAmount` OBS-wei with DAI, refusing to pay more
     *         than `maxDaiCost`. Because the price rises with supply,
     *         a buy that lands behind another buy costs more than it
     *         was quoted; `maxDaiCost` is the caller's protection
     *         against that and against deliberate sandwiching.
     */
    function buyWithDAI(uint256 tokenAmount, uint256 maxDaiCost) public nonReentrant {
        _buy(tokenAmount, maxDaiCost);
    }

    // There is deliberately no single-argument `buyWithDAI(uint256)` or
    // `exitToDAI(uint256)`. On a bonding curve the price is a pure
    // function of supply, which makes sandwiching mechanical and
    // profitable: front-run a buy to push the price up, let the victim
    // mint at the higher price, then exit into the supply they created.
    // An entry point that accepts any price is an entry point that
    // cannot refuse that trade, so the bound is required rather than
    // optional. Pass `type(uint256).max` / `0` to opt out explicitly.

    function _buy(uint256 tokenAmount, uint256 maxDaiCost) private {
        if (tokenAmount == 0) revert ZeroAmount();
        if (tokenAmount > type(uint128).max) revert AmountTooLarge();
        if (totalSupply() + tokenAmount > MAX_SUPPLY) revert ExceedsMaxSupply();

        uint256 daiCost = getCostForTokens(tokenAmount);
        if (daiCost > maxDaiCost) revert SlippageExceeded(daiCost, maxDaiCost);

        IERC20(ARBITRUM_DAI).safeTransferFrom(msg.sender, address(this), daiCost);

        _mint(msg.sender, tokenAmount);
        unchecked {
            totalDaiCollected += daiCost;
        }
        emit TokensPurchased(msg.sender, daiCost, tokenAmount);
    }

    /**
     * @notice Burn `tokenAmount` OBS-wei back into the curve for DAI,
     *         refusing to accept less than `minDaiOut`.
     *
     *         The payout is capped by this contract's DAI reserve; see
     *         the solvency disclosure in the contract NatSpec. Guarded
     *         accounts must use `pqcExitToDAI`.
     */
    function exitToDAI(uint256 tokenAmount, uint256 minDaiOut) public nonReentrant {
        _exit(tokenAmount, minDaiOut);
    }

    /// @notice Post-quantum authorised exit, for accounts with the
    ///         PQC guard enabled.
    function pqcExitToDAI(uint256 tokenAmount, uint256 minDaiOut, WotsProof calldata proof) external nonReentrant {
        bytes32 actionHash = exitActionHash(msg.sender, tokenAmount, minDaiOut);
        _consumeWotsProof(msg.sender, actionHash, proof);
        _armPqcAuth(msg.sender, address(0), tokenAmount);
        _exit(tokenAmount, minDaiOut);
        _disarmPqcAuth();
    }

    function _exit(uint256 tokenAmount, uint256 minDaiOut) private {
        if (tokenAmount == 0) revert ZeroAmount();
        if (balanceOf(msg.sender) < tokenAmount) revert InsufficientBalance();

        uint256 daiPayout = getReturnForTokens(tokenAmount);
        if (daiPayout < minDaiOut) revert SlippageExceeded(daiPayout, minDaiOut);
        if (daiReserve() < daiPayout) revert InsufficientReserve();

        // Burn first, pay second: the token supply is reduced before
        // any external call, so a hostile DAI implementation cannot
        // re-enter and exit twice against the same balance. The
        // `nonReentrant` modifier is the primary defence; this
        // ordering is the backstop.
        _burn(msg.sender, tokenAmount);

        unchecked {
            totalExited += tokenAmount;
            exitCount += 1;
            totalDaiPaidOut += daiPayout;
            exitedOf[msg.sender] += tokenAmount;
            exitCountOf[msg.sender] += 1;
        }

        IERC20(ARBITRUM_DAI).safeTransfer(msg.sender, daiPayout);

        emit TokensExitedAndBurned(msg.sender, tokenAmount, daiPayout);
    }
}
