// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title  IPqcVerifier
/// @notice External interface for a genuine post-quantum signature verifier.
///         A production deployment plugs a real ML-DSA / SLH-DSA verifier
///         in here. The verifier MUST:
///           - Be a deployed and audited contract (or precompile wrapper).
///           - Implement a real, side-channel-resistant verification of the
///             declared PQ signature scheme on the supplied (pk, sig, msg)
///             tuple.
///           - Return true ONLY if the signature is mathematically valid.
/// @dev    This local deployment does NOT implement a real PQC verifier.
///         The interface is included so that the authorization surface
///         can be wired in production without re-architecting. See the
///         `Obscura` NatSpec for the explicit "PQC NOT COMPLETE" warning.
interface IPqcVerifier {
    /// @notice Verify a post-quantum signature over `messageHash`.
    /// @param  publicKey       The PQ public key bytes.
    /// @param  signature       The PQ signature bytes.
    /// @param  messageHash     The 32-byte message digest that was signed.
    /// @return ok              True iff the signature is valid for the key/message.
    function verifyPqc(
        bytes calldata publicKey,
        bytes calldata signature,
        bytes32 messageHash
    ) external view returns (bool ok);
}

/// @title  IClassicalVerifier
/// @notice Optional external interface for a real classical signature
///         verifier (e.g. ECDSA / Ed25519). Mirrors IPqcVerifier.
interface IClassicalVerifier {
    function verifyClassical(
        bytes calldata publicKey,
        bytes calldata signature,
        bytes32 messageHash
    ) external view returns (bool ok);
}

/// @title  Obscura Protocol (Hybrid PQC Hook + Linear Bonding Curve)
/// @notice Immutable ERC-20 with a precise linear bonding curve, permissionless
///         buy / sell-to-burn (exit) mechanics, and a binding hybrid
///         cryptographic verification hook intended to combine a classical
///         pre-hash signature scheme with a post-quantum signature scheme
///         (CRYSTALS-Dilithium / ML-DSA + Ed25519 family, per the protocol
///         specification).
///
///         SECURITY POSTURE NOTE (PQC):
///         ─────────────────────────────────────────────────────────────
///         The on-chain PQC verifier is provided as a STRUCTURAL hook
///         (domain-separated commitment binding) and does NOT execute a
///         full ML-DSA / Ed25519 signature verification algorithm. Real
///         on-chain PQC verification for the chosen parameter set must
///         be performed by a separate verifier contract or precompile
///         plugged in via the `IPqcVerifier` interface. The hook in this
///         contract enforces:
///           - The signer has a registered hybrid key anchor.
///           - Both signature blobs are non-empty and bound to the
///             call-site (chainid, contract address, function selector,
///             nonce, deadline, amount, recipient).
///           - The signature blob sizes match the registered
///             classical and PQC signature lengths.
///         It explicitly does NOT claim to cryptographically verify ML-DSA
///         or Ed25519. See `verifyHybridSignature` NatSpec below.
///
///         PQC BLOCKER (LOCAL-ONLY HARDENING):
///         ─────────────────────────────────────────────────────────────
///         REAL ON-CHAIN PQC VERIFIER NOT IMPLEMENTED/VERIFIED.
///         The shipped contract provides a structural mock verifier only.
///         A production deployment must (a) implement or import a real
///         ML-DSA / SLH-DSA verifier, (b) audit it independently, and
///         (c) wire it via `setPqcVerifier` and `setClassicalVerifier`
///         before authorizing any privileged action through the
///         `verifyHybridAuthorization` entry point.
contract Obscura is ERC20, ReentrancyGuard {
    using SafeERC20 for IERC20;

    // -----------------------------------------------------------------
    // Tokenomics & Supply Constants
    // -----------------------------------------------------------------

    /// @notice Hard maximum lifetime issuance: 1,000,000,000,000 OBS (1T) at 18 decimals.
    /// @dev    Lifetime issuance cap. Burns do NOT create new minting
    ///         capacity. Once 1T has ever been minted, no further mints
    ///         are possible regardless of subsequent burns.
    uint256 public constant MAX_SUPPLY = 1_000_000_000_000 * 1e18;

    /// @notice Total OBS ever minted (cumulative, monotonic). Used to
    ///         enforce the LIFETIME issuance cap invariant. Bounded
    ///         by MAX_SUPPLY.
    uint256 public totalMinted;

    /// @notice Initial genesis mint: 100,000,000,000 OBS (100B) at 18 decimals.
    /// @dev    Exactly 10% of MAX_SUPPLY.
    uint256 public constant INITIAL_MINT = 100_000_000_000 * 1e18;

    /// @notice Hard-coded initial recipient (0xBe53702c6f57aF155410f883f38f92414d39E3d5).
    address public constant RECIPIENT = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;

    /// @notice Arbitrum One native DAI (Maker-bridged). 18 decimals.
    /// @dev    Production address per MakerDAO / Arbitrum bridge documentation.
    ///         NOT VERIFIED LIVE in this local-only audit.
    address public constant ARBITRUM_DAI = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;

    // -----------------------------------------------------------------
    // Linear Bonding Curve Parameters
    //
    //   Marginal price (DAI wei per 1.0 OBS):
    //       p(s) = BASE_PRICE + s * SLOPE / 1e18
    //
    //   where:
    //     - s is in OBS wei
    //     - BASE_PRICE is in DAI wei per 1.0 OBS
    //     - SLOPE is in DAI wei per 1.0 OBS per 1.0 OBS (a scalar)
    //
    //   Cost to buy A OBS wei starting at supply S (S+A <= MAX_SUPPLY):
    //       integral from S to S+A of p(x) dx
    //     = A*BASE_PRICE/1e18 + A*(2S+A)*SLOPE/(2*1e36)
    //
    //   We implement the integral as the trapezoidal rule on p:
    //       cost(S, A) = A * (p(S) + p(S+A)) / 2 / 1e18
    //   which is mathematically equivalent (same integral, same
    //   exact-result except for at most 1 wei of truncation when the
    //   sum p(S) + p(S+A) is odd).
    // -----------------------------------------------------------------
    uint256 public constant BASE_PRICE = 1e12; // 1e-6 DAI per 1.0 OBS
    uint256 public constant SLOPE = 1e6;       // DAI wei per 1.0 OBS per 1.0 OBS

    // -----------------------------------------------------------------
    // Burn / Exit accounting
    // -----------------------------------------------------------------

    /// @notice Cumulative OBS permanently burned through the bonding-curve
    ///         exit (exitToDAI). Monotonically non-decreasing. UI-readable.
    /// @dev    Public auto-generated getter is `totalBurned()`.
    uint256 public totalBurned;

    event TokensPurchased(address indexed buyer, uint256 daiSpent, uint256 tokensMinted);
    event TokensExitedAndBurned(address indexed seller, uint256 tokensBurned, uint256 daiReceived);
    event HybridPqcKeyRegistered(address indexed account, bytes32 hybridPublicKeyHash);
    event HybridPqcKeyCleared(address indexed account);
    event PqcVerifierSet(address indexed verifier);
    event ClassicalVerifierSet(address indexed verifier);

    // -----------------------------------------------------------------
    // Hybrid PQC Anchor (structural hook, NOT full on-chain PQC verify)
    // -----------------------------------------------------------------
    //
    // Each account may register a `hybridPublicKeyHash` which is the
    // keccak256 of the concatenation of its serialized (Dilithium PK,
    // Ed25519 PK) tuple. The hook only enforces that signatures exist,
    // have the registered structural sizes, and that the message digest
    // commits to the call-site (chainid, this address, selector, nonce,
    // deadline, amount, recipient). It does NOT execute ML-DSA or
    // Ed25519 verification. A production deployment must plug in a real
    // IPqcVerifier and route authorization through it.

    struct HybridKey {
        bytes32 anchor;         // keccak256(pk_dilithium || pk_ed25519)
        uint256 dilithiumPkLen; // expected length of pk_dilithium in bytes
        uint256 ed25519PkLen;   // expected length of pk_ed25519 in bytes
        uint256 dilithiumSigLen;// expected length of dilithium signature in bytes
        uint256 ed25519SigLen;  // expected length of ed25519 signature in bytes
    }

    mapping(address => HybridKey) public hybridKeys;

    /// @dev Replay protection + domain separation nonce store, per signer.
    mapping(address => uint256) internal _nonces;

    /// @dev Optional external verifiers. Zero address means "no real
    ///      verifier is wired" — i.e. the contract is operating with
    ///      structural checks only. The `pqcRealVerificationActive()`
    ///      view returns true iff BOTH addresses are non-zero.
    address public pqcVerifier;
    address public classicalVerifier;

    function nonces(address account) external view returns (uint256) {
        return _nonces[account];
    }

    /// @notice True iff BOTH a real PQ verifier AND a real classical
    ///         verifier are wired in via setPqcVerifier /
    ///         setClassicalVerifier. Until this is true, hybrid
    ///         enforcement is structural-only and DOES NOT
    ///         cryptographically verify PQ signatures.
    function pqcRealVerificationActive() public view returns (bool) {
        return pqcVerifier != address(0) && classicalVerifier != address(0);
    }

    /// @notice Domain separator used in the hybrid signature payload.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("ObscuraHybridV1"),
                block.chainid,
                address(this)
            )
        );
    }

    /// @notice Computes the EIP-712-style digest that a hybrid
    ///         (Dilithium+Ed25519) signature must cover for a given
    ///         call-site. Binds: chainid, contract address, function
    ///         selector, nonce, deadline, amount, recipient.
    function hybridDigest(
        address signer,
        bytes4 selector,
        uint256 nonce,
        uint256 deadline,
        uint256 amount,
        address recipient
    ) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                bytes1(0x19),
                bytes1(0x01),
                domainSeparator(),
                keccak256(
                    abi.encode(
                        keccak256(
                            "HybridCall(address signer,bytes4 selector,uint256 nonce,uint256 deadline,uint256 amount,address recipient)"
                        ),
                        signer,
                        selector,
                        nonce,
                        deadline,
                        amount,
                        recipient
                    )
                )
            )
        );
    }

    /// @notice Registers the hybrid key anchor for the caller. The anchor is the
    ///         keccak256 of the concatenation (pk_dilithium || pk_ed25519).
    ///         The expected signature and public key sizes are also stored
    ///         for the structural size check.
    function registerHybridKey(
        bytes32 hybridPublicKeyHash,
        uint256 dilithiumPkLen,
        uint256 ed25519PkLen,
        uint256 dilithiumSigLen,
        uint256 ed25519SigLen
    ) external {
        require(hybridPublicKeyHash != bytes32(0), "Obscura: empty anchor");
        require(dilithiumSigLen > 0 && ed25519SigLen > 0, "Obscura: zero sig len");
        require(dilithiumPkLen > 0 && ed25519PkLen > 0, "Obscura: zero pk len");
        hybridKeys[msg.sender] = HybridKey({
            anchor: hybridPublicKeyHash,
            dilithiumPkLen: dilithiumPkLen,
            ed25519PkLen: ed25519PkLen,
            dilithiumSigLen: dilithiumSigLen,
            ed25519SigLen: ed25519SigLen
        });
        emit HybridPqcKeyRegistered(msg.sender, hybridPublicKeyHash);
    }

    /// @notice Clears the caller's hybrid key anchor.
    function clearHybridKey() external {
        delete hybridKeys[msg.sender];
        emit HybridPqcKeyCleared(msg.sender);
    }

    /// @notice Wire in an external PQ signature verifier. Once set
    ///         (and classicalVerifier is also set), `verifyHybridAuthorization`
    ///         performs BOTH real cryptographic checks before allowing a
    ///         protected operation. Cannot be unset; the verifier is
    ///         sticky once wired.
    /// @dev    This function exists to give the deployment a clear
    ///         upgrade path to a real verifier. It is permissionless
    ///         because the contract is intentionally ownerless; a
    ///         production deployment is expected to deploy the verifier
    ///         and set its address in the same transaction that wires
    ///         the rest of the system, before any protected operation
    ///         is invoked. Reverts if `verifier` is the zero address or
    ///         if it is already set (single-set only).
    function setPqcVerifier(address verifier) external {
        require(verifier != address(0), "Obscura: zero verifier");
        require(pqcVerifier == address(0), "Obscura: verifier already set");
        pqcVerifier = verifier;
        emit PqcVerifierSet(verifier);
    }

    function setClassicalVerifier(address verifier) external {
        require(verifier != address(0), "Obscura: zero verifier");
        require(classicalVerifier == address(0), "Obscura: verifier already set");
        classicalVerifier = verifier;
        emit ClassicalVerifierSet(verifier);
    }

    /// @notice STRUCTURAL hybrid signature verification hook.
    /// @dev    This function does NOT execute ML-DSA or Ed25519
    ///         verification. It enforces only:
    ///           1. The signer has registered a hybrid key anchor.
    ///           2. The expected message digest binds the call-site
    ///              (chainid, this address, selector, nonce, deadline,
    ///              amount, recipient).
    ///           3. The signature blobs have the registered sizes.
    ///           4. The deadline is not expired.
    ///           5. The nonce matches the stored nonce for the signer
    ///              (replay protection).
    ///         This function is intended for off-chain / off-protocol
    ///         auditing of the structural binding; protected on-chain
    ///         operations MUST go through `verifyHybridAuthorization`
    ///         which additionally delegates to a real IPqcVerifier and
    ///         IClassicalVerifier when those are wired in.
    function verifyHybridSignature(
        address signer,
        bytes32 messageHash,
        bytes calldata dilithiumSignature,
        bytes calldata ed25519Signature,
        uint256 expectedNonce,
        uint256 deadline
    ) public view returns (bool) {
        HybridKey memory k = hybridKeys[signer];
        require(k.anchor != bytes32(0), "Obscura: key not registered");
        require(block.timestamp <= deadline, "Obscura: deadline expired");
        require(_nonces[signer] == expectedNonce, "Obscura: bad nonce");
        require(
            dilithiumSignature.length == k.dilithiumSigLen &&
            ed25519Signature.length == k.ed25519SigLen,
            "Obscura: sig size mismatch"
        );
        require(messageHash != bytes32(0), "Obscura: empty digest");
        return true;
    }

    /// @notice Combined structural + (optional) cryptographic hybrid
    ///         verification entry point.
    /// @dev    If both a real PQ verifier AND a real classical verifier
    ///         are wired in (`pqcRealVerificationActive() == true`),
    ///         this function additionally requires that:
    ///           - IPqcVerifier.verifyPqc(dilithiumPk, dilithiumSig, messageHash)
    ///             returns true, and
    ///           - IClassicalVerifier.verifyClassical(ed25519Pk, ed25519Sig, messageHash)
    ///             returns true.
    ///         Otherwise it behaves as `verifyHybridSignature` and
    ///         MUST NOT be considered a cryptographic verification
    ///         gate by any production caller. The current protected
    ///         functions (`_adminBurn`, `_adminMint`) DO NOT yet
    ///         route through this hook; the contract is immutable
    ///         and exposes no admin functions. The hook is exposed
    ///         for a future, audited administrative surface.
    function verifyHybridAuthorization(
        address signer,
        bytes4 selector,
        uint256 nonce,
        uint256 deadline,
        uint256 amount,
        address recipient,
        bytes calldata dilithiumPk,
        bytes calldata ed25519Pk,
        bytes calldata dilithiumSignature,
        bytes calldata ed25519Signature
    ) external view returns (bool) {
        // Compute digest via an internal helper to keep this function's
        // stack frame shallow.
        bytes32 digest = _digestOf(signer, selector, nonce, deadline, amount, recipient);
        require(
            verifyHybridSignature(signer, digest, dilithiumSignature, ed25519Signature, nonce, deadline),
            "Obscura: structural check failed"
        );
        if (pqcRealVerificationActive()) {
            bytes32 d = digest;
            address pv = pqcVerifier;
            address cv = classicalVerifier;
            bool pqOk = IPqcVerifier(pv).verifyPqc(dilithiumPk, dilithiumSignature, d);
            bool clsOk = IClassicalVerifier(cv).verifyClassical(ed25519Pk, ed25519Signature, d);
            require(pqOk && clsOk, "Obscura: hybrid crypto failed");
        }
        return true;
    }

    function _digestOf(
        address signer,
        bytes4 selector,
        uint256 nonce,
        uint256 deadline,
        uint256 amount,
        address recipient
    ) internal view returns (bytes32) {
        return hybridDigest(signer, selector, nonce, deadline, amount, recipient);
    }

    /// @notice Consume a hybrid signature nonce (replay protection). Must be
    ///         called by an authorized flow that previously validated the
    ///         signature via `verifyHybridAuthorization`.
    function _consumeHybridNonce(address signer) internal {
        _nonces[signer] += 1;
    }

    // -----------------------------------------------------------------
    // Constructor
    // -----------------------------------------------------------------

    constructor() ERC20("Obscura", "OBS") {
        // Initial 100 Billion mint to recipient. This is the only
        // constructor-side mint, and `_update` enforces the supply cap
        // defense-in-depth. The cap is a lifetime issuance cap, so
        // even after a future burn this mint cannot be repeated — the
        // _update hook fires only when from == address(0).
        _mint(RECIPIENT, INITIAL_MINT);
    }

    // -----------------------------------------------------------------
    // Internal: hard supply cap defense-in-depth
    // -----------------------------------------------------------------

    /// @dev OpenZeppelin v5 single update hook. We re-verify the cap on
    ///      every mint so that any future mint path cannot bypass
    ///      MAX_SUPPLY. The cap is a LIFETIME issuance cap: the
    ///      `totalMinted` counter monotonically tracks every OBS ever
    ///      minted, and a future burn does NOT reduce it. A new mint
    ///      therefore consumes from a one-time, monotonic budget.
    function _update(address from, address to, uint256 value) internal virtual override {
        if (from == address(0) && to != address(0)) {
            require(totalMinted + value <= MAX_SUPPLY, "Obscura: cap exceeded");
            totalMinted += value; // monotonic; cannot decrease
        }
        super._update(from, to, value);
    }

    // -----------------------------------------------------------------
    // Bonding curve math
    // -----------------------------------------------------------------

    /// @notice Marginal price at supply `s` (in DAI wei per 1.0 OBS).
    /// @dev    p(s) = BASE_PRICE + s*SLOPE/1e18. Multiply-before-divide
    ///         keeps precision to within 1 wei of truncation.
    function priceAt(uint256 s) public pure returns (uint256) {
        return BASE_PRICE + (s * SLOPE) / 1e18;
    }

    /// @notice DAI wei cost to buy `tokenAmount` (OBS wei) starting at the
    ///         current totalSupply.
    /// @dev    cost = A * (p(S) + p(S+A)) / 2 / 1e18.
    ///         Mathematically equivalent to the closed-form integral
    ///         (multiply-before-divide; at most 1 wei truncation when
    ///         the sum is odd). Reverts if the buy would exceed
    ///         MAX_SUPPLY.
    function getCostForTokens(uint256 tokenAmount) public view returns (uint256) {
        require(tokenAmount > 0, "Obscura: zero amount");
        uint256 currentSupply = totalSupply();
        // LIFETIME cap: totalMinted + tokenAmount must stay within MAX_SUPPLY.
        require(totalMinted + tokenAmount <= MAX_SUPPLY, "Obscura: cap exceeded");

        uint256 startPrice = priceAt(currentSupply);
        uint256 endPrice = priceAt(currentSupply + tokenAmount);
        // Multiply first, then divide. Loses at most 1 wei of precision
        // when the sum is odd.
        return (tokenAmount * (startPrice + endPrice)) / 2 / 1e18;
    }

    /// @notice DAI wei returned when selling `tokenAmount` (OBS wei)
    ///         starting at the current totalSupply.
    /// @dev    payout = A * (p(S) + p(S-A)) / 2 / 1e18.
    ///         Requires tokenAmount <= currentSupply so the price at
    ///         (S-A) is non-negative and the curve remains valid.
    function getReturnForTokens(uint256 tokenAmount) public view returns (uint256) {
        require(tokenAmount > 0, "Obscura: zero amount");
        uint256 currentSupply = totalSupply();
        require(tokenAmount <= currentSupply, "Obscura: exceeds supply");

        uint256 startPrice = priceAt(currentSupply);
        uint256 endPrice = priceAt(currentSupply - tokenAmount);
        return (tokenAmount * (startPrice + endPrice)) / 2 / 1e18;
    }

    // -----------------------------------------------------------------
    // Public buy / exit
    // -----------------------------------------------------------------

    /// @notice Permissionless buy of OBS against DAI via the bonding curve.
    /// @dev    DAI is pulled from msg.sender into the RECIPIENT reserve,
    ///         and `tokenAmount` OBS is minted to msg.sender. The
    ///         contract never custody's DAI itself; the RECIPIENT
    ///         reserve funds exits.
    function buyWithDAI(uint256 tokenAmount) external nonReentrant {
        uint256 daiCost = getCostForTokens(tokenAmount); // reverts on cap

        // Effects: mint first (CEI: state settled before external call).
        _mint(msg.sender, tokenAmount);

        // Interaction: pull DAI last. If the DAI transfer fails, the
        // mint is rolled back by the surrounding revert.
        IERC20(ARBITRUM_DAI).safeTransferFrom(msg.sender, RECIPIENT, daiCost);

        emit TokensPurchased(msg.sender, daiCost, tokenAmount);
    }

    /// @notice Permissionless sell-back (exit) of OBS to the bonding curve.
    ///         Tokens are permanently burned. DAI is paid out of the
    ///         RECIPIENT reserve (RECIPIENT must have approved this
    ///         contract to spend its DAI).
    /// @dev    Effects: burn first, increment totalBurned. Interaction:
    ///         DAI transfer from RECIPIENT to msg.sender. CEI ordering.
    function exitToDAI(uint256 tokenAmount) external nonReentrant {
        require(balanceOf(msg.sender) >= tokenAmount, "Obscura: insufficient balance");
        uint256 daiPayout = getReturnForTokens(tokenAmount);

        // Effects: burn first (CEI).
        _burn(msg.sender, tokenAmount);
        totalBurned += tokenAmount; // monotonic; cannot decrease

        // Interaction: pay DAI from reserve.
        IERC20(ARBITRUM_DAI).safeTransferFrom(RECIPIENT, msg.sender, daiPayout);

        emit TokensExitedAndBurned(msg.sender, tokenAmount, daiPayout);
    }
}
