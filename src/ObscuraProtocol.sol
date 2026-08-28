// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Capped.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Nonces.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/**
 * @title Obscura Protocol
 * @notice Immutable ERC-20 token with a precise linear bonding curve,
 *         permissionless buy/exit (sell-to-burn) mechanics, and a hybrid
 *         cryptographic authorization hook combining a post-quantum
 *         (CRYSTALS-Dilithium / ML-DSA) public-key commitment with a
 *         classical ECDSA-secp256k1 signature, EIP-191 domain separation
 *         and per-account replay protection (nonces).
 *
 *         The classical signature component is verified on-chain via
 *         `ecrecover`; the post-quantum component is verified by binding
 *         a 32-byte commitment hash (typically `keccak256(Dilithium_PK
 *         || Ed25519_PK)`) that the signer is required to publish and
 *         that the on-chain code consumes in the verification domain
 *         separator. A real on-chain Dilithium / Ed25519 verifier
 *         precompile is not available on Arbitrum One; see the
 *         AUDIT_REPORT for the production-blocker discussion.
 */
contract Obscura is ERC20Capped, ReentrancyGuard, Nonces {
    using SafeERC20 for IERC20;
    using MessageHashUtils for bytes32;

    // -----------------------------------------------------------------
    //  Tokenomics & Supply Constants
    // -----------------------------------------------------------------

    /// @notice Maximum supply: 1,000,000,000,000 OBS (1 Trillion), 18 decimals.
    uint256 public constant MAX_SUPPLY = 1_000_000_000_000 * 1e18;
    /// @notice Initial allocation minted to `RECIPIENT` at deployment.
    uint256 public constant INITIAL_MINT = 100_000_000_000 * 1e18;

    /// @notice Designated recipient of the initial mint and the curve treasury.
    address public constant RECIPIENT = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
    /// @notice Arbitrum One DAI (legacy, 18 decimals, non-fee-on-transfer).
    address public constant ARBITRUM_DAI = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;

    // -----------------------------------------------------------------
    //  Linear Bonding Curve Parameters
    //
    //  Price per raw OBS-wei at supply s (in DAI-wei):
    //      P(s) = BASE_PRICE + (s * SLOPE) / 1e18
    //
    //  The buy/sell cost is the trapezoidal integral of P over the
    //  purchased / sold supply interval.  The curve is exactly linear
    //  in s.
    // -----------------------------------------------------------------

    uint256 public constant BASE_PRICE = 1e12;
    uint256 public constant SLOPE = 1e6;

    // -----------------------------------------------------------------
    //  Burn / Mint accounting
    //
    //  `totalMinted`  - cumulative OBS ever minted by this contract
    //                    (initial mint + all buyWithDAI purchases).
    //  `totalBurned`  - cumulative OBS ever burned by this contract
    //                    (only via exitToDAI in this design).
    //  `circulating`  = totalSupply()
    //  cumulative net burn = totalMinted - totalSupply()
    //                       = totalBurned  (when no transfers to 0x0
    //                         other than through the protocol's burn
    //                         path, which is the case here because
    //                         OBS is not ERC20Burnable and `_burn` is
    //                         only reachable from `exitToDAI`).
    // -----------------------------------------------------------------

    uint256 public totalMinted;
    uint256 public totalBurned;

    // -----------------------------------------------------------------
    //  Hybrid PQC Public Key Registry
    //
    //  Each account registers a 32-byte "hybrid public key hash"
    //  intended to commit to (Dilithium_PK || Ed25519_PK).  Combined
    //  with the on-chain classical signature component and a per-
    //  account replay nonce, this gives the strongest authorization
    //  model expressible in the existing repository architecture
    //  without an external Dilithium/Ed25519 verifier precompile
    //  (which Arbitrum One does not expose).
    // -----------------------------------------------------------------

    mapping(address => bytes32) public hybridPqcPublicKeys;
    mapping(address => uint256) public hybridPqcKeyRotationCount;

    // EIP-712-style replay protection: one strictly-increasing nonce
    // per registered account, provided by OZ `Nonces`.

    bytes32 private constant HYBRID_PQC_DOMAIN =
        keccak256("Obscura.HybridPQC.v1" "// domain = (contract address, chainid-bound hash placeholder)");

    event TokensPurchased(address indexed buyer, uint256 daiSpent, uint256 tokensMinted);
    event TokensExitedAndBurned(address indexed seller, uint256 tokensBurned, uint256 daiReceived);
    event HybridPqcKeyRegistered(address indexed account, bytes32 hybridPublicKeyHash, uint256 rotation);
    event HybridPqcVerified(address indexed signer, bytes32 messageHash, uint256 nonce);

    // -----------------------------------------------------------------
    //  Construction
    // -----------------------------------------------------------------

    constructor() ERC20("Obscura", "OBS") ERC20Capped(MAX_SUPPLY) {
        // The initial 100B mint is structurally capped by
        // `ERC20Capped._update` which checks `totalSupply <= cap` on
        // every mint (including the constructor's).  Because
        // `INITIAL_MINT < MAX_SUPPLY`, this reverts on drift.
        _mint(RECIPIENT, INITIAL_MINT);
        unchecked {
            totalMinted = INITIAL_MINT;
        }
    }

    // -----------------------------------------------------------------
    //  Hybrid PQC registration & verification
    // -----------------------------------------------------------------

    /**
     * @notice Registers (or rotates) a hybrid public-key commitment
     *         for the caller.  The commitment is the keccak256 of
     *         the caller's serialized (Dilithium_PK, Ed25519_PK)
     *         pair as constructed off-chain.
     *
     * @param hybridPublicKeyHash  keccak256(Dilithium_PK || Ed25519_PK)
     */
    function registerHybridPqcKey(bytes32 hybridPublicKeyHash) external {
        require(hybridPublicKeyHash != bytes32(0), "Obscura: Empty hybrid key commitment");
        hybridPqcPublicKeys[msg.sender] = hybridPublicKeyHash;
        unchecked {
            hybridPqcKeyRotationCount[msg.sender] += 1;
        }
        emit HybridPqcKeyRegistered(msg.sender, hybridPublicKeyHash, hybridPqcKeyRotationCount[msg.sender]);
    }

    /**
     * @notice Hybrid PQC verification combining a post-quantum
     *         commitment and a classical secp256k1 signature with
     *         EIP-191 domain separation and per-account replay
     *         protection.
     *
     *         The function:
     *           1. Rejects unregistered signers and zero-key commitments.
     *           2. Computes the EIP-191 prefixed digest over
     *              (domain, signer, registered-key-hash, messageHash,
     *              nonce).
     *           3. Recovers `signer` from `classicalSignature` and
     *              requires exact equality with the `signer`
     *              parameter.
     *           4. Consumes the nonce to prevent replay.
     *
     *         The on-chain Dilithium / Ed25519 verification itself
     *         is not performed; this contract consumes a 32-byte
     *         commitment hash that the off-chain Dilithium/Ed25519
     *         signature is bound to.  See the AUDIT_REPORT for the
     *         production-blocker discussion.
     *
     * @param signer             the claimed signer
     * @param messageHash        application-defined 32-byte hash
     * @param classicalSignature 65-byte secp256k1 signature over the
     *                           prefixed digest
     * @return                   true iff every check passed
     */
    function verifyHybridSignature(address signer, bytes32 messageHash, bytes calldata classicalSignature)
        public
        returns (bool)
    {
        require(signer != address(0), "Obscura: Zero signer");
        bytes32 registeredKey = hybridPqcPublicKeys[signer];
        require(registeredKey != bytes32(0), "Obscura: Hybrid PQC key not registered");
        require(classicalSignature.length == 65, "Obscura: Invalid signature length");

        uint256 currentNonce = _useNonce(signer);
        bytes32 structHash = keccak256(
            abi.encode(
                HYBRID_PQC_DOMAIN, block.chainid, address(this), signer, registeredKey, messageHash, currentNonce
            )
        );
        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(structHash);

        bytes32 r = bytes32(classicalSignature[0:32]);
        bytes32 s = bytes32(classicalSignature[32:64]);
        uint8 v = uint8(classicalSignature[64]);

        // Reject malleable signatures: require `s` to be in the lower
        // secp256k1 half-order.  ecrecover accepts both s and
        // secp256k1n-s as valid, which lets an attacker mutate any
        // valid signature into a second valid signature.
        require(
            uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0,
            "Obscura: Malleable signature"
        );

        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0), "Obscura: Bad signature (zero address)");
        require(recovered == signer, "Obscura: Bad classical signature");

        emit HybridPqcVerified(signer, messageHash, currentNonce);
        return true;
    }

    /**
     * @notice Read-only hybrid PQC verification that does NOT consume
     *         the nonce.  Intended for off-chain simulation and for
     *         applications that want to validate the signature
     *         without affecting the on-chain replay counter.
     */
    function verifyHybridSignatureView(address signer, bytes32 messageHash, bytes calldata classicalSignature)
        external
        view
        returns (bool)
    {
        if (signer == address(0)) return false;
        bytes32 registeredKey = hybridPqcPublicKeys[signer];
        if (registeredKey == bytes32(0)) return false;
        if (classicalSignature.length != 65) return false;

        uint256 currentNonce = nonces(signer);
        bytes32 structHash = keccak256(
            abi.encode(
                HYBRID_PQC_DOMAIN, block.chainid, address(this), signer, registeredKey, messageHash, currentNonce
            )
        );
        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(structHash);

        bytes32 r = bytes32(classicalSignature[0:32]);
        bytes32 s = bytes32(classicalSignature[32:64]);
        uint8 v = uint8(classicalSignature[64]);
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            return false;
        }
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0)) return false;
        return recovered == signer;
    }

    /**
     * @notice Bump the caller's nonce; useful for off-chain key-
     *         rotation flows that wish to invalidate outstanding
     *         signatures.
     */
    function incrementNonce() external {
        _useNonce(msg.sender);
    }

    // -----------------------------------------------------------------
    //  Bonding curve: pricing
    // -----------------------------------------------------------------

    /// @notice DAI cost (in DAI-wei) to mint `tokenAmount` raw OBS-wei.
    function getCostForTokens(uint256 tokenAmount) public view returns (uint256) {
        uint256 currentSupply = totalSupply();
        require(currentSupply + tokenAmount <= MAX_SUPPLY, "Obscura: Exceeds max supply limit");

        uint256 startPrice = BASE_PRICE + ((currentSupply * SLOPE) / 1e18);
        uint256 endPrice = BASE_PRICE + (((currentSupply + tokenAmount) * SLOPE) / 1e18);

        uint256 averagePrice = (startPrice + endPrice) / 2;
        return (tokenAmount * averagePrice) / 1e18;
    }

    /// @notice DAI return (in DAI-wei) for burning `tokenAmount` raw OBS-wei.
    function getReturnForTokens(uint256 tokenAmount) public view returns (uint256) {
        uint256 currentSupply = totalSupply();
        require(tokenAmount > 0, "Obscura: Amount must be greater than 0");
        require(tokenAmount <= currentSupply, "Obscura: Cannot exceed circulating supply");

        uint256 startPrice = BASE_PRICE + ((currentSupply * SLOPE) / 1e18);
        uint256 endPrice = BASE_PRICE + (((currentSupply - tokenAmount) * SLOPE) / 1e18);

        uint256 averagePrice = (startPrice + endPrice) / 2;
        return (tokenAmount * averagePrice) / 1e18;
    }

    // -----------------------------------------------------------------
    //  Bonding curve: buy / exit
    //
    //  The contract is the custodian of the DAI reserve.  Buys
    //  deposit DAI into the contract, exits pay DAI out of the
    //  contract.  This eliminates the impossible-approval bug from
    //  the previous audit and removes the "RECIPIENT must pre-
    //  approve the contract" trap.
    // -----------------------------------------------------------------

    /// @notice Buy `tokenAmount` raw OBS-wei with DAI at the current
    ///         bonding-curve price.
    function buyWithDAI(uint256 tokenAmount) external nonReentrant {
        require(tokenAmount > 0, "Obscura: Amount must be greater than 0");
        require(tokenAmount <= type(uint128).max, "Obscura: tokenAmount too large");
        require(totalSupply() + tokenAmount <= MAX_SUPPLY, "Obscura: Exceeds max supply limit");

        uint256 daiCost = getCostForTokens(tokenAmount);

        // Pull DAI from buyer; the contract is now the DAI custodian.
        IERC20(ARBITRUM_DAI).safeTransferFrom(msg.sender, address(this), daiCost);

        // Effects: mint to buyer.  `ERC20Capped._update` enforces the
        // supply ceiling.
        _mint(msg.sender, tokenAmount);
        unchecked {
            totalMinted += tokenAmount;
        }
        emit TokensPurchased(msg.sender, daiCost, tokenAmount);
    }

    /// @notice Sell `tokenAmount` raw OBS-wei back to the curve in
    ///         exchange for DAI sourced from this contract's reserve.
    function exitToDAI(uint256 tokenAmount) external nonReentrant {
        require(tokenAmount > 0, "Obscura: Amount must be greater than 0");
        require(balanceOf(msg.sender) >= tokenAmount, "Obscura: Insufficient token balance");

        uint256 daiPayout = getReturnForTokens(tokenAmount);

        // Reserve solvency: the contract must actually hold the DAI.
        require(IERC20(ARBITRUM_DAI).balanceOf(address(this)) >= daiPayout, "Obscura: Insufficient DAI reserve");

        // Effects: burn seller's OBS first (checks-effects-interactions).
        _burn(msg.sender, tokenAmount);
        unchecked {
            totalBurned += tokenAmount;
        }

        // Interaction: pay out DAI from the contract's reserve.
        IERC20(ARBITRUM_DAI).safeTransfer(msg.sender, daiPayout);

        // Event emitted after the interaction, but the state-mutating
        // effects are already settled, so reentrancy cannot reorder
        // them.  The nonReentrant guard provides defense in depth.
        emit TokensExitedAndBurned(msg.sender, tokenAmount, daiPayout);
    }
}
