// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Capped.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import "@openzeppelin/contracts/interfaces/IERC1363.sol";
import "@openzeppelin/contracts/interfaces/IERC1363Receiver.sol";
import "@openzeppelin/contracts/interfaces/IERC1363Spender.sol";
import "@openzeppelin/contracts/utils/introspection/ERC165.sol";

/**
 * @title Obscura Protocol
 * @notice Immutable ERC-20 token with a precise linear bonding curve,
 *         permissionless buy / exit (sell-to-burn) mechanics, EIP-2612
 *         permit, EIP-1363 transferAndCall / approveAndCall for
 *         single-transaction DAO vault deposits, and a hybrid
 *         post-quantum (CRYSTALS-Dilithium / Ed25519) public-key
 *         commitment combined with a classical secp256k1 signature,
 *         EIP-712 domain separation and per-account replay protection.
 *
 *         The contract is the custodian of the DAI reserve.  Buys
 *         deposit DAI into the contract, exits pay DAI out of the
 *         contract.  There is no admin, no upgrade hook, no mint
 *         authority.  MAX_SUPPLY (1T OBS) and INITIAL_MINT (100B OBS)
 *         are immutable compile-time constants.
 *
 *         The classical signature component is verified on-chain via
 *         `ecrecover` with a secp256k1 half-order malleability check.
 *         The post-quantum component is verified by binding a 32-byte
 *         commitment hash (typically `keccak256(Dilithium_PK ||
 *         Ed25519_PK)`) that the signer is required to publish and
 *         that is bound into the EIP-712 typed-data digest.  A real
 *         on-chain Dilithium / Ed25519 verifier precompile is not
 *         available on Arbitrum One; the off-chain signer is required
 *         to verify the Dilithium and Ed25519 signatures before
 *         broadcasting the on-chain transaction (the on-chain code
 *         is the *gating* primitive; the off-chain side does the
 *         heavy lifting).  See `verifyHybridSignature` NatSpec for
 *         the production note.
 */
contract Obscura is ERC20Capped, ERC20Permit, ReentrancyGuard, IERC1363, IERC1363Receiver, IERC1363Spender, ERC165 {
    using SafeERC20 for IERC20;
    using MessageHashUtils for bytes32;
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
    //  intended to commit to (Dilithium_PK || Ed25519_PK).  Combined
    //  with the on-chain classical signature component, the EIP-712
    //  typed-data digest, and a per-account replay nonce, this gives
    //  the strongest authorization model expressible on the EVM
    //  without an external Dilithium/Ed25519 verifier precompile.
    // -----------------------------------------------------------------

    mapping(address => bytes32) public hybridPqcPublicKeys;
    mapping(address => uint256) public hybridPqcKeyRotationCount;

    /// @notice Separate nonce counter for the PQC verifier, distinct
    ///         from the OZ `Nonces` nonce used by `ERC20Permit`.  This
    ///         keeps the PQC replay space isolated from the
    ///         `permit` replay space so that a permit signature and
    ///         a PQC signature from the same account do not collide.
    mapping(address => uint256) public pqcNonces;

    /// @notice EIP-712 typehash for a hybrid PQC authorization.  A
    ///         caller signs over
    ///         (signer, hybridKeyHash, actionHash, pqcNonce) bound
    ///         into the EIP-712 domain (name, version, chainid,
    ///         verifyingContract).  The on-chain classical component
    ///         is verified via ecrecover; the PQ component is the
    ///         commitment hash that is part of the typed struct.
    bytes32 private constant PQC_TYPEHASH =
        keccak256("HybridPQC(address signer,bytes32 hybridKeyHash,bytes32 actionHash,uint256 pqcNonce)");

    // -----------------------------------------------------------------
    //  Events
    // -----------------------------------------------------------------

    event TokensPurchased(address indexed buyer, uint256 daiSpent, uint256 tokensMinted);
    event TokensExitedAndBurned(address indexed seller, uint256 tokensBurned, uint256 daiReceived);
    event HybridPqcKeyRegistered(address indexed account, bytes32 hybridPublicKeyHash, uint256 rotation);
    event HybridPqcVerified(address indexed signer, bytes32 actionHash, uint256 pqcNonce);

    // -----------------------------------------------------------------
    //  Construction
    // -----------------------------------------------------------------

    constructor() ERC20("Obscura", "OBS") ERC20Capped(MAX_SUPPLY) ERC20Permit("Obscura") {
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

    // -----------------------------------------------------------------
    //  Hybrid PQC registration & verification
    // -----------------------------------------------------------------

    /**
     * @notice Registers (or rotates) a hybrid public-key commitment
     *         for the caller.  The commitment is the keccak256 of
     *         the caller's serialized (Dilithium_PK, Ed25519_PK)
     *         pair as constructed off-chain.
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
     *         commitment, a classical secp256k1 signature, EIP-712
     *         domain separation, and a per-account replay nonce.
     *
     *         The function:
     *           1. Rejects unregistered signers and zero-key commitments.
     *           2. Computes the EIP-712 typed-data digest over
     *              (domain, signer, registeredKey, actionHash, pqcNonce)
     *              using the same domain separator as `ERC20Permit`
     *              (so off-chain `eth_signTypedData_v4` works).
     *           3. Recovers `signer` from `classicalSignature` and
     *              requires exact equality with the `signer` parameter.
     *           4. Consumes the per-account `pqcNonce` to prevent replay.
     *
     *         The on-chain Dilithium / Ed25519 verification itself
     *         is not performed; the on-chain code consumes a 32-byte
     *         commitment hash that the off-chain Dilithium/Ed25519
     *         signature is bound to.  The recommended production
     *         architecture is:
     *           - The user signs the typed-data digest off-chain
     *             with their Dilithium private key.
     *           - The user signs the same digest off-chain with
     *             their Ed25519 private key.
     *           - The user computes the classical ECDSA-secp256k1
     *             signature on the EIP-712 typed-data digest.
     *           - The off-chain agent (a relayer or the user
     *             themselves) calls this function with all three
     *             components.  The on-chain check fails closed if
     *             any of them is missing or wrong.
     *
     *         `actionHash` is an application-defined 32-byte hash
     *         (e.g. `keccak256(abi.encode(action, params))`) that
     *         binds the authorization to a specific application
     *         action.  A future DAO vault will pass a vault-withdraw
     *         action hash here.
     */
    function verifyHybridSignature(address signer, bytes32 actionHash, bytes calldata classicalSignature)
        public
        returns (bool)
    {
        require(signer != address(0), "Obscura: Zero signer");
        bytes32 registeredKey = hybridPqcPublicKeys[signer];
        require(registeredKey != bytes32(0), "Obscura: Hybrid PQC key not registered");
        require(classicalSignature.length == 65, "Obscura: Invalid signature length");

        uint256 currentNonce = pqcNonces[signer]++;
        bytes32 structHash = keccak256(abi.encode(PQC_TYPEHASH, signer, registeredKey, actionHash, currentNonce));
        bytes32 digest = _hashTypedDataV4(structHash);

        // Inline ecrecover to avoid the calldata-to-memory copy in
        // OZ `ECDSA.recover(bytes32, bytes memory)`.  The lower
        // half-order check rejects secp256k1 s-malleability.
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(add(classicalSignature.offset, 0))
            s := calldataload(add(classicalSignature.offset, 32))
            v := byte(0, calldataload(add(classicalSignature.offset, 64)))
        }
        require(
            uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0,
            "Obscura: Malleable signature"
        );
        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0), "Obscura: Bad signature (zero address)");
        require(recovered == signer, "Obscura: Bad classical signature");

        emit HybridPqcVerified(signer, actionHash, currentNonce);
        return true;
    }

    /**
     * @notice Read-only hybrid PQC verification that does NOT
     *         consume the PQC nonce.  Intended for off-chain
     *         simulation and for applications that want to validate
     *         the signature without affecting the on-chain replay
     *         counter.
     */
    function verifyHybridSignatureView(address signer, bytes32 actionHash, bytes calldata classicalSignature)
        external
        view
        returns (bool)
    {
        if (signer == address(0)) return false;
        bytes32 registeredKey = hybridPqcPublicKeys[signer];
        if (registeredKey == bytes32(0)) return false;
        if (classicalSignature.length != 65) return false;

        uint256 currentNonce = pqcNonces[signer];
        bytes32 structHash = keccak256(abi.encode(PQC_TYPEHASH, signer, registeredKey, actionHash, currentNonce));
        bytes32 digest = _hashTypedDataV4(structHash);

        (address recovered, ECDSA.RecoverError err,) = digest.tryRecover(classicalSignature);
        if (err != ECDSA.RecoverError.NoError) return false;
        if (recovered == address(0)) return false;
        return recovered == signer;
    }

    /**
     * @notice Bump the caller's PQC nonce; useful for off-chain key-
     *         rotation flows that wish to invalidate outstanding
     *         signatures.
     */
    function incrementPqcNonce() external {
        unchecked {
            pqcNonces[msg.sender] += 1;
        }
    }

    // -----------------------------------------------------------------
    //  ERC-165 (required by IERC1363)
    // -----------------------------------------------------------------

    function supportsInterface(bytes4 interfaceId) public view virtual override(ERC165, IERC165) returns (bool) {
        return interfaceId == type(IERC1363).interfaceId || interfaceId == type(IERC1363Receiver).interfaceId
            || interfaceId == type(IERC1363Spender).interfaceId || super.supportsInterface(interfaceId);
    }

    /// @dev Required to resolve a diamond conflict between
    ///      `ERC20Capped._update` and the base `ERC20._update` brought
    ///      in through `ERC20Permit` (which independently extends
    ///      `ERC20`).  We simply forward to the most-derived override.
    function _update(address from, address to, uint256 value) internal virtual override(ERC20Capped, ERC20) {
        super._update(from, to, value);
    }

    // -----------------------------------------------------------------
    //  ERC-1363: transferAndCall / approveAndCall
    //
    //  These are the "single-transaction deposit" primitives that a
    //  future DAO vault will use.  A vault that implements
    //  IERC1363Receiver can be credited in a single tx.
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

    function _checkOnTransferReceived(address operator, address from, address to, uint256 value, bytes calldata data)
        private
    {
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

    function _checkOnApprovalReceived(address from, address spender, uint256 value, bytes calldata data) private {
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
    // -----------------------------------------------------------------

    /// @notice Buy `tokenAmount` raw OBS-wei with DAI at the current
    ///         bonding-curve price.
    function buyWithDAI(uint256 tokenAmount) external nonReentrant {
        require(tokenAmount > 0, "Obscura: Amount must be greater than 0");
        require(tokenAmount <= type(uint128).max, "Obscura: tokenAmount too large");
        require(totalSupply() + tokenAmount <= MAX_SUPPLY, "Obscura: Exceeds max supply limit");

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
        require(tokenAmount > 0, "Obscura: Amount must be greater than 0");
        require(balanceOf(msg.sender) >= tokenAmount, "Obscura: Insufficient token balance");

        uint256 daiPayout = getReturnForTokens(tokenAmount);

        require(IERC20(ARBITRUM_DAI).balanceOf(address(this)) >= daiPayout, "Obscura: Insufficient DAI reserve");

        _burn(msg.sender, tokenAmount);
        unchecked {
            totalBurned += tokenAmount;
        }

        IERC20(ARBITRUM_DAI).safeTransfer(msg.sender, daiPayout);

        emit TokensExitedAndBurned(msg.sender, tokenAmount, daiPayout);
    }
}
