// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

contract Obscura is ERC20, Ownable {
    uint256 public constant MAX_SUPPLY = 1_000_000_000_000 * 1e18; // 1 Trillion
    uint256 public constant INITIAL_MINT = 100_000_000_000 * 1e18; // 100 Billion
    
    address public constant RECIPIENT = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
    address public constant ARBITRUM_DAI = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;

    // Linear Bonding Curve Parameters
    uint256 public constant BASE_PRICE = 1e12; // Base price factor
    uint256 public constant SLOPE = 1e6;       // Price escalation factor per token

    mapping(address => bool) private _isFeeExempt;
    uint256 public transferFeeBps = 50; // 0.5% burn fee

    event TokensPurchased(address indexed buyer, uint256 daiSpent, uint256 tokensMinted);
    event FeeExemptionSet(address indexed account, bool isExempt);
    event TransferFeeUpdated(uint256 newFeeBps);

    constructor() ERC20("Obscura", "OBS") Ownable(msg.sender) {
        // Initial 100 Billion mint to recipient
        _mint(RECIPIENT, INITIAL_MINT);
        
        _isFeeExempt[RECIPIENT] = true;
        _isFeeExempt[msg.sender] = true;
    }

    /**
     * @notice Calculates DAI cost for a specific token amount based on current supply.
     */
    function getCostForTokens(uint256 tokenAmount) public view returns (uint256) {
        uint256 currentSupply = totalSupply();
        require(currentSupply + tokenAmount <= MAX_SUPPLY, "Obscura: Exceeds max supply limit");

        // Integral cost calculation for linear curve: Price = Base + (Supply * Slope)
        uint256 startPrice = BASE_PRICE + ((currentSupply * SLOPE) / 1e18);
        uint256 endPrice = BASE_PRICE + (((currentSupply + tokenAmount) * SLOPE) / 1e18);
        
        uint256 averagePrice = (startPrice + endPrice) / 2;
        return (tokenAmount * averagePrice) / 1e18;
    }

    /**
     * @notice Decentralized, permissionless public minting function.
     * @dev Anyone can buy tokens by approving DAI to this contract.
     */
    function buyWithDAI(uint256 tokenAmount) external {
        require(tokenAmount > 0, "Obscura: Amount must be greater than 0");
        
        uint256 daiCost = getCostForTokens(tokenAmount);
        
        // Transfer DAI from buyer to recipient
        bool success = IERC20(ARBITRUM_DAI).transferFrom(msg.sender, RECIPIENT, daiCost);
        require(success, "Obscura: DAI transfer failed");

        _mint(msg.sender, tokenAmount);
        emit TokensPurchased(msg.sender, daiCost, tokenAmount);
    }

    function setFeeExempt(address account, bool exempt) external onlyOwner {
        _isFeeExempt[account] = exempt;
        emit FeeExemptionSet(account, exempt);
    }

    function setTransferFeeBps(uint256 feeBps) external onlyOwner {
        require(feeBps <= 500, "Obscura: Fee cannot exceed 5%");
        transferFeeBps = feeBps;
        emit TransferFeeUpdated(feeBps);
    }

    function isFeeExempt(address account) external view returns (bool) {
        return _isFeeExempt[account];
    }

    function _update(address sender, address recipient, uint256 amount) internal override {
        if (sender == address(0) || recipient == address(0) || _isFeeExempt[sender] || _isFeeExempt[recipient] || transferFeeBps == 0) {
            super._update(sender, recipient, amount);
            return;
        }

        uint256 burnAmount = (amount * transferFeeBps) / 10000;
        uint256 sendAmount = amount - burnAmount;

        if (burnAmount > 0) {
            super._update(sender, address(0), burnAmount);
        }
        super._update(sender, recipient, sendAmount);
    }
}
