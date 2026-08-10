// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract Obscura is ERC20, Ownable {
    uint256 public constant MAX_SUPPLY = 1_000_000_000_000 * 1e18;
    uint256 public constant BURN_FEE_BPS = 50; // 0.5%

    string public tokenURI;
    mapping(address => bool) public isFeeExempt;

    event TokenURIUpdated(string newURI);
    event FeeExemptionSet(address indexed account, bool isExempt);

    constructor(
        address initialOwner, 
        string memory _initialTokenURI
    ) ERC20("Obscura", "OBS") Ownable(initialOwner) {
        tokenURI = _initialTokenURI;
        isFeeExempt[initialOwner] = true;
        isFeeExempt[address(this)] = true;
    }

    function setTokenURI(string memory _newTokenURI) external onlyOwner {
        tokenURI = _newTokenURI;
        emit TokenURIUpdated(_newTokenURI);
    }

    function setFeeExempt(address account, bool exempt) external onlyOwner {
        isFeeExempt[account] = exempt;
        emit FeeExemptionSet(account, exempt);
    }

    function mint(address to, uint256 amount) external onlyOwner {
        require(totalSupply() + amount <= MAX_SUPPLY, "Obscura: Exceeds MAX_SUPPLY");
        _mint(to, amount);
    }

    function _update(address from, address to, uint256 value) internal override {
        if (from == address(0) || to == address(0) || isFeeExempt[from] || isFeeExempt[to]) {
            super._update(from, to, value);
            return;
        }

        uint256 burnAmount = (value * BURN_FEE_BPS) / 10000;
        uint256 sendAmount = value - burnAmount;

        if (burnAmount > 0) {
            _burn(from, burnAmount);
        }
        super._update(from, to, sendAmount);
    }
}

contract ObscuraThresholdVault is ReentrancyGuard {
    IERC20 public immutable token;
    IERC20 public immutable dai;
    address public immutable bondingCurve;
    address public immutable recipientWallet;
    
    uint256 public constant UNLOCK_THRESHOLD_DAI = 9_000_000_000 * 1e18;
    bool public unlocked;

    event VaultUnlocked(uint256 daiBalance, uint256 tokensReleased);

    constructor(address _token, address _dai, address _bondingCurve, address _recipient) {
        token = IERC20(_token);
        dai = IERC20(_dai);
        bondingCurve = _bondingCurve;
        recipientWallet = _recipient;
    }

    function unlock() external nonReentrant {
        require(!unlocked, "ObscuraVault: Already unlocked");
        require(dai.balanceOf(bondingCurve) >= UNLOCK_THRESHOLD_DAI, "ObscuraVault: DAI target not reached");

        unlocked = true;
        uint256 balance = token.balanceOf(address(this));
        require(token.transfer(recipientWallet, balance), "ObscuraVault: Transfer failed");

        emit VaultUnlocked(UNLOCK_THRESHOLD_DAI, balance);
    }
}

contract ObscuraBondingCurve is ReentrancyGuard, Ownable {
    Obscura public immutable token;
    IERC20 public immutable dai;
    ObscuraThresholdVault public immutable vault;

    uint256 public constant INITIAL_VIRTUAL_SUPPLY = 100_000_000_000 * 1e18;
    
    uint256 public immutable basePrice;
    uint256 public immutable slope;

    address public constant RECIPIENT = 0xbe53702c6f57AF155410F883F38f92414D39E3d5;
    address public constant ARBITRUM_DAI = 0xDA10009cBd5D07dd0CeCC66161FC93D7c9000da1;

    event OBSPurchased(address indexed buyer, uint256 daiSpent, uint256 obsMinted);

    constructor(
        uint256 _basePrice, 
        uint256 _slope,
        string memory _ipfsTokenURI
    ) Ownable(msg.sender) {
        dai = IERC20(ARBITRUM_DAI);
        basePrice = _basePrice;
        slope = _slope;

        Obscura _token = new Obscura(address(this), _ipfsTokenURI);
        token = _token;

        ObscuraThresholdVault _vault = new ObscuraThresholdVault(
            address(_token), 
            ARBITRUM_DAI, 
            address(this), 
            RECIPIENT
        );
        vault = _vault;

        _token.setFeeExempt(address(this), true);
        _token.setFeeExempt(address(_vault), true);

        _token.mint(RECIPIENT, 1_000_000_000 * 1e18);
        _token.mint(address(_vault), 99_000_000_000 * 1e18);
    }

    function getCostForTokens(uint256 tokenAmount) public view returns (uint256) {
        uint256 currentSupply = token.totalSupply();
        uint256 s1 = currentSupply < INITIAL_VIRTUAL_SUPPLY ? INITIAL_VIRTUAL_SUPPLY : currentSupply;
        uint256 s2 = s1 + tokenAmount;

        uint256 baseCost = (basePrice * tokenAmount) / 1e18;
        uint256 curveCost = (slope * ((s2 * s2) - (s1 * s1))) / (2 * 1e36);

        return baseCost + curveCost;
    }

    function buyTokens(uint256 tokenAmount) external nonReentrant {
        uint256 daiRequired = getCostForTokens(tokenAmount);
        require(dai.transferFrom(msg.sender, address(this), daiRequired), "ObscuraCurve: DAI transfer failed");
        
        token.mint(msg.sender, tokenAmount);
        emit OBSPurchased(msg.sender, daiRequired, tokenAmount);
    }
}
