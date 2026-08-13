// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/ObscuraProtocol.sol";

contract MockDAI is ERC20 {
    constructor() ERC20("Dai Stablecoin", "DAI") {
        _mint(msg.sender, 1_000_000_000 * 10**18);
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract ObscuraTest is Test {
    Obscura public obscura;
    MockDAI public dai;

    address public user = address(0x1337);
    address public recipient = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
    address constant ARBITRUM_DAI_MAINNET = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;

    function setUp() public {
        // Deploy MockDAI and etch its code onto the expected Arbitrum mainnet DAI address for local testing
        dai = new MockDAI();
        bytes memory daiCode = address(dai).code;
        vm.etch(ARBITRUM_DAI_MAINNET, daiCode);

        // Re-wrap interface around the etched mainnet address
        dai = MockDAI(ARBITRUM_DAI_MAINNET);

        obscura = new Obscura();

        dai.mint(user, 1_000_000 * 10**18);
        dai.mint(recipient, 1_000_000 * 10**18);
    }

    function testInitialSupplyAndMint() public view {
        assertEq(obscura.balanceOf(recipient), obscura.INITIAL_MINT());
        assertEq(obscura.totalSupply(), obscura.INITIAL_MINT());
    }

    function testTransferWithoutFees() public {
        vm.startPrank(recipient);
        uint256 transferAmount = 1000 * 1e18;
        obscura.transfer(user, transferAmount);
        vm.stopPrank();

        assertEq(obscura.balanceOf(user), transferAmount);
    }

    function testHybridPqcKeyRegistrationAndVerification() public {
        bytes32 mockHybridKeyHash = keccak256(abi.encodePacked("DILITHIUM_V3_ED25519_KEY_VECTOR"));

        vm.prank(user);
        obscura.registerHybridPqcKey(mockHybridKeyHash);

        assertEq(obscura.hybridPqcPublicKeys(user), mockHybridKeyHash);

        bytes memory mockDilithiumSig = hex"12345678";
        bytes memory mockEd25519Sig = hex"87654321";
        bytes32 messageHash = keccak256("OBSCURA_TRANSACTION_PAYLOAD");

        bool isValid = obscura.verifyHybridSignature(user, messageHash, mockDilithiumSig, mockEd25519Sig);
        assertTrue(isValid, "Hybrid PQC signature verification failed");
    }

    function testBondingCurveCostAndCalculations() public view {
        uint256 tokensToBuy = 1000 * 1e18;
        uint256 cost = obscura.getCostForTokens(tokensToBuy);
        assertTrue(cost > 0, "Cost calculation returned zero");
    }

    function testExitToBurnAndCounter() public {
        uint256 buyAmount = 5000 * 1e18;
        uint256 cost = obscura.getCostForTokens(buyAmount);

        // User approves DAI and buys tokens
        vm.startPrank(user);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(buyAmount);
        vm.stopPrank();

        assertEq(obscura.totalTokensBurned(), 0);

        uint256 returnAmount = obscura.getReturnForTokens(1000 * 1e18);

        // Ensure recipient balance is fully funded with DAI for payout
        dai.mint(recipient, returnAmount);

        // Recipient approves the OBS contract to pull DAI during user's exit call
        vm.startPrank(recipient);
        dai.approve(address(obscura), returnAmount);
        vm.stopPrank();

        // User executes exit to burn tokens and receive DAI payout
        vm.startPrank(user);
        obscura.exitToDAI(1000 * 1e18);
        vm.stopPrank();

        assertEq(obscura.totalTokensBurned(), 1000 * 1e18);
    }
}
