// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/ObscuraProtocol.sol";
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract MockDAI is ERC20 {
    constructor() ERC20("Dai Stablecoin", "DAI") {
        _mint(msg.sender, 100_000_000_000 * 1e18);
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

contract ObscuraTest is Test {
    Obscura public token;
    MockDAI public mockDai;

    address public user = address(0x123);
    address public user2 = address(0x456);
    address public recipient = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
    address constant ARBITRUM_DAI = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;

    function setUp() public {
        mockDai = new MockDAI();
        vm.etch(ARBITRUM_DAI, address(mockDai).code);

        token = new Obscura();
        MockDAI(ARBITRUM_DAI).mint(user, 10_000_000_000 * 1e18);
    }

    function test_InitialState() public view {
        assertEq(token.totalSupply(), 100_000_000_000 * 1e18);
        assertEq(token.balanceOf(recipient), 100_000_000_000 * 1e18);
        assertEq(token.MAX_SUPPLY(), 1_000_000_000_000 * 1e18);
    }

    function test_DecentralizedPublicMintWithDAI() public {
        uint256 buyAmount = 1_000_000 * 1e18;
        uint256 cost = token.getCostForTokens(buyAmount);

        vm.startPrank(user);
        MockDAI(ARBITRUM_DAI).approve(address(token), cost);
        token.buyWithDAI(buyAmount);
        vm.stopPrank();

        assertEq(token.balanceOf(user), buyAmount);
        assertEq(MockDAI(ARBITRUM_DAI).balanceOf(recipient), cost);
    }

    function test_RevertWhenExceedingMaxSupply() public {
        uint256 excessAmount = 900_000_000_001 * 1e18;
        
        vm.expectRevert("Obscura: Exceeds max supply limit");
        token.getCostForTokens(excessAmount);
    }

    function test_BurnFeeOnTransfer() public {
        uint256 buyAmount = 1_000_000 * 1e18;
        uint256 cost = token.getCostForTokens(buyAmount);

        vm.startPrank(user);
        MockDAI(ARBITRUM_DAI).approve(address(token), cost);
        token.buyWithDAI(buyAmount);
        
        // Transfer to user2 (non-exempt -> non-exempt triggers 0.50% fee)
        token.transfer(user2, 100_000 * 1e18);
        vm.stopPrank();

        // 0.5% of 100,000 = 500 burned; user2 receives 99,500
        assertEq(token.balanceOf(user2), 99_500 * 1e18);
    }

    function test_FeeExemption() public {
        token.setFeeExempt(user, true);
        
        uint256 buyAmount = 1_000_000 * 1e18;
        uint256 cost = token.getCostForTokens(buyAmount);

        vm.startPrank(user);
        MockDAI(ARBITRUM_DAI).approve(address(token), cost);
        token.buyWithDAI(buyAmount);
        
        // Exempt sender -> 0% fee charged
        token.transfer(user2, 100_000 * 1e18);
        vm.stopPrank();

        assertEq(token.balanceOf(user2), 100_000 * 1e18);
    }
}
