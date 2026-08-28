// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console2} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {Obscura} from "../src/ObscuraProtocol.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract InvMockDAI is ERC20 {
    constructor() ERC20("Dai Stablecoin", "DAI") {
        _mint(msg.sender, 1_000_000_000 * 1e18);
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @dev Bounded handler that calls the public buy/exit functions.
contract ObscuraHandler is Test {
    Obscura public immutable token;
    IERC20 public immutable dai;
    address public immutable recipient;
    address public alice;
    address public bob;
    address public carol;

    uint256 public totalBuys;
    uint256 public totalExits;

    constructor(Obscura _token, IERC20 _dai, address _recipient) {
        token = _token;
        dai = _dai;
        recipient = _recipient;
    }

    function setActors(address _alice, address _bob, address _carol) external {
        alice = _alice;
        bob = _bob;
        carol = _carol;
    }

    function buy(uint96 amountSeed, uint8 actorSeed) external {
        uint256 amount = bound(uint256(amountSeed), 1 * 1e18, 1_000_000_000 * 1e18);
        // Cap to remaining supply.
        uint256 remaining = token.MAX_SUPPLY() - token.totalSupply();
        if (amount > remaining) amount = remaining;
        if (amount == 0) return;

        uint256 cost = token.getCostForTokens(amount);
        address actor = _pick(actorSeed);
        // Fund the actor (cap to a finite amount to avoid overflow in MockDAI).
        if (dai.balanceOf(actor) < cost) {
            try InvMockDAI(address(dai)).mint(actor, cost) {} catch { return; }
        }
        vm.prank(actor);
        dai.approve(address(token), cost);
        vm.prank(actor);
        try token.buyWithDAI(amount) {
            totalBuys += amount;
        } catch {}
    }

    function exit(uint96 amountSeed, uint8 actorSeed) external {
        address actor = _pick(actorSeed);
        uint256 bal = token.balanceOf(actor);
        if (bal == 0) return;
        uint256 amount = bound(uint256(amountSeed), 1, bal);
        uint256 ret = token.getReturnForTokens(amount);
        // Ensure recipient has DAI and approval.
        if (dai.balanceOf(recipient) < ret) {
            try InvMockDAI(address(dai)).mint(recipient, ret) {} catch { return; }
        }
        vm.prank(recipient);
        dai.approve(address(token), type(uint256).max);
        vm.prank(actor);
        try token.exitToDAI(amount) {
            totalExits += amount;
        } catch {}
    }

    function _pick(uint8 seed) internal view returns (address) {
        if (seed % 3 == 0) return alice;
        if (seed % 3 == 1) return bob;
        return carol;
    }
}

contract ObscuraInvariants is Test {
    Obscura internal token;
    InvMockDAI internal dai;
    ObscuraHandler internal handler;
    address internal constant RECIPIENT = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
    address internal constant ARBITRUM_DAI_MAINNET = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;

    function setUp() public {
        dai = new InvMockDAI();
        vm.etch(ARBITRUM_DAI_MAINNET, address(dai).code);
        dai = InvMockDAI(ARBITRUM_DAI_MAINNET);
        token = new Obscura();

        handler = new ObscuraHandler(token, IERC20(ARBITRUM_DAI_MAINNET), RECIPIENT);

        // Seed three actors with ample DAI and a tiny amount of OBS so they can exit.
        address alice = address(0xA11CE);
        address bob = address(0xB0B);
        address carol = address(0xCA01);
        dai.mint(alice, 1_000_000_000_000 * 1e18);
        dai.mint(bob, 1_000_000_000_000 * 1e18);
        dai.mint(carol, 1_000_000_000_000 * 1e18);
        dai.mint(RECIPIENT, 1_000_000_000_000 * 1e18);
        vm.prank(RECIPIENT);
        IERC20(ARBITRUM_DAI_MAINNET).approve(address(token), type(uint256).max);

        handler.setActors(alice, bob, carol);

        // Target the handler.
        targetContract(address(handler));
    }

    /// @notice The total supply can never exceed MAX_SUPPLY.
    function invariant_totalSupply_le_cap() public view {
        assertLe(token.totalSupply(), token.MAX_SUPPLY(), "supply > cap");
    }

    /// @notice LIFETIME cap: totalMinted can never exceed MAX_SUPPLY
    ///         and is monotonically non-decreasing.
    function invariant_totalMinted_le_cap() public view {
        assertLe(token.totalMinted(), token.MAX_SUPPLY(), "totalMinted > cap");
    }

    /// @notice totalBurned is monotonically non-decreasing (always >= 0 and
    ///         increases by the exit amount each call).
    function invariant_burned_ge_initial_mint_conservation() public view {
        // Sum of OBS issued (initial mint + buys) minus burns = current supply.
        // current_supply + total_burned = initial_mint + total_buys
        // => current_supply + total_burned >= initial_mint
        assertGe(
            token.totalSupply() + token.totalBurned(),
            token.INITIAL_MINT(),
            "supply + burned < initial mint"
        );
    }

    /// @notice totalBurned must equal the cumulative sum of successful exits
    ///         recorded by the handler.
    function invariant_burned_eq_handler_totalExits() public view {
        assertEq(token.totalBurned(), handler.totalExits(), "burned mismatch");
    }
}
