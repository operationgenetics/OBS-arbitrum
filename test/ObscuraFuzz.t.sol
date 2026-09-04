// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/ObscuraProtocol.sol";
import {MockDAI} from "./ObscuraProtocol.t.sol";

/**
 * @title Property-based coverage for the supply accounting and the curve.
 *
 * @dev   Every other test in this repository picks its inputs by hand, and
 *        two real defects hid behind exactly that: `_integral` and
 *        `curveLiabilities` both truncated the mean price before scaling,
 *        and the unit tests passed because the chosen amounts happened to
 *        produce even price sums. These properties are the ones that must
 *        hold for *every* amount, so a future edit that reintroduces that
 *        class of error fails here instead of shipping.
 */
contract ObscuraFuzzTest is Test {
    Obscura internal obscura;
    MockDAI internal dai;

    address internal constant ARB_DAI = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;
    address internal constant RECIPIENT_ADDR = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
    address internal buyer = address(0xB0B);

    function setUp() public {
        MockDAI impl = new MockDAI();
        vm.etch(ARB_DAI, address(impl).code);
        dai = MockDAI(ARB_DAI);
        obscura = new Obscura(address(0));
        dai.mint(buyer, type(uint128).max);
    }

    /// @dev The exact integral of the price curve over [`lo`, `hi`], with
    ///      no intermediate rounding. Flooring the price at each endpoint
    ///      first turns the curve into a step function and breaks the
    ///      trapezoid identity across a split trade.
    function _integralNum(uint256 lo, uint256 hi, uint256 amount) internal pure returns (uint256) {
        return amount * ((2 * 1e12 * 1e18) + (1e6 * (lo + hi)));
    }

    /// @dev What a buyer is charged: the exact integral, rounded **up**.
    function _referenceCost(uint256 supply, uint256 amount) internal pure returns (uint256) {
        uint256 den = 2 * 1e18 * 1e18;
        return (_integralNum(supply, supply + amount, amount) + den - 1) / den;
    }

    function _buy(uint256 amount) internal returns (uint256 cost) {
        cost = obscura.getCostForTokens(amount);
        vm.startPrank(buyer);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(amount, cost);
        vm.stopPrank();
    }

    // -----------------------------------------------------------------
    //  The curve
    // -----------------------------------------------------------------

    /// @notice The quoted cost is the exact trapezoid, for any amount.
    function testFuzz_CostIsTheExactTrapezoid(uint96 raw) public view {
        uint256 amount = bound(uint256(raw), 1, 10_000_000_000 ether);
        assertEq(obscura.getCostForTokens(amount), _referenceCost(obscura.totalSupply(), amount));
    }

    /// @notice A buy followed immediately by an exit of the same size
    ///         integrates the same interval, so the only difference is the
    ///         rounding direction. It must always favour the reserve, and
    ///         by at most one DAI-wei. If this ever inverted, cycling
    ///         would extract value.
    function testFuzz_RoundTripCannotProfit(uint96 raw) public {
        uint256 amount = bound(uint256(raw), 1, 1_000_000_000 ether);
        uint256 cost = _buy(amount);
        uint256 back = obscura.getReturnForTokens(amount);
        assertLe(back, cost, "a round trip must never pay out more than it took in");
        assertLe(cost - back, 1, "and the spread must be rounding only");
    }

    /// @notice An exit can never return more DAI than the identical buy
    ///         cost - the one-sided version of the property above, and the
    ///         one that actually protects the reserve.
    function testFuzz_ExitNeverExceedsBuyCost(uint96 rawFirst, uint96 rawSecond) public {
        uint256 first = bound(uint256(rawFirst), 1, 500_000_000 ether);
        uint256 second = bound(uint256(rawSecond), 1, 500_000_000 ether);

        uint256 costFirst = _buy(first);
        uint256 costSecond = _buy(second);

        // Unwind in the opposite order to the way it was built up.
        assertLe(obscura.getReturnForTokens(second), costSecond, "exit must not out-pay its own buy");
        uint256 both = obscura.getReturnForTokens(first + second);
        assertLe(both, costFirst + costSecond, "unwinding must not out-pay the two buys");
    }

    /// @notice Price is non-decreasing in supply, so an identical purchase
    ///         never gets cheaper by waiting behind someone else's buy.
    function testFuzz_CostIsMonotonicInSupply(uint96 rawFront, uint96 rawAmount) public {
        uint256 amount = bound(uint256(rawAmount), 1 ether, 100_000_000 ether);
        uint256 front = bound(uint256(rawFront), 1 ether, 100_000_000 ether);

        uint256 before = obscura.getCostForTokens(amount);
        _buy(front);
        assertGe(obscura.getCostForTokens(amount), before, "cost must not fall as supply rises");
    }

    /// @notice `curveLiabilities()` is the integral over [0, supply], which
    ///         is exactly what redeeming the whole supply would pay. The
    ///         disclosed backing ratio is only meaningful if these agree.
    function testFuzz_LiabilitiesEqualFullRedemption(uint96 raw) public {
        uint256 amount = bound(uint256(raw), 1, 1_000_000_000 ether);
        _buy(amount);
        assertEq(obscura.curveLiabilities(), obscura.getReturnForTokens(obscura.totalSupply()));
    }

    /// @notice `quoteBuy` must agree with the price actually charged, or a
    ///         UI quotes one number and the wallet is debited another.
    function testFuzz_QuoteMatchesExecution(uint96 raw) public {
        uint256 amount = bound(uint256(raw), 1, 1_000_000_000 ether);
        (bool ok, uint256 quoted) = obscura.quoteBuy(amount);
        assertTrue(ok);

        uint256 daiBefore = dai.balanceOf(buyer);
        _buy(amount);
        assertEq(daiBefore - dai.balanceOf(buyer), quoted, "quote must equal the DAI actually taken");
        assertEq(obscura.balanceOf(buyer), amount);
    }

    // -----------------------------------------------------------------
    //  Supply accounting
    // -----------------------------------------------------------------

    /// @notice `totalMinted - totalBurned == totalSupply()` across an
    ///         arbitrary mix of buy, exit and burn.
    function testFuzz_SupplyAccountingHolds(uint96 rawBuy, uint96 rawExit, uint96 rawBurn) public {
        uint256 buyAmount = bound(uint256(rawBuy), 1 ether, 1_000_000_000 ether);
        _buy(buyAmount);

        uint256 exitAmount = bound(uint256(rawExit), 1, buyAmount);
        if (obscura.getReturnForTokens(exitAmount) <= obscura.daiReserve()) {
            vm.prank(buyer);
            obscura.exitToDAI(exitAmount, 0);
        }

        uint256 remaining = obscura.balanceOf(buyer);
        if (remaining > 0) {
            uint256 burnAmount = bound(uint256(rawBurn), 1, remaining);
            vm.prank(buyer);
            obscura.burn(burnAmount);
        }

        assertEq(obscura.totalMinted() - obscura.totalBurned(), obscura.totalSupply());
        assertLe(obscura.totalSupply(), obscura.MAX_SUPPLY());
        assertLe(obscura.totalExited(), obscura.totalBurned());
        assertLe(obscura.totalDaiPaidOut(), obscura.totalDaiCollected());
    }

    /// @notice The cap holds for any purchase, and a purchase that would
    ///         breach it is refused rather than clamped.
    function testFuzz_CapIsNeverExceeded(uint256 raw) public {
        uint256 headroom = obscura.remainingMintable();
        uint256 amount = bound(raw, 1, headroom + 1_000 ether);

        if (amount > headroom) {
            vm.expectRevert(Obscura.ExceedsMaxSupply.selector);
            obscura.getCostForTokens(amount);
        } else {
            obscura.getCostForTokens(amount);
        }
        assertLe(obscura.totalSupply(), obscura.MAX_SUPPLY());
    }

    /// @notice A transfer moves the full amount. There is no fee, no tax
    ///         and no rebase - the property the token metadata used to
    ///         contradict by advertising a 0.5% burn tax.
    function testFuzz_TransferIsLossless(uint96 raw) public {
        uint256 amount = bound(uint256(raw), 1, 100_000_000_000 ether);
        uint256 supplyBefore = obscura.totalSupply();

        vm.prank(RECIPIENT_ADDR);
        obscura.transfer(buyer, amount);

        assertEq(obscura.balanceOf(buyer), amount, "recipient must receive the full amount");
        assertEq(obscura.totalSupply(), supplyBefore, "a transfer must not change supply");
    }
}

/**
 * @dev Handler driving random buy / exit / burn / transfer sequences for the
 *      invariant run below. It tracks nothing the contract does not already
 *      track: the point is to check the contract's own counters against each
 *      other after an arbitrary history, not against a second bookkeeping
 *      implementation that could be wrong in the same way.
 */
contract ObscuraHandler is Test {
    Obscura public obscura;
    MockDAI public dai;
    address[] public actors;

    constructor(Obscura _obscura, MockDAI _dai, address[] memory _actors) {
        obscura = _obscura;
        dai = _dai;
        actors = _actors;
    }

    function _actor(uint256 seed) internal view returns (address) {
        return actors[seed % actors.length];
    }

    function buy(uint256 actorSeed, uint256 amountSeed) external {
        uint256 headroom = obscura.remainingMintable();
        if (headroom == 0) return;
        uint256 amount = bound(amountSeed, 1, headroom > 1_000_000 ether ? 1_000_000 ether : headroom);

        address who = _actor(actorSeed);
        uint256 cost = obscura.getCostForTokens(amount);
        if (dai.balanceOf(who) < cost) return;

        vm.startPrank(who);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(amount, cost);
        vm.stopPrank();
    }

    function exit(uint256 actorSeed, uint256 amountSeed) external {
        address who = _actor(actorSeed);
        uint256 balance = obscura.balanceOf(who);
        if (balance == 0) return;

        uint256 amount = bound(amountSeed, 1, balance);
        if (obscura.getReturnForTokens(amount) > obscura.daiReserve()) return;

        vm.prank(who);
        obscura.exitToDAI(amount, 0);
    }

    function burnSome(uint256 actorSeed, uint256 amountSeed) external {
        address who = _actor(actorSeed);
        uint256 balance = obscura.balanceOf(who);
        if (balance == 0) return;

        vm.prank(who);
        obscura.burn(bound(amountSeed, 1, balance));
    }

    function transferSome(uint256 fromSeed, uint256 toSeed, uint256 amountSeed) external {
        address from = _actor(fromSeed);
        uint256 balance = obscura.balanceOf(from);
        if (balance == 0) return;

        vm.prank(from);
        obscura.transfer(_actor(toSeed), bound(amountSeed, 1, balance));
    }
}

/**
 * @title Invariants that must survive any history of buys, exits, burns and
 *        transfers.
 */
contract ObscuraInvariantTest is Test {
    Obscura internal obscura;
    MockDAI internal dai;
    ObscuraHandler internal handler;

    address internal constant ARB_DAI = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;
    address internal constant RECIPIENT_ADDR = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;

    function setUp() public {
        MockDAI impl = new MockDAI();
        vm.etch(ARB_DAI, address(impl).code);
        dai = MockDAI(ARB_DAI);
        obscura = new Obscura(address(0));

        address[] memory actors = new address[](3);
        actors[0] = address(0xA11CE);
        actors[1] = address(0xB0B);
        actors[2] = RECIPIENT_ADDR;
        for (uint256 i = 0; i < actors.length; i++) {
            dai.mint(actors[i], 100_000_000_000 ether);
        }

        handler = new ObscuraHandler(obscura, dai, actors);
        targetContract(address(handler));
    }

    /// @notice The counters the UI reads can never drift from `totalSupply`.
    function invariant_SupplyAccounting() public view {
        assertEq(obscura.totalMinted() - obscura.totalBurned(), obscura.totalSupply());
    }

    /// @notice The 1 trillion cap holds unconditionally.
    function invariant_SupplyUnderCap() public view {
        assertLe(obscura.totalSupply(), obscura.MAX_SUPPLY());
    }

    /// @notice No sequence of buys and exits can pay out more DAI than was
    ///         paid in. This is the property that makes the reserve safe:
    ///         if it ever broke, the curve would be an extraction device.
    function invariant_ReserveIsNeverDrainedBelowZero() public view {
        assertLe(obscura.totalDaiPaidOut(), obscura.totalDaiCollected());
        assertEq(obscura.daiReserve(), obscura.totalDaiCollected() - obscura.totalDaiPaidOut());
    }

    /// @notice Curve exits are a subset of all burns.
    function invariant_ExitedIsSubsetOfBurned() public view {
        assertLe(obscura.totalExited(), obscura.totalBurned());
    }

    /// @notice The disclosed backing ratio always reflects a real
    ///         redemption of the whole supply.
    function invariant_LiabilitiesMatchFullRedemption() public view {
        if (obscura.totalSupply() == 0) return;
        assertEq(obscura.curveLiabilities(), obscura.getReturnForTokens(obscura.totalSupply()));
    }
}
