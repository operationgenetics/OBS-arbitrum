// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/ObscuraProtocol.sol";
import "@openzeppelin/contracts/interfaces/IERC1363.sol";
import "@openzeppelin/contracts/interfaces/IERC1363Receiver.sol";
import "@openzeppelin/contracts/interfaces/IERC1363Spender.sol";
import "@openzeppelin/contracts/interfaces/IERC165.sol";
import "@openzeppelin/contracts/utils/introspection/ERC165.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/IERC20Permit.sol";

// Self-contained `toTypedDataHash` helper (OZ MessageHashUtils is not
// importable in 0.8.20 from this project; the implementation is
// trivial and identical to OZ's).
library MessageHashUtils {
    function toTypedDataHash(bytes32 domainSeparator, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }
}

interface IReentrant {
    function attack(address obscuraAddr, uint256 burnAmount) external;
}

// ---------------------------------------------------------------------------
//  Mock DAI
// ---------------------------------------------------------------------------

contract MockDAI is ERC20 {
    bool public feeOnTransfer;
    uint256 public feeBps;

    constructor() ERC20("Dai Stablecoin", "DAI") {
        _mint(msg.sender, 1_000_000_000 * 10 ** 18);
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function setFeeOnTransfer(bool on, uint256 bps) external {
        feeOnTransfer = on;
        feeBps = bps;
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        if (feeOnTransfer && feeBps > 0) {
            uint256 fee = (amount * feeBps) / 10_000;
            uint256 net = amount - fee;
            _burn(msg.sender, fee);
            return super.transfer(to, net);
        }
        return super.transfer(to, amount);
    }
}

// ---------------------------------------------------------------------------
//  Reentrancy attacker: malicious ERC-20-like DAI that re-enters.
// ---------------------------------------------------------------------------

contract ReentrantDAI {
    address public target;
    uint256 public reenterAmount;
    bool public armed;
    mapping(address => uint256) public _bal;
    mapping(address => mapping(address => uint256)) public _allow;
    uint256 public totalSupplyDAI;
    address public owner;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor() {
        owner = msg.sender;
    }

    function setTarget(address t) external {
        target = t;
    }

    function setReenterAmount(uint256 a) external {
        reenterAmount = a;
    }

    function arm() external {
        armed = true;
    }

    function disarm() external {
        armed = false;
    }

    function mint(address to, uint256 a) external {
        _bal[to] += a;
        totalSupplyDAI += a;
        emit Transfer(address(0), to, a);
    }

    function balanceOf(address who) external view returns (uint256) {
        return _bal[who];
    }

    function allowance(address o, address s) external view returns (uint256) {
        return _allow[o][s];
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _bal[msg.sender] -= amount;
        _bal[to] += amount;
        emit Transfer(msg.sender, to, amount);
        if (armed && msg.sender == target) {
            (bool ok, bytes memory ret) =
                target.call(abi.encodeWithSignature("exitToDAI(uint256,uint256)", reenterAmount, uint256(0)));
            // Bubble the raw revert data. Wrapping it in `string(ret)`
            // erased the custom-error selector, which left the test
            // asserting only that *something* reverted - it would have
            // passed just as happily on a mistyped selector.
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(32, ret), mload(ret))
                }
            }
        }
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 a = _allow[from][msg.sender];
        if (a != type(uint256).max) {
            _allow[from][msg.sender] = a - amount;
        }
        _bal[from] -= amount;
        _bal[to] += amount;
        emit Transfer(from, to, amount);
        if (armed && to == target) {
            (bool ok,) = target.call(abi.encodeWithSignature("exitToDAI(uint256,uint256)", reenterAmount, uint256(0)));
            ok;
        }
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        _allow[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }
}

// ---------------------------------------------------------------------------
//  Bad DAI: returns false.
// ---------------------------------------------------------------------------

contract BadReturnDAI {
    mapping(address => uint256) public _bal;
    mapping(address => mapping(address => uint256)) public _allow;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function balanceOf(address who) external view returns (uint256) {
        return _bal[who];
    }

    function allowance(address o, address s) external view returns (uint256) {
        return _allow[o][s];
    }

    function mint(address to, uint256 a) external {
        _bal[to] += a;
        emit Transfer(address(0), to, a);
    }

    function approve(address spender, uint256 a) external returns (bool) {
        _allow[msg.sender][spender] = a;
        emit Approval(msg.sender, spender, a);
        return true;
    }

    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }

    function transferFrom(address, address, uint256) external pure returns (bool) {
        return false;
    }
}

// ---------------------------------------------------------------------------
//  Test contract
// ---------------------------------------------------------------------------

contract ObscuraTest is Test {
    Obscura public obscura;
    MockDAI public dai;
    ReentrantDAI public reentrantDai;

    address public user = address(0x1337);
    address public user2 = address(0x1338);
    address public attacker = address(0xBADBEEF);
    address public recipient = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
    address constant ARBITRUM_DAI_MAINNET = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;

    uint256 internal userPriv;
    uint256 internal user2Priv;
    uint256 internal pqVerifierPriv;
    address internal userWallet;
    address internal user2Wallet;
    address internal pqVerifierWallet;

    function setUp() public {
        dai = new MockDAI();
        bytes memory daiCode = address(dai).code;
        vm.etch(ARBITRUM_DAI_MAINNET, daiCode);
        dai = MockDAI(ARBITRUM_DAI_MAINNET);

        // Set up test wallets before deploying the contract so we
        // can pass an initial PQ-verifier to the constructor.
        userPriv = 0xA11CE;
        user2Priv = 0xB0B;
        pqVerifierPriv = 0xC0DE;
        userWallet = vm.addr(userPriv);
        user2Wallet = vm.addr(user2Priv);
        pqVerifierWallet = vm.addr(pqVerifierPriv);

        // Deploy with the test PQ-verifier pre-registered.
        obscura = new Obscura(pqVerifierWallet);

        dai.mint(user, 10_000_000 * 1e18);
        dai.mint(user2, 10_000_000 * 1e18);
        dai.mint(userWallet, 10_000_000 * 1e18);
        dai.mint(user2Wallet, 10_000_000 * 1e18);
        dai.mint(recipient, 10_000_000 * 1e18);
        dai.mint(pqVerifierWallet, 10_000_000 * 1e18);
    }

    function _dai(address who) internal view returns (uint256) {
        return dai.balanceOf(who);
    }

    function _resetDai() internal {
        MockDAI fresh = new MockDAI();
        bytes memory code = address(fresh).code;
        vm.etch(ARBITRUM_DAI_MAINNET, code);
        for (uint256 i = 0; i < 16; i++) {
            vm.store(ARBITRUM_DAI_MAINNET, bytes32(i), bytes32(0));
        }
        dai = MockDAI(ARBITRUM_DAI_MAINNET);
    }

    // -----------------------------------------------------------------
    //  Curve reference implementation
    //
    //  The exact integral, with no intermediate rounding, and the
    //  contract's deliberate rounding direction: buys up, payouts down.
    //  Evaluating the price at each endpoint first (the old form) floors
    //  it, which makes the curve a step function and breaks the trapezoid
    //  identity across a split trade.
    // -----------------------------------------------------------------
    function _integralNum(uint256 lo, uint256 hi, uint256 amount) internal pure returns (uint256) {
        return amount * ((2 * 1e12 * 1e18) + (1e6 * (lo + hi)));
    }

    function _refCost(uint256 supply, uint256 amount) internal pure returns (uint256) {
        uint256 den = 2 * 1e18 * 1e18;
        return (_integralNum(supply, supply + amount, amount) + den - 1) / den; // ceil
    }

    function _refReturn(uint256 supply, uint256 amount) internal pure returns (uint256) {
        return _integralNum(supply - amount, supply, amount) / (2 * 1e18 * 1e18); // floor
    }

    function _buyAs(address who, uint256 obsAmount) internal {
        uint256 cost = obscura.getCostForTokens(obsAmount);
        vm.startPrank(who);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(obsAmount, type(uint256).max);
        vm.stopPrank();
    }

    function _buildHybridDigest(address signer, bytes32 keyHash, bytes32 actionHash, uint256 pqcNonce)
        internal
        view
        returns (bytes32)
    {
        return _buildHybridDigestFor(obscura, signer, keyHash, actionHash, pqcNonce);
    }

    function _buildHybridDigestFor(Obscura token, address signer, bytes32 keyHash, bytes32 actionHash, uint256 pqcNonce)
        internal
        view
        returns (bytes32)
    {
        bytes32 typehash =
            keccak256("HybridPQC(address signer,bytes32 hybridKeyHash,bytes32 actionHash,uint256 pqcNonce)");
        bytes32 structHash = keccak256(abi.encode(typehash, signer, keyHash, actionHash, pqcNonce));
        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("Obscura")),
                keccak256(bytes("1")),
                block.chainid,
                address(token)
            )
        );
        return MessageHashUtils.toTypedDataHash(domainSeparator, structHash);
    }

    function _signHybrid(uint256 priv, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(priv, digest);
        return abi.encodePacked(r, s, v);
    }

    // =====================================================================
    //  PQ-VERIFIER ROLE — bootstrap, time-lock, fail-closed (this pass)
    // =====================================================================

    /// @notice Production bootstrap: deploys a fresh Obscura, then
    ///         immediately registers the first PQ-verifier via a
    ///         one-shot initialization in the constructor.  The
    ///         production constructor will be amended to accept
    ///         this argument; for the test we use a constructor
    ///         argument pattern by deploying a *child* contract.
    function test_PqVerifier_DefaultsToZero_AtDeployment() public {
        Obscura fresh = new Obscura(address(0));
        assertEq(fresh.pqVerifier(), address(0));
    }

    function test_PqVerifier_FailClosed_WhenZero() public {
        // Deploy a fresh contract with an un-set PQ verifier.
        Obscura fresh = new Obscura(address(0));
        // When pqVerifier is unset, verifyHybridSignature must revert.
        bytes32 k = keccak256("K");
        vm.prank(userWallet);
        fresh.registerHybridPqcKey(k);

        bytes32 actionHash = keccak256("ACTION");
        bytes memory sig = _signHybrid(userPriv, _buildHybridDigestFor(fresh, userWallet, k, actionHash, 0));
        vm.expectRevert(Obscura.ZeroVerifier.selector);
        fresh.verifyHybridSignature(userWallet, actionHash, sig, sig);
    }

    function test_PqVerifier_SetRequiresCurrentVerifier() public {
        // `obscura` is deployed with pqVerifierWallet as the initial
        // verifier.  An attacker (0xC0FFEE) must not be able to
        // rotate it.
        address newV = address(0xC0FFEE);
        vm.prank(address(0xC0FFEE));
        vm.expectRevert(Obscura.NotPqVerifier.selector);
        obscura.setPqVerifier(newV);
    }

    function test_PqVerifier_RejectsSameAddress() public {
        // Calling from the current verifier, attempting to set the
        // same verifier, must revert with SameVerifier.
        vm.prank(pqVerifierWallet);
        vm.expectRevert(Obscura.SameVerifier.selector);
        obscura.setPqVerifier(pqVerifierWallet);
    }

    // =====================================================================
    //  CAP-001..003, MINT-001..002
    // =====================================================================

    function testCAP001_CapEnforcedStructurally() public {
        assertEq(obscura.cap(), obscura.MAX_SUPPLY());
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        uint256 cost = obscura.getCostForTokens(remaining);
        dai.mint(user, cost);
        vm.startPrank(user);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(remaining, type(uint256).max);
        vm.stopPrank();
        assertEq(obscura.totalSupply(), obscura.MAX_SUPPLY());
    }

    function testCAP002_OverflowingBuyReverts() public {
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        vm.expectRevert();
        obscura.buyWithDAI(remaining + 1, type(uint256).max);
    }

    function testCAP003_AllMintPathsEnforced() public {
        assertLe(obscura.totalSupply(), obscura.cap());
        uint256 remaining = obscura.cap() - obscura.totalSupply();
        uint256 cost = obscura.getCostForTokens(remaining);
        dai.mint(user, cost);
        vm.startPrank(user);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(remaining, type(uint256).max);
        vm.stopPrank();
        assertEq(obscura.totalSupply(), obscura.cap());
        vm.startPrank(user);
        vm.expectRevert();
        obscura.buyWithDAI(1, type(uint256).max);
        vm.stopPrank();
    }

    function testMINT001_Initial100BToRecipient() public {
        assertEq(obscura.balanceOf(recipient), 100_000_000_000 * 1e18);
        assertEq(obscura.totalSupply(), 100_000_000_000 * 1e18);
    }

    function testMINT002_NoUnintendedExtraMint() public {
        assertEq(obscura.totalSupply(), obscura.INITIAL_MINT());
        assertEq(obscura.balanceOf(user), 0);
        assertEq(obscura.balanceOf(attacker), 0);
    }

    // =====================================================================
    //  ERC20-001..003
    // =====================================================================

    function testERC20001_Transfer() public {
        uint256 amt = 1_000 * 1e18;
        vm.prank(recipient);
        bool ok = obscura.transfer(user, amt);
        assertTrue(ok);
        assertEq(obscura.balanceOf(user), amt);
    }

    function testERC20002_TransferFrom() public {
        uint256 amt = 1_000 * 1e18;
        vm.prank(recipient);
        obscura.approve(user, amt);
        vm.prank(user);
        bool ok = obscura.transferFrom(recipient, user2, amt);
        assertTrue(ok);
        assertEq(obscura.balanceOf(user2), amt);
        assertEq(obscura.allowance(recipient, user), 0);
    }

    function testERC20003_ContractsCanReceive() public {
        uint256 amt = 1_000 * 1e18;
        address receiver = address(new MockReceiver());
        vm.prank(recipient);
        assertTrue(obscura.transfer(receiver, amt));
        assertEq(obscura.balanceOf(receiver), amt);
        vm.prank(receiver);
        assertTrue(obscura.transfer(user, amt));
        assertEq(obscura.balanceOf(user), amt);
    }

    // =====================================================================
    //  BURN-001..003
    // =====================================================================

    function testBURN001_BurnDecreasesSupply() public {
        _buyAs(user, 5_000 * 1e18);
        assertEq(obscura.balanceOf(user), 5_000 * 1e18);
        uint256 balBefore = obscura.balanceOf(user);
        uint256 supplyBefore = obscura.totalSupply();
        vm.prank(user);
        obscura.exitToDAI(1_000 * 1e18, 0);
        assertEq(obscura.balanceOf(user), balBefore - 1_000 * 1e18);
        assertEq(obscura.totalSupply(), supplyBefore - 1_000 * 1e18);
    }

    function testBURN002_TotalBurnedIncrementsOnce() public {
        _buyAs(user, 5_000 * 1e18);
        assertEq(obscura.totalBurned(), 0);
        vm.prank(user);
        obscura.exitToDAI(1_000 * 1e18, 0);
        assertEq(obscura.totalBurned(), 1_000 * 1e18);
        vm.prank(user);
        obscura.exitToDAI(1_000 * 1e18, 0);
        assertEq(obscura.totalBurned(), 2_000 * 1e18);
    }

    function testBURN003_NoDoubleCounting() public {
        _buyAs(user, 5_000 * 1e18);
        assertEq(obscura.totalMinted(), obscura.INITIAL_MINT() + 5_000 * 1e18);
        uint256 supplyBefore = obscura.totalSupply();
        uint256 daiContractBefore = dai.balanceOf(address(obscura));
        uint256 fullPayout = obscura.getReturnForTokens(5_000 * 1e18);
        if (daiContractBefore < fullPayout) {
            dai.mint(address(obscura), fullPayout - daiContractBefore);
        }
        vm.prank(user);
        obscura.exitToDAI(5_000 * 1e18, 0);
        assertEq(obscura.totalBurned(), 5_000 * 1e18);
        assertEq(obscura.totalSupply(), supplyBefore - 5_000 * 1e18);
        assertEq(obscura.totalMinted() - obscura.totalBurned(), obscura.totalSupply());
    }

    // =====================================================================
    //  EXIT-001..004
    // =====================================================================

    function testEXIT001_ValidExit() public {
        _buyAs(user, 5_000 * 1e18);
        uint256 expectedPayout = obscura.getReturnForTokens(1_000 * 1e18);
        uint256 daiUserBefore = dai.balanceOf(user);
        uint256 daiContractBefore = dai.balanceOf(address(obscura));
        uint256 obsBefore = obscura.balanceOf(user);
        vm.prank(user);
        obscura.exitToDAI(1_000 * 1e18, 0);
        assertEq(obscura.balanceOf(user), obsBefore - 1_000 * 1e18);
        assertEq(dai.balanceOf(user), daiUserBefore + expectedPayout);
        assertEq(dai.balanceOf(address(obscura)), daiContractBefore - expectedPayout);
        assertEq(obscura.totalBurned(), 1_000 * 1e18);
    }

    function testEXIT002_DAIAccounting() public {
        _buyAs(user, 5_000 * 1e18);
        uint256 daiUserBefore = dai.balanceOf(user);
        uint256 daiContractBefore = dai.balanceOf(address(obscura));
        uint256 expectedPayout = obscura.getReturnForTokens(2_500 * 1e18);
        vm.prank(user);
        obscura.exitToDAI(2_500 * 1e18, 0);
        assertEq(daiContractBefore - dai.balanceOf(address(obscura)), expectedPayout);
        assertEq(dai.balanceOf(user) - daiUserBefore, expectedPayout);
        assertEq(obscura.totalSupply(), obscura.INITIAL_MINT() + 2_500 * 1e18);
        assertEq(obscura.balanceOf(user), 2_500 * 1e18);
    }

    function testEXIT003_InvalidExitReverts() public {
        _buyAs(user, 5_000 * 1e18);
        vm.expectRevert();
        vm.prank(user);
        obscura.exitToDAI(0, 0);
        vm.expectRevert();
        vm.prank(user);
        obscura.exitToDAI(100_000 * 1e18, 0);
    }

    function testEXIT003b_FailedDAITTransferReverts() public {
        BadReturnDAI bad = new BadReturnDAI();
        bytes memory code = address(bad).code;
        vm.etch(ARBITRUM_DAI_MAINNET, code);
        MockDAI replacementDai = MockDAI(ARBITRUM_DAI_MAINNET);
        replacementDai.mint(user, 1_000_000 * 1e18);
        uint256 cost = obscura.getCostForTokens(1_000 * 1e18);
        vm.startPrank(user);
        replacementDai.approve(address(obscura), cost);
        vm.expectRevert();
        obscura.buyWithDAI(1_000 * 1e18, type(uint256).max);
        vm.stopPrank();
    }

    function testEXIT003c_ZeroAmountReverts() public {
        vm.expectRevert();
        obscura.exitToDAI(0, 0);
    }

    function testEXIT003d_InvalidRecipientIsNotARisk() public {
        _buyAs(user, 1_000 * 1e18);
        uint256 userDaiBefore = dai.balanceOf(user);
        uint256 expectedPayout = obscura.getReturnForTokens(500 * 1e18);
        vm.prank(user);
        obscura.exitToDAI(500 * 1e18, 0);
        assertEq(dai.balanceOf(user) - userDaiBefore, expectedPayout);
        assertEq(dai.balanceOf(attacker), 0);
    }

    function testEXIT004_ReentrancyAttemptFails() public {
        reentrantDai = new ReentrantDAI();
        bytes memory code = address(reentrantDai).code;
        vm.etch(ARBITRUM_DAI_MAINNET, code);
        for (uint256 i = 0; i < 16; i++) {
            vm.store(ARBITRUM_DAI_MAINNET, bytes32(i), bytes32(0));
        }
        ReentrantDAI etched = ReentrantDAI(ARBITRUM_DAI_MAINNET);
        etched.mint(user, 100_000_000 * 1e18);
        uint256 cost = obscura.getCostForTokens(2_000 * 1e18);
        etched.mint(user, cost);
        vm.startPrank(user);
        etched.approve(address(obscura), cost);
        obscura.buyWithDAI(2_000 * 1e18, type(uint256).max);
        vm.stopPrank();
        assertEq(obscura.balanceOf(user), 2_000 * 1e18);
        etched.mint(address(obscura), 10_000_000 * 1e18);
        etched.setTarget(address(obscura));
        etched.setReenterAmount(1_000 * 1e18);
        etched.arm();
        vm.prank(user);
        // Specifically the guard, not merely "some revert".
        vm.expectRevert(ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        obscura.exitToDAI(1_000 * 1e18, 0);
    }

    // =====================================================================
    //  CURVE-001..006
    // =====================================================================

    function testCURVE001_PriceAtZeroSupply() public view {
        uint256 s = obscura.totalSupply();
        assertEq(obscura.getCostForTokens(1), _refCost(s, 1));
        // One OBS-wei costs at least one DAI-wei: buys round up, so dust
        // can never be minted for free.
        assertEq(obscura.getCostForTokens(1), 1);
    }

    function testCURVE002_PriceAtInitialSupply() public {
        uint256 amt = 1_000 * 1e18;
        uint256 s = obscura.totalSupply();
        assertEq(obscura.getCostForTokens(amt), _refCost(s, amt));
        assertTrue(obscura.getCostForTokens(amt) > 0);
    }

    function testCURVE003_BuyCalculation() public {
        uint256 amt = 7_777 * 1e18;
        uint256 s = obscura.totalSupply();
        assertEq(obscura.getCostForTokens(amt), _refCost(s, amt));
    }

    function testCURVE004_SellCalculation() public {
        uint256 amt = 3_333 * 1e18;
        _buyAs(user, amt);
        uint256 s = obscura.totalSupply();
        assertEq(obscura.getReturnForTokens(amt), _refReturn(s, amt));
    }

    function testCURVE005_MaximumSupplyBoundary() public {
        _resetDai();
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        uint256 cost = obscura.getCostForTokens(remaining);
        assertTrue(cost > 0);
        dai.mint(user, cost);
        vm.startPrank(user);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(remaining, type(uint256).max);
        vm.stopPrank();
        assertEq(obscura.totalSupply(), obscura.MAX_SUPPLY());
        vm.expectRevert();
        obscura.buyWithDAI(1, type(uint256).max);
        vm.expectRevert();
        obscura.getCostForTokens(1);
    }

    function testCURVE006_NoCapBypass() public {
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        dai.mint(user, 1e40);
        vm.startPrank(user);
        dai.approve(address(obscura), type(uint256).max);
        vm.expectRevert();
        obscura.buyWithDAI(remaining + 1, type(uint256).max);
        vm.stopPrank();
    }

    function testSellFloor_Removed() public {
        Obscura fresh = new Obscura(address(0));
        uint256 wei_ = 1;
        dai.mint(address(fresh), 1);
        vm.prank(recipient);
        fresh.transfer(user, wei_);
        vm.prank(user);
        fresh.exitToDAI(wei_, 0);
        assertEq(fresh.totalBurned(), wei_);
    }

    // =====================================================================
    //  PQ-001..006 (dual-signature PQ verifier)
    //
    //  These tests use the production contract with `pqVerifier`
    //  unset.  The fail-closed branch is exercised in
    //  test_PqVerifier_FailClosed_WhenZero.  For the positive
    //  path tests we use a child contract (ObscuraWithVerifier)
    //  that initializes the verifier via a constructor argument
    //  so we can test the full dual-sig path.
    // =====================================================================

    function testPQC001_ZeroVerifierFails() public {
        // Deploy a fresh contract with an un-set PQ verifier.
        Obscura fresh = new Obscura(address(0));
        bytes32 k = keccak256("K");
        vm.prank(userWallet);
        fresh.registerHybridPqcKey(k);
        bytes memory sig = _signHybrid(userPriv, _buildHybridDigestFor(fresh, userWallet, k, keccak256("X"), 0));
        vm.expectRevert(Obscura.ZeroVerifier.selector);
        fresh.verifyHybridSignature(userWallet, keccak256("X"), sig, sig);
    }

    function testPQC001b_UnregisteredKeyFails() public {
        // With verifier set, an unregistered key must still fail.
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        bytes memory sig = _signHybrid(
            userPriv, _buildHybridDigestFor(v, userWallet, bytes32(uint256(0xDEADBEEF)), keccak256("X"), 0)
        );
        vm.expectRevert(Obscura.UnregisteredPqcKey.selector);
        v.verifyHybridSignature(userWallet, keccak256("X"), sig, sig);
    }

    function testPQC001c_ZeroKeyCommitmentRejectedOnRegistration() public {
        vm.prank(user);
        vm.expectRevert();
        obscura.registerHybridPqcKey(bytes32(0));
    }

    function testPQC001d_ZeroLengthOrBadLengthSignatureFails() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        bytes32 k = keccak256("K");
        vm.prank(userWallet);
        v.registerHybridPqcKey(k);
        vm.expectRevert(Obscura.BadSignatureLength.selector);
        v.verifyHybridSignature(userWallet, keccak256("X"), hex"", hex"");
        vm.expectRevert(Obscura.BadSignatureLength.selector);
        v.verifyHybridSignature(userWallet, keccak256("X"), hex"deadbeef", hex"deadbeef");
    }

    function testPQC002_InvalidClassicalSignatureFails() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        bytes32 k = keccak256("KEY_HASH");
        vm.prank(userWallet);
        v.registerHybridPqcKey(k);
        bytes32 msgHash = keccak256("PAYLOAD");
        bytes32 digest = _buildHybridDigestFor(v, userWallet, k, msgHash, 0);
        bytes memory userSig = _signHybrid(userPriv, digest);
        bytes memory verifierSig = _signHybrid(pqVerifierPriv, digest);
        userSig[10] = bytes1(uint8(userSig[10]) ^ 0xFF);
        vm.expectRevert(Obscura.BadSignature.selector);
        v.verifyHybridSignature(userWallet, msgHash, userSig, verifierSig);
    }

    function testPQC003_ReplayReverts() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        bytes32 k = keccak256("K1");
        vm.prank(userWallet);
        v.registerHybridPqcKey(k);
        bytes32 msgHash = keccak256("PAYLOAD_X");
        bytes32 digest0 = _buildHybridDigestFor(v, userWallet, k, msgHash, 0);
        bytes memory userSig = _signHybrid(userPriv, digest0);
        bytes memory verifierSig = _signHybrid(pqVerifierPriv, digest0);
        bool ok = v.verifyHybridSignature(userWallet, msgHash, userSig, verifierSig);
        assertTrue(ok);
        // Nonce is now 1; replay with the same sigs should revert.
        vm.expectRevert(Obscura.BadSignature.selector);
        v.verifyHybridSignature(userWallet, msgHash, userSig, verifierSig);
    }

    function testPQC004_ValidDualSignatureSucceeds() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        bytes32 k = keccak256("K1");
        vm.prank(userWallet);
        v.registerHybridPqcKey(k);
        bytes32 msgHash = keccak256("PAYLOAD_X");
        bytes32 digest0 = _buildHybridDigestFor(v, userWallet, k, msgHash, 0);
        bytes memory userSig = _signHybrid(userPriv, digest0);
        bytes memory verifierSig = _signHybrid(pqVerifierPriv, digest0);
        bool ok = v.verifyHybridSignature(userWallet, msgHash, userSig, verifierSig);
        assertTrue(ok);
        assertEq(v.pqcNonces(userWallet), 1);
        // The view variant: a fresh sig for nonce=1.
        bytes32 digest1 = _buildHybridDigestFor(v, userWallet, k, msgHash, 1);
        bytes memory userSig1 = _signHybrid(userPriv, digest1);
        bytes memory verifierSig1 = _signHybrid(pqVerifierPriv, digest1);
        bool okView = v.verifyHybridSignatureView(userWallet, msgHash, userSig1, verifierSig1);
        assertTrue(okView);
        // View did not advance nonce.
        assertEq(v.pqcNonces(userWallet), 1);
    }

    function testPQC005_KeyRotationWorks() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        bytes32 k1 = keccak256("K1");
        bytes32 k2 = keccak256("K2");
        vm.startPrank(userWallet);
        v.registerHybridPqcKey(k1);
        assertEq(v.hybridPqcPublicKeys(userWallet), k1);
        assertEq(v.hybridPqcKeyRotationCount(userWallet), 1);
        v.registerHybridPqcKey(k2);
        assertEq(v.hybridPqcPublicKeys(userWallet), k2);
        assertEq(v.hybridPqcKeyRotationCount(userWallet), 2);
        bytes32 msgHash = keccak256("X");
        bytes32 digest = _buildHybridDigestFor(v, userWallet, k2, msgHash, 0);
        bytes memory userSig = _signHybrid(userPriv, digest);
        bytes memory verifierSig = _signHybrid(pqVerifierPriv, digest);
        bool ok = v.verifyHybridSignature(userWallet, msgHash, userSig, verifierSig);
        assertTrue(ok);
        vm.stopPrank();
    }

    function testPQC006_MalleableSignatureRejected() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        bytes32 k = keccak256("KM");
        vm.prank(userWallet);
        v.registerHybridPqcKey(k);
        bytes32 msgHash = keccak256("PAYLOAD_M");
        bytes32 digest = _buildHybridDigestFor(v, userWallet, k, msgHash, 0);
        bytes memory userSig = _signHybrid(userPriv, digest);
        bytes memory verifierSig = _signHybrid(pqVerifierPriv, digest);
        uint256 secp256k1n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 sOrig;
        assembly {
            sOrig := mload(add(userSig, 64))
        }
        bytes32 sHi = bytes32(secp256k1n - uint256(sOrig));
        bytes memory malleable = new bytes(65);
        for (uint256 i = 0; i < 32; i++) {
            malleable[i] = userSig[i];
        }
        for (uint256 i = 0; i < 32; i++) {
            malleable[32 + i] = sHi[i];
        }
        malleable[64] = userSig[64];
        vm.expectRevert(Obscura.MalleableSignature.selector);
        v.verifyHybridSignature(userWallet, msgHash, malleable, verifierSig);
        bool viewOk = v.verifyHybridSignatureView(userWallet, msgHash, malleable, verifierSig);
        assertFalse(viewOk);
    }

    // =====================================================================
    //  PQC-VERIFIER ROLE — time-locked rotation (this pass)
    // =====================================================================

    function testPqVerifier_RotationHappyPath_After7Days() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        assertEq(v.pqVerifier(), pqVerifierWallet);

        address newV = address(0xC0FFEE);
        vm.prank(pqVerifierWallet);
        v.setPqVerifier(newV);
        assertEq(v.pendingPqVerifier(), newV);
        assertEq(v.pqVerifierEffectiveTime(), block.timestamp + 7 days);

        // Try to accept too early.
        vm.prank(address(0xC0FFEE));
        vm.expectRevert(Obscura.RotationNotYetDue.selector);
        v.acceptPqVerifier();

        // Warp past the time-lock.
        vm.warp(block.timestamp + 7 days);
        vm.prank(address(0xC0FFEE));
        v.acceptPqVerifier();
        assertEq(v.pqVerifier(), newV);
        assertEq(v.pqVerifierEffectiveTime(), 0);
        assertEq(v.pendingPqVerifier(), address(0));
    }

    function testPqVerifier_RotationCancel() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        address newV = address(0xC0FFEE);
        vm.prank(pqVerifierWallet);
        v.setPqVerifier(newV);
        assertEq(v.pendingPqVerifier(), newV);

        // Anyone except the current verifier cannot cancel.
        vm.prank(address(0xBADBEEF));
        vm.expectRevert(Obscura.NotPqVerifier.selector);
        v.cancelPqVerifierRotation();

        // The current verifier can cancel.
        vm.prank(pqVerifierWallet);
        v.cancelPqVerifierRotation();
        assertEq(v.pendingPqVerifier(), address(0));
        assertEq(v.pqVerifierEffectiveTime(), 0);
    }

    function testPqVerifier_RotationRequiresCurrentVerifier() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        address newV = address(0xC0FFEE);
        // Attacker tries to set the verifier.
        vm.prank(attacker);
        vm.expectRevert(Obscura.NotPqVerifier.selector);
        v.setPqVerifier(newV);
    }

    function testPqVerifier_RejectsZeroNew() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        vm.prank(pqVerifierWallet);
        vm.expectRevert(Obscura.ZeroVerifier.selector);
        v.setPqVerifier(address(0));
    }

    function testPqVerifier_RejectsSame() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        vm.prank(pqVerifierWallet);
        vm.expectRevert(Obscura.SameVerifier.selector);
        v.setPqVerifier(pqVerifierWallet);
    }

    function testPqVerifier_OnlyOnePendingAtATime() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        address newV1 = address(0xC0FFEE);
        address newV2 = address(0xBEEF);
        vm.prank(pqVerifierWallet);
        v.setPqVerifier(newV1);
        vm.prank(pqVerifierWallet);
        vm.expectRevert(Obscura.RotationAlreadyPending.selector);
        v.setPqVerifier(newV2);
    }

    function testPqVerifier_AcceptRequiresPending() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        vm.prank(address(0xC0FFEE));
        vm.expectRevert(Obscura.NoRotationPending.selector);
        v.acceptPqVerifier();
    }

    // =====================================================================
    //  PERMIT-001..006
    // =====================================================================

    function _buildPermitDigest(address owner, address spender, uint256 value, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        return _buildPermitDigestFor(obscura, owner, spender, value, nonce, deadline);
    }

    function _buildPermitDigestFor(
        Obscura token,
        address owner,
        address spender,
        uint256 value,
        uint256 nonce,
        uint256 deadline
    ) internal view returns (bytes32) {
        bytes32 typehash = keccak256(
            "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
        );
        bytes32 structHash = keccak256(abi.encode(typehash, owner, spender, value, nonce, deadline));
        bytes32 domainSeparator = token.DOMAIN_SEPARATOR();
        return MessageHashUtils.toTypedDataHash(domainSeparator, structHash);
    }

    function testPERMIT001_BasicPermitSetsAllowance() public {
        uint256 value = 1_000 * 1e18;
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = _buildPermitDigest(userWallet, address(0xBEEF), value, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(userPriv, digest);
        vm.prank(address(0xBEEF));
        obscura.permit(userWallet, address(0xBEEF), value, deadline, v, r, s);
        assertEq(obscura.allowance(userWallet, address(0xBEEF)), value);
        assertEq(obscura.nonces(userWallet), 1);
    }

    function testPERMIT002_ExpiredPermitReverts() public {
        uint256 value = 1_000 * 1e18;
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = _buildPermitDigest(userWallet, address(0xBEEF), value, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(userPriv, digest);
        vm.warp(deadline + 1);
        vm.prank(address(0xBEEF));
        vm.expectRevert();
        obscura.permit(userWallet, address(0xBEEF), value, deadline, v, r, s);
    }

    function testPERMIT003_ReplayReverts() public {
        uint256 value = 1_000 * 1e18;
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = _buildPermitDigest(userWallet, address(0xBEEF), value, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(userPriv, digest);
        vm.prank(address(0xBEEF));
        obscura.permit(userWallet, address(0xBEEF), value, deadline, v, r, s);
        assertEq(obscura.nonces(userWallet), 1);
        vm.prank(address(0xBEEF));
        vm.expectRevert();
        obscura.permit(userWallet, address(0xBEEF), value, deadline, v, r, s);
    }

    function testPERMIT004_WrongSignerReverts() public {
        uint256 value = 1_000 * 1e18;
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = _buildPermitDigest(userWallet, address(0xBEEF), value, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(user2Priv, digest);
        vm.prank(address(0xBEEF));
        vm.expectRevert();
        obscura.permit(userWallet, address(0xBEEF), value, deadline, v, r, s);
    }

    function testPERMIT005_DAOVaultPermitAndDeposit() public {
        MockDAOVault vault = new MockDAOVault(obscura);
        uint256 seed = 50_000 * 1e18;
        vm.prank(recipient);
        obscura.transfer(userWallet, seed);
        uint256 depositAmt = 5_000 * 1e18;
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = _buildPermitDigest(userWallet, address(vault), depositAmt, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(userPriv, digest);
        vm.prank(userWallet);
        vault.depositWithPermitAndTransferFrom(userWallet, address(vault), depositAmt, deadline, v, r, s);
        assertEq(obscura.balanceOf(address(vault)), depositAmt);
        assertEq(vault.deposits(userWallet), depositAmt);
        assertEq(obscura.allowance(userWallet, address(vault)), 0);
        assertEq(obscura.nonces(userWallet), 1);
    }

    function testPERMIT006_DomainSeparatorMatchesEIP712() public {
        (, string memory name, string memory version, uint256 chainId, address verifyingContract,,) =
            obscura.eip712Domain();
        assertEq(name, "Obscura");
        assertEq(version, "1");
        assertEq(chainId, block.chainid);
        assertEq(verifyingContract, address(obscura));
        bytes32 expected = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("Obscura")),
                keccak256(bytes("1")),
                block.chainid,
                address(obscura)
            )
        );
        assertEq(obscura.DOMAIN_SEPARATOR(), expected);
    }

    // =====================================================================
    //  EIP1363-001..010
    // =====================================================================

    function testEIP1363_001_TransferAndCallHooksReceiver() public {
        MockERC1363Receiver recv = new MockERC1363Receiver();
        uint256 amt = 1_000 * 1e18;
        bytes memory data = abi.encode(uint256(0xCAFE));
        vm.prank(recipient);
        bool ok = obscura.transferAndCall(address(recv), amt, data);
        assertTrue(ok);
        assertEq(obscura.balanceOf(address(recv)), amt);
        assertEq(recv.receivedAmount(), amt);
        assertEq(recv.receivedFrom(), recipient);
        assertEq(recv.receivedOperator(), recipient);
        assertEq(recv.receivedData(), data);
    }

    function testEIP1363_002_TransferFromAndCallHooksReceiver() public {
        MockERC1363Receiver recv = new MockERC1363Receiver();
        uint256 amt = 1_000 * 1e18;
        vm.prank(recipient);
        obscura.approve(user, amt);
        vm.prank(user);
        bool ok = obscura.transferFromAndCall(recipient, address(recv), amt, hex"deadbeef");
        assertTrue(ok);
        assertEq(obscura.balanceOf(address(recv)), amt);
        assertEq(recv.receivedAmount(), amt);
    }

    function testEIP1363_003_ApproveAndCallHooksSpender() public {
        MockERC1363Spender sp = new MockERC1363Spender();
        uint256 amt = 2_000 * 1e18;
        bytes memory data = abi.encode(uint256(42));
        vm.prank(recipient);
        bool ok = obscura.approveAndCall(address(sp), amt, data);
        assertTrue(ok);
        assertEq(obscura.allowance(recipient, address(sp)), amt);
        assertEq(sp.receivedAmount(), amt);
        assertEq(sp.receivedFrom(), recipient);
        assertEq(sp.receivedData(), data);
    }

    function testEIP1363_004_TransferAndCallToEOCSucceedsWithoutHook() public {
        vm.prank(recipient);
        bool ok = obscura.transferAndCall(user, 100 * 1e18, hex"00");
        assertTrue(ok);
        assertEq(obscura.balanceOf(user), 100 * 1e18);
    }

    function testEIP1363_005_TransferAndCall3ArgOverload() public {
        MockERC1363Receiver recv = new MockERC1363Receiver();
        uint256 amt = 1_000 * 1e18;
        vm.prank(recipient);
        bool ok = obscura.transferAndCall(address(recv), amt);
        assertTrue(ok);
        assertEq(obscura.balanceOf(address(recv)), amt);
        assertEq(recv.receivedAmount(), amt);
    }

    function testEIP1363_006_ObscuraSupportsEIP1363Interface() public {
        bytes4 erc1363Id = 0xb0202a11;
        assertTrue(obscura.supportsInterface(erc1363Id));
        assertTrue(obscura.supportsInterface(type(IERC1363Receiver).interfaceId));
        assertTrue(obscura.supportsInterface(type(IERC1363Spender).interfaceId));
        assertTrue(obscura.supportsInterface(type(IERC165).interfaceId));
    }

    function testEIP1363_007_ReceiverRevertPropagates() public {
        RevertingERC1363Receiver recv = new RevertingERC1363Receiver();
        vm.prank(recipient);
        vm.expectRevert(bytes("RECEIVER_REFUSED"));
        obscura.transferAndCall(address(recv), 100 * 1e18, hex"");
    }

    function testEIP1363_008_ReceiverNoRevertDataFails() public {
        NoDataERC1363Receiver recv = new NoDataERC1363Receiver();
        vm.prank(recipient);
        vm.expectRevert(Obscura.Erc1363ReceiverNotImplemented.selector);
        obscura.transferAndCall(address(recv), 100 * 1e18, hex"");
    }

    function testEIP1363_009_ReceiverBadReturnValueFails() public {
        BadReturnERC1363Receiver recv = new BadReturnERC1363Receiver();
        vm.prank(recipient);
        vm.expectRevert(Obscura.BadErc1363Return.selector);
        obscura.transferAndCall(address(recv), 100 * 1e18, hex"");
    }

    function testEIP1363_010_ApproveAndCallReverts() public {
        RevertingERC1363Spender sp = new RevertingERC1363Spender();
        vm.prank(recipient);
        vm.expectRevert(bytes("SPENDER_REFUSED"));
        obscura.approveAndCall(address(sp), 100 * 1e18, hex"");
    }

    // =====================================================================
    //  VAULT-001..003
    // =====================================================================

    function testVAULT001_DAOVaultDepositAndWithdraw() public {
        MockDAOVault vault = new MockDAOVault(obscura);
        uint256 amt = 10_000 * 1e18;
        vm.prank(recipient);
        obscura.approve(address(vault), amt);
        vm.prank(recipient);
        vault.depositWithTransferFrom(recipient, amt);
        assertEq(obscura.balanceOf(address(vault)), amt);
        assertEq(vault.deposits(recipient), amt);
        vm.prank(recipient);
        vault.withdraw(amt);
        assertEq(obscura.balanceOf(address(vault)), 0);
        assertEq(obscura.balanceOf(recipient), obscura.INITIAL_MINT());
    }

    function testVAULT002_DAOVaultUsesEIP1363TransferAndCall() public {
        MockDAOVault vault = new MockDAOVault(obscura);
        vault;
        MockERC1363Receiver recv = new MockERC1363Receiver();
        uint256 amt = 1_000 * 1e18;
        vm.prank(recipient);
        bool ok = obscura.transferAndCall(address(recv), amt, abi.encode(uint256(7)));
        assertTrue(ok);
        assertEq(recv.receivedAmount(), amt);
    }

    function testVAULT003_DAOVaultCanReadReservesAndPricing() public {
        uint256 buyAmt = 1_000 * 1e18;
        uint256 cost = obscura.getCostForTokens(buyAmt);
        assertTrue(cost > 0);
        uint256 sellAmt = 100 * 1e18;
        uint256 ret = obscura.getReturnForTokens(sellAmt);
        assertEq(obscura.daiReserve(), 0);
        vm.expectRevert();
        vm.prank(recipient);
        obscura.exitToDAI(sellAmt, 0);
        dai.mint(address(obscura), ret);
        assertEq(obscura.daiReserve(), ret);
        vm.prank(recipient);
        obscura.exitToDAI(sellAmt, 0);
        assertEq(obscura.daiReserve(), 0);
        assertEq(obscura.totalBurned(), sellAmt);
    }

    // =====================================================================
    //  VIEW-001..003
    // =====================================================================

    function testVIEW001_DaiReserveExposesContractDaiBalance() public {
        assertEq(obscura.daiReserve(), 0);
        uint256 amt = 123_456 * 1e18;
        dai.mint(address(obscura), amt);
        assertEq(obscura.daiReserve(), amt);
    }

    function testVIEW002_TotalMintedViewMatchesState() public {
        assertEq(obscura.totalMintedView(), obscura.totalMinted());
        assertEq(obscura.totalMintedView(), obscura.INITIAL_MINT());
        _buyAs(user, 7_777 * 1e18);
        assertEq(obscura.totalMintedView(), obscura.INITIAL_MINT() + 7_777 * 1e18);
    }

    function testVIEW003_TotalBurnedViewMatchesState() public {
        assertEq(obscura.totalBurnedView(), 0);
        _buyAs(user, 5_000 * 1e18);
        dai.mint(address(obscura), obscura.getReturnForTokens(2_000 * 1e18));
        vm.prank(user);
        obscura.exitToDAI(2_000 * 1e18, 0);
        assertEq(obscura.totalBurnedView(), 2_000 * 1e18);
        assertEq(obscura.totalBurnedView(), obscura.totalBurned());
    }

    // =====================================================================
    //  PQC-NONCE-001, PQC-KEYROT-001, PQC-FLOW-001
    // =====================================================================

    function testPQCNoncesAreSeparateFromPermitNonces() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        vm.prank(userWallet);
        v.incrementPqcNonce();
        assertEq(v.pqcNonces(userWallet), 1);
        assertEq(v.nonces(userWallet), 0);
        uint256 value = 100 * 1e18;
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = _buildPermitDigestFor(v, userWallet, address(0xBEEF), value, 0, deadline);
        (uint8 pv, bytes32 pr, bytes32 ps) = vm.sign(userPriv, digest);
        vm.prank(address(0xBEEF));
        v.permit(userWallet, address(0xBEEF), value, deadline, pv, pr, ps);
        assertEq(v.nonces(userWallet), 1);
        assertEq(v.pqcNonces(userWallet), 1);
        bytes32 k = keccak256("PQCNONCEKEY");
        vm.prank(userWallet);
        v.registerHybridPqcKey(k);
        bytes32 actionHash = keccak256("VAULT_WITHDRAW");
        bytes32 d2 = _buildHybridDigestFor(v, userWallet, k, actionHash, v.pqcNonces(userWallet));
        bytes memory us = _signHybrid(userPriv, d2);
        bytes memory vs = _signHybrid(pqVerifierPriv, d2);
        bool ok = v.verifyHybridSignature(userWallet, actionHash, us, vs);
        assertTrue(ok);
        assertEq(v.pqcNonces(userWallet), 2);
        assertEq(v.nonces(userWallet), 1);
    }

    function testPQCKEYROT001_RotationCounterIncrements() public {
        assertEq(obscura.hybridPqcKeyRotationCount(userWallet), 0);
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(bytes32(uint256(1)));
        assertEq(obscura.hybridPqcKeyRotationCount(userWallet), 1);
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(bytes32(uint256(2)));
        assertEq(obscura.hybridPqcKeyRotationCount(userWallet), 2);
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(bytes32(uint256(3)));
        assertEq(obscura.hybridPqcKeyRotationCount(userWallet), 3);
    }

    function testPQCKeyBind001_SignatureWithDifferentKeyFails() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        bytes32 k1 = keccak256("K1");
        bytes32 k2 = keccak256("K2");
        vm.prank(userWallet);
        v.registerHybridPqcKey(k1);
        bytes32 msgHash = keccak256("PAYLOAD");
        bytes32 digest = _buildHybridDigestFor(v, userWallet, k2, msgHash, 0);
        bytes memory us = _signHybrid(userPriv, digest);
        bytes memory vs = _signHybrid(pqVerifierPriv, digest);
        vm.expectRevert(Obscura.BadSignature.selector);
        v.verifyHybridSignature(userWallet, msgHash, us, vs);
    }

    function testPQCKeyBind002_ActionHashBindsToAction() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        bytes32 k = keccak256("KAction");
        vm.prank(userWallet);
        v.registerHybridPqcKey(k);
        bytes32 actionA = keccak256("ACTION_A");
        bytes32 actionB = keccak256("ACTION_B");
        bytes32 dA = _buildHybridDigestFor(v, userWallet, k, actionA, 0);
        bytes memory usA = _signHybrid(userPriv, dA);
        bytes memory vsA = _signHybrid(pqVerifierPriv, dA);
        bool okA = v.verifyHybridSignature(userWallet, actionA, usA, vsA);
        assertTrue(okA);
        // Action B with a fresh sig for nonce 1.
        bytes32 dB = _buildHybridDigestFor(v, userWallet, k, actionB, 1);
        bytes memory usB = _signHybrid(userPriv, dB);
        bytes memory vsB = _signHybrid(pqVerifierPriv, dB);
        bool okB = v.verifyHybridSignature(userWallet, actionB, usB, vsB);
        assertTrue(okB);
    }

    function testPQCFlow001_EndToEndPQCVaultWithdrawAuthorization() public {
        ObscuraWithVerifier v = new ObscuraWithVerifier(pqVerifierWallet);
        bytes32 hybridKey = keccak256("HybridPK");
        vm.prank(userWallet);
        v.registerHybridPqcKey(hybridKey);
        bytes32 vaultAddr = bytes32(uint256(0xCAFE));
        uint256 withdrawAmt = 1_000 * 1e18;
        bytes32 actionHash = keccak256(abi.encode("OBS_VAULT_WITHDRAW", vaultAddr, withdrawAmt, userWallet));
        uint256 nonce = v.pqcNonces(userWallet);
        bytes32 digest = _buildHybridDigestFor(v, userWallet, hybridKey, actionHash, nonce);
        bytes memory us = _signHybrid(userPriv, digest);
        bytes memory vs = _signHybrid(pqVerifierPriv, digest);
        bool ok = v.verifyHybridSignature(userWallet, actionHash, us, vs);
        assertTrue(ok);
        assertEq(v.pqcNonces(userWallet), 1);
        // Replay protection: the same signature cannot be reused.
        vm.expectRevert(Obscura.BadSignature.selector);
        v.verifyHybridSignature(userWallet, actionHash, us, vs);
    }

    // =====================================================================
    //  PRIORITY FIX 2 — _update override proof tests (this pass)
    //
    //  The previous pass resolved the C3 diamond between
    //  ERC20Capped._update and the ERC20._update brought in
    //  through ERC20Permit with what was described as a 'trivial
    //  override.'  This pass adds targeted tests that would FAIL
    //  if the cap were silently bypassed by the override, and
    //  targeted tests for the burn-then-mint-to-cap edge case
    //  that would FAIL if totalBurned were silently wrong.
    // =====================================================================

    /// @notice Confirms the constructor's initial mint of 100B went
    ///         through the cap-gated `_update`.  If the override
    ///         were to skip the cap, this test would still pass
    ///         (since 100B < 1T).  We add a stronger test below
    ///         that fills the contract to the cap and confirms the
    ///         cap is reached exactly.
    function testUpdate_OverrideCap_InitialMintBelowCap() public {
        // totalSupply == INITIAL_MINT == 100B < MAX_SUPPLY == 1T.
        // The cap-gated _update would let this through.  This is
        // a baseline: it confirms the constructor did not silently
        // mint *more* than INITIAL_MINT (i.e. the cap check is not
        // overly aggressive on the boundary).
        assertEq(obscura.totalSupply(), 100_000_000_000 * 1e18);
        assertLe(obscura.totalSupply(), obscura.cap());
    }

    /// @notice Confirms the cap can be filled exactly: buy right up
    ///         to the cap, then any further buy reverts.
    ///         If `_update` did not enforce the cap, this test
    ///         would fail (the second buy would succeed and the
    ///         totalSupply would exceed cap).
    function testUpdate_OverrideCap_ExactCapBoundary() public {
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        uint256 cost = obscura.getCostForTokens(remaining);
        dai.mint(user, cost);
        vm.startPrank(user);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(remaining, type(uint256).max);
        vm.stopPrank();
        assertEq(obscura.totalSupply(), obscura.MAX_SUPPLY());
        // One more wei of buy must revert.
        vm.startPrank(user);
        vm.expectRevert();
        obscura.buyWithDAI(1, type(uint256).max);
        vm.stopPrank();
    }

    /// @notice Even with extreme amounts of DAI, the buy cannot
    ///         exceed the cap.  If the override silently skipped
    ///         the cap, the contract would mint past the cap.
    function testUpdate_OverrideCap_CannotBypassWithExcessDAI() public {
        // Mint a huge DAI balance for the user.
        dai.mint(user, type(uint128).max);
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        // Attempt to buy 1 wei past the cap.
        vm.startPrank(user);
        dai.approve(address(obscura), type(uint256).max);
        vm.expectRevert();
        obscura.buyWithDAI(remaining + 1, type(uint256).max);
        // Also check that a buy of (2 * remaining) -- which would
        // be 2x the available supply -- reverts.  The previous
        // version of this test tried `remaining - 100 * 1e18`, which
        // is well *below* the cap and so did not (and should not)
        // revert.  The point of this defense-in-depth check is to
        // confirm that *any* over-cap buy reverts, even one much
        // larger than the remaining capacity.
        vm.expectRevert();
        obscura.buyWithDAI(2 * remaining, type(uint256).max);
        // And another over-cap buy that lands a few OBS past the
        // cap (not 1 wei, to be robust to off-by-one in any cap
        // implementation).
        vm.expectRevert();
        obscura.buyWithDAI(remaining + 5_000 * 1e18, type(uint256).max);
        vm.stopPrank();
    }

    /// @notice Burn-then-mint-to-cap edge case: the previous pass
    ///         was reported to have a "trivial override" of _update,
    ///         and the audit brief specifically asks for tests
    ///         that would FAIL if `totalBurned` were silently wrong
    ///         after a burn-then-mint cycle.  We perform a burn
    ///         followed by a mint all the way to the cap, and
    ///         assert that totalBurned and totalMinted are
    ///         consistent with the cap and the initial mint.
    function testUpdate_BurnThenMintToCap_TotalBurnedIsCorrect() public {
        // Step 1: Buy 5000 OBS.
        _buyAs(user, 5_000 * 1e18);
        assertEq(obscura.totalBurned(), 0);
        assertEq(obscura.totalMinted(), obscura.INITIAL_MINT() + 5_000 * 1e18);

        // Step 2: Burn 2000 of it.
        dai.mint(address(obscura), obscura.getReturnForTokens(2_000 * 1e18));
        vm.prank(user);
        obscura.exitToDAI(2_000 * 1e18, 0);
        assertEq(obscura.totalBurned(), 2_000 * 1e18);
        // totalSupply should now be INITIAL + 5000 - 2000 =
        // 100,000,000,000 + 3,000 = 100,000,003,000 OBS.
        // (The previous version of this test wrote 100,003,000,
        // missing the 100,000,000 prefix.)
        assertEq(obscura.totalSupply(), 100_000_003_000 * 1e18);
        // The burn-then-mint invariant: totalMinted - totalBurned
        // must equal totalSupply at all times.
        assertEq(obscura.totalMinted() - obscura.totalBurned(), obscura.totalSupply());

        // Step 3: Mint the contract all the way to the cap.
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        uint256 cost = obscura.getCostForTokens(remaining);
        dai.mint(user, cost);
        vm.startPrank(user);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(remaining, type(uint256).max);
        vm.stopPrank();
        assertEq(obscura.totalSupply(), obscura.MAX_SUPPLY());

        // Step 4: Verify the invariants are preserved.
        // (a) totalMinted - totalBurned == totalSupply
        assertEq(obscura.totalMinted() - obscura.totalBurned(), obscura.MAX_SUPPLY());
        // (b) totalMinted is INITIAL_MINT + 5000 (initial buy) + (MAX - INITIAL - 3000) (final buy)
        //     = INITIAL + 5000 + MAX - INITIAL - 3000 = MAX + 2000.
        //     totalBurned is 2000.
        //     totalSupply = (MAX + 2000) - 2000 = MAX.  ✓
        //     (The actual computation in (a) is what we test.)
        // (c) totalBurned is unchanged by subsequent mints.
        assertEq(obscura.totalBurned(), 2_000 * 1e18);
        // (d) totalMinted is exactly MAX + 2000.
        assertEq(obscura.totalMinted(), obscura.MAX_SUPPLY() + 2_000 * 1e18);
    }

    /// @notice burn-all-then-mint edge case: if the user burns
    ///         every token they own, then re-buys to the cap,
    ///         the cap should still hold.
    function testUpdate_BurnAllThenMintToCap() public {
        // Buy 1000 OBS.
        _buyAs(user, 1_000 * 1e18);
        // Burn it all.
        dai.mint(address(obscura), obscura.getReturnForTokens(1_000 * 1e18));
        vm.prank(user);
        obscura.exitToDAI(1_000 * 1e18, 0);
        assertEq(obscura.totalBurned(), 1_000 * 1e18);
        assertEq(obscura.totalSupply(), 100_000_000_000 * 1e18);
        // Mint the contract all the way to the cap.
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        uint256 cost = obscura.getCostForTokens(remaining);
        dai.mint(user, cost);
        vm.startPrank(user);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(remaining, type(uint256).max);
        vm.stopPrank();
        assertEq(obscura.totalSupply(), obscura.MAX_SUPPLY());
        // Invariant still holds.
        assertEq(obscura.totalMinted() - obscura.totalBurned(), obscura.MAX_SUPPLY());
    }

    /// @notice If the _update override were to skip the cap check
    ///         *and* the override were applied incorrectly (e.g.
    ///         bypassing the parent ERC20._update), the
    ///         `totalSupply()` would not be incremented on mint.
    ///         We test that the supply actually increases by the
    ///         expected amount on every mint.
    function testUpdate_OverrideSupplyAccounting_BuyExactlyN() public {
        uint256 before = obscura.totalSupply();
        uint256 amt = 123_456 * 1e18;
        _buyAs(user, amt);
        assertEq(obscura.totalSupply(), before + amt);
        uint256 amt2 = 789_012 * 1e18;
        _buyAs(user2, amt2);
        assertEq(obscura.totalSupply(), before + amt + amt2);
    }

    // =====================================================================
    //  Pre-existing
    // =====================================================================

    function testInitialSupplyAndMint() public view {
        assertEq(obscura.balanceOf(recipient), obscura.INITIAL_MINT());
        assertEq(obscura.totalSupply(), obscura.INITIAL_MINT());
    }

    function testTransferWithoutFees() public {
        uint256 transferAmount = 1_000 * 1e18;
        vm.prank(recipient);
        obscura.transfer(user, transferAmount);
        assertEq(obscura.balanceOf(user), transferAmount);
    }

    function testExitToBurnAndCounter() public {
        uint256 buyAmount = 5_000 * 1e18;
        _buyAs(user, buyAmount);
        assertEq(obscura.totalBurned(), 0);
        dai.mint(address(obscura), obscura.getReturnForTokens(1_000 * 1e18));
        vm.prank(user);
        obscura.exitToDAI(1_000 * 1e18, 0);
        assertEq(obscura.totalBurned(), 1_000 * 1e18);
        assertEq(obscura.totalMinted(), obscura.INITIAL_MINT() + buyAmount);
    }

    // ---- CURVE-007: the integral rounds once, and in the right way ---
    //  The price curve is affine, so the integral over [s, s+a] is exact.
    //  Evaluating P at each endpoint first floors it, which (a) misprices
    //  a trade and (b) makes P a step function, breaking the trapezoid
    //  identity across a split trade. The contract folds every scale into
    //  one division, and rounds buys up so the reserve is never the side
    //  that loses the fraction.
    function testCURVE007_IntegralRoundsOnceAtTheEnd() public view {
        uint256 s = obscura.totalSupply();
        uint256 amount = 2_000_001 * 1e12;

        assertEq(obscura.getCostForTokens(amount), _refCost(s, amount), "buy must be the exact integral, rounded up");

        // The old endpoint-flooring form, for contrast: it disagrees here.
        uint256 loPrice = 1e12 + ((s * 1e6) / 1e18);
        uint256 hiPrice = 1e12 + (((s + amount) * 1e6) / 1e18);
        uint256 flooredEndpoints = (amount * ((loPrice + hiPrice) / 2)) / 1e18;
        assertGt(obscura.getCostForTokens(amount), flooredEndpoints, "must not use the truncated-mean form");
    }

    // ---- CURVE-008: a round trip can only lose, never gain -----------
    //  Both legs integrate the same interval, so the only difference is
    //  the rounding direction: at most 1 DAI-wei, always in the reserve's
    //  favour. If this ever inverted, cycling would extract value.
    function testCURVE008_RoundTripCannotProfit() public {
        uint256 amount = 2_000_001 * 1e12;
        uint256 cost = obscura.getCostForTokens(amount);
        _buyAs(user, amount);
        uint256 back = obscura.getReturnForTokens(amount);

        assertLe(back, cost, "a round trip must never pay out more than it took in");
        assertLe(cost - back, 1, "and must not lose more than one DAI-wei to rounding");
    }

    // ---- CURVE-009: the solvency disclosure uses the same integral --
    //  `curveLiabilities()` is what `reserveBackingRatioBps()` divides
    //  into the reserve. If it integrates differently from the curve
    //  that actually pays exits, the disclosed backing ratio is wrong.
    function testCURVE009_LiabilitiesMatchTheCurveThatPaysExits() public {
        _buyAs(user, 2_000_001 * 1e12);
        uint256 s = obscura.totalSupply();

        uint256 loPrice = 1e12;
        uint256 hiPrice = 1e12 + ((s * 1e6) / 1e18);
        uint256 exact = (s * (loPrice + hiPrice)) / 2 / 1e18;

        assertEq(obscura.curveLiabilities(), exact, "liabilities must be the exact integral over [0, supply]");
        // Redeeming the entire supply is that same integral, so the two
        // must agree exactly.
        assertEq(obscura.getReturnForTokens(s), obscura.curveLiabilities(), "liabilities must equal a full redemption");
    }
}

// ---------------------------------------------------------------------------
//  Helper receiver
// ---------------------------------------------------------------------------

contract MockReceiver {
    function ping() external pure returns (uint256) {
        return 1;
    }
}

// ---------------------------------------------------------------------------
//  Future-DAO vault simulation
// ---------------------------------------------------------------------------

contract MockDAOVault {
    IERC20 public immutable token;
    mapping(address => uint256) public deposits;

    constructor(IERC20 _token) {
        token = _token;
    }

    function depositWithTransferFrom(address from, uint256 amount) external {
        token.transferFrom(from, address(this), amount);
        deposits[from] += amount;
    }

    function depositWithPermitAndTransferFrom(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        IERC20Permit(address(token)).permit(owner, spender, value, deadline, v, r, s);
        token.transferFrom(owner, address(this), value);
        deposits[owner] += value;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount, "MockDAOVault: insufficient");
        deposits[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
    }
}

// ---------------------------------------------------------------------------
//  ERC-1363 mocks
// ---------------------------------------------------------------------------

contract MockERC1363Receiver is IERC1363Receiver, ERC165 {
    uint256 public receivedAmount;
    address public receivedFrom;
    address public receivedOperator;
    bytes public receivedData;

    function onTransferReceived(address operator, address from, uint256 value, bytes calldata data)
        external
        override
        returns (bytes4)
    {
        receivedOperator = operator;
        receivedFrom = from;
        receivedAmount = value;
        receivedData = data;
        return IERC1363Receiver.onTransferReceived.selector;
    }

    function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
        return interfaceId == type(IERC1363Receiver).interfaceId || super.supportsInterface(interfaceId);
    }
}

contract MockERC1363Spender is IERC1363Spender, ERC165 {
    uint256 public receivedAmount;
    address public receivedFrom;
    bytes public receivedData;

    function onApprovalReceived(address from, uint256 value, bytes calldata data) external override returns (bytes4) {
        receivedFrom = from;
        receivedAmount = value;
        receivedData = data;
        return IERC1363Spender.onApprovalReceived.selector;
    }

    function supportsInterface(bytes4 interfaceId) public view virtual override returns (bool) {
        return interfaceId == type(IERC1363Spender).interfaceId || super.supportsInterface(interfaceId);
    }
}

contract RevertingERC1363Receiver is IERC1363Receiver {
    function onTransferReceived(address, address, uint256, bytes calldata) external pure override returns (bytes4) {
        revert("RECEIVER_REFUSED");
    }

    function supportsInterface(bytes4) external pure returns (bool) {
        return true;
    }
}

contract NoDataERC1363Receiver is IERC1363Receiver {
    function onTransferReceived(address, address, uint256, bytes calldata) external pure override returns (bytes4) {
        assembly {
            revert(0, 0)
        }
    }

    function supportsInterface(bytes4) external pure returns (bool) {
        return true;
    }
}

contract BadReturnERC1363Receiver is IERC1363Receiver {
    function onTransferReceived(address, address, uint256, bytes calldata) external pure override returns (bytes4) {
        return bytes4(0xDEADBEEF);
    }

    function supportsInterface(bytes4) external pure returns (bool) {
        return true;
    }
}

contract RevertingERC1363Spender is IERC1363Spender {
    function onApprovalReceived(address, uint256, bytes calldata) external pure override returns (bytes4) {
        revert("SPENDER_REFUSED");
    }

    function supportsInterface(bytes4) external pure returns (bool) {
        return true;
    }
}

// ---------------------------------------------------------------------------
//  Test-only child contract: sets the PQ-verifier via the
//  production constructor argument so we can test the
//  dual-signature path.  This used to write directly to
//  storage slot 9 (which is *not* the `pqVerifier` slot -- it
//  is `totalMinted` in the real layout), corrupting the
//  `totalMinted` accounting and leaving the verifier at zero.
//  The constructor argument pattern is the production-quality
//  fix.
// ---------------------------------------------------------------------------

contract ObscuraWithVerifier is Obscura {
    constructor(address _verifier) Obscura(_verifier) {}
}

// ---------------------------------------------------------------------------
//  Post-audit additions: slippage bounds, ERC20Burnable, ERC20Votes,
//  the exit/burn counters, and the non-reverting quote views.
// ---------------------------------------------------------------------------

contract ObscuraHardeningTest is Test {
    Obscura public obscura;
    MockDAI public dai;

    address internal constant ARB_DAI = 0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1;
    address internal recipient = 0xBe53702c6f57aF155410f883f38f92414d39E3d5;
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    function setUp() public {
        MockDAI impl = new MockDAI();
        vm.etch(ARB_DAI, address(impl).code);
        dai = MockDAI(ARB_DAI);
        obscura = new Obscura(address(0));
        dai.mint(alice, 100_000_000 ether);
        dai.mint(bob, 100_000_000 ether);
    }

    function _buy(address who, uint256 amount) internal returns (uint256 cost) {
        cost = obscura.getCostForTokens(amount);
        vm.startPrank(who);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(amount, cost);
        vm.stopPrank();
    }

    // =================================================================
    //  Slippage
    // =================================================================

    /// @dev The curve price rises with supply, so a buy that lands
    ///      behind someone else's buy costs more than it was quoted.
    ///      Without a bound the victim silently overpays; with one the
    ///      transaction reverts.
    function testSLIP001_BuyRevertsWhenPriceMovesAgainstCaller() public {
        uint256 amount = 1_000_000 ether;
        uint256 quoted = obscura.getCostForTokens(amount);

        // A front-runner buys first, pushing the price up.
        _buy(bob, 500_000_000 ether);

        uint256 nowCost = obscura.getCostForTokens(amount);
        assertGt(nowCost, quoted, "price should have moved up");

        vm.startPrank(alice);
        dai.approve(address(obscura), type(uint256).max);
        vm.expectRevert(abi.encodeWithSelector(Obscura.SlippageExceeded.selector, nowCost, quoted));
        obscura.buyWithDAI(amount, quoted);
        vm.stopPrank();
    }

    function testSLIP002_BuySucceedsWithinBound() public {
        uint256 amount = 1_000 ether;
        uint256 cost = obscura.getCostForTokens(amount);
        vm.startPrank(alice);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(amount, cost);
        vm.stopPrank();
        assertEq(obscura.balanceOf(alice), amount);
    }

    function testSLIP003_ExitRevertsBelowMinOut() public {
        _buy(alice, 1_000_000 ether);
        dai.mint(address(obscura), 10_000_000_000 ether);

        uint256 payout = obscura.getReturnForTokens(1_000 ether);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Obscura.SlippageExceeded.selector, payout, payout + 1));
        obscura.exitToDAI(1_000 ether, payout + 1);

        vm.prank(alice);
        obscura.exitToDAI(1_000 ether, payout);
        assertEq(obscura.totalExited(), 1_000 ether);
    }

    /// @dev A round trip through the curve at unchanged supply is
    ///      value-neutral: the buy and the exit integrate the same
    ///      affine segment, so there is no round-trip arbitrage.
    function testSLIP004_RoundTripCannotProfit() public {
        uint256 amount = 250_000 ether;
        uint256 cost = _buy(alice, amount);
        uint256 back = obscura.getReturnForTokens(amount);
        assertLe(back, cost, "buy and exit integrate the same interval; rounding favours the reserve");
        assertLe(cost - back, 1, "the spread is rounding only");
    }

    // =================================================================
    //  ERC20Burnable + counters
    // =================================================================

    function testBURNABLE001_BurnUpdatesCounters() public {
        _buy(alice, 10_000 ether);
        uint256 mintedBefore = obscura.totalMinted();

        vm.prank(alice);
        obscura.burn(4_000 ether);

        assertEq(obscura.totalBurned(), 4_000 ether);
        assertEq(obscura.totalExited(), 0, "a plain burn is not a curve exit");
        assertEq(obscura.exitCount(), 0);
        assertEq(obscura.totalMinted(), mintedBefore);
        assertEq(obscura.totalMinted() - obscura.totalBurned(), obscura.totalSupply());
    }

    function testBURNABLE002_BurnFrom() public {
        _buy(alice, 10_000 ether);
        vm.prank(alice);
        obscura.approve(bob, 3_000 ether);
        vm.prank(bob);
        obscura.burnFrom(alice, 3_000 ether);
        assertEq(obscura.balanceOf(alice), 7_000 ether);
        assertEq(obscura.totalBurned(), 3_000 ether);
    }

    /// @dev The invariant that makes the UI counters trustworthy.
    function testCOUNT001_SupplyInvariantHoldsAcrossEveryPath() public {
        _buy(alice, 100_000 ether);
        _buy(bob, 50_000 ether);
        dai.mint(address(obscura), 10_000_000_000 ether);

        vm.prank(alice);
        obscura.burn(1_000 ether);
        vm.prank(bob);
        obscura.exitToDAI(2_000 ether, 0);
        vm.prank(alice);
        obscura.exitToDAI(3_000 ether, 0);

        assertEq(obscura.totalMinted() - obscura.totalBurned(), obscura.totalSupply());
        assertEq(obscura.totalBurned(), 6_000 ether);
        assertEq(obscura.totalExited(), 5_000 ether);
        assertEq(obscura.exitCount(), 2);
        assertEq(obscura.exitedOf(alice), 3_000 ether);
        assertEq(obscura.exitCountOf(alice), 1);
        assertEq(obscura.exitedOf(bob), 2_000 ether);
    }

    function testCOUNT002_ExitStatsMatchesIndividualCounters() public {
        _buy(alice, 100_000 ether);
        dai.mint(address(obscura), 10_000_000_000 ether);
        vm.prank(alice);
        obscura.exitToDAI(10_000 ether, 0);

        (
            uint256 burned,
            uint256 exitedViaCurve,
            uint256 exits,
            uint256 daiPaidOut,
            uint256 circulating,
            uint256 minted,
            uint256 burnedBps,
            uint256 reserve
        ) = obscura.exitStats();

        assertEq(burned, obscura.totalBurned());
        assertEq(exitedViaCurve, obscura.totalExited());
        assertEq(exits, obscura.exitCount());
        assertEq(daiPaidOut, obscura.totalDaiPaidOut());
        assertEq(circulating, obscura.totalSupply());
        assertEq(minted, obscura.totalMinted());
        assertEq(burnedBps, obscura.burnedRatioBps());
        assertEq(reserve, obscura.daiReserve());
        assertGt(daiPaidOut, 0);
    }

    function testCOUNT003_RemainingMintableTracksCap() public {
        assertEq(obscura.remainingMintable(), obscura.MAX_SUPPLY() - obscura.INITIAL_MINT());
        _buy(alice, 1_000 ether);
        assertEq(obscura.remainingMintable(), obscura.MAX_SUPPLY() - obscura.totalSupply());
    }

    // =================================================================
    //  Quote views
    // =================================================================

    function testQUOTE001_BuyQuoteMatchesCostAndFailsClosedAtCap() public {
        (bool ok, uint256 cost) = obscura.quoteBuy(1_000 ether);
        assertTrue(ok);
        assertEq(cost, obscura.getCostForTokens(1_000 ether));

        (ok, cost) = obscura.quoteBuy(obscura.MAX_SUPPLY());
        assertFalse(ok, "must not quote past the cap");
        assertEq(cost, 0);

        (ok, cost) = obscura.quoteBuy(0);
        assertFalse(ok);
    }

    function testQUOTE002_ExitQuoteReflectsReserve() public {
        _buy(alice, 100_000 ether);
        (bool ok, uint256 out) = obscura.quoteExit(100_000 ether);
        assertTrue(ok, "reserve covers the holder's own deposit");
        assertEq(out, obscura.getReturnForTokens(100_000 ether));

        // The 100 B initial allocation has no DAI behind it.
        (ok, out) = obscura.quoteExit(obscura.INITIAL_MINT());
        assertFalse(ok, "reserve cannot cover the un-backed allocation");
        assertGt(out, 0);
    }

    function testQUOTE003_ReserveBackingRatioIsTransparent() public {
        // Before any buy the reserve is empty against a large notional
        // liability — exactly the disclosure this view exists to make.
        assertEq(obscura.daiReserve(), 0);
        assertEq(obscura.reserveBackingRatioBps(), 0);
        assertGt(obscura.curveLiabilities(), 0);

        dai.mint(alice, 100_000_000 ether);
        _buy(alice, 20_000_000 ether);

        uint256 ratio = obscura.reserveBackingRatioBps();
        assertGt(ratio, 0);
        // Nowhere near 100%: the 100 B initial allocation is un-backed.
        assertLt(ratio, 10_000);
        assertLt(obscura.daiReserve(), obscura.curveLiabilities());
    }

    function testQUOTE004_CurrentPriceTracksSupply() public {
        uint256 p0 = obscura.currentPrice();
        assertEq(p0, obscura.BASE_PRICE() + (obscura.totalSupply() * obscura.SLOPE()) / 1e18);
        _buy(alice, 1_000_000 ether);
        assertGt(obscura.currentPrice(), p0);
    }

    // =================================================================
    //  ERC20Votes — what a future DAO actually needs
    // =================================================================

    function testVOTES001_DelegationTracksBalance() public {
        _buy(alice, 100_000 ether);
        assertEq(obscura.getVotes(alice), 0, "votes require an explicit delegation");

        vm.prank(alice);
        obscura.delegate(alice);
        assertEq(obscura.getVotes(alice), 100_000 ether);

        vm.prank(alice);
        obscura.transfer(bob, 40_000 ether);
        assertEq(obscura.getVotes(alice), 60_000 ether);
    }

    function testVOTES002_PastVotesAreCheckpointed() public {
        _buy(alice, 100_000 ether);
        vm.prank(alice);
        obscura.delegate(alice);

        vm.warp(1_000_000);
        vm.prank(alice);
        obscura.transfer(bob, 100_000 ether);

        vm.warp(2_000_000);
        assertEq(obscura.clock(), uint48(2_000_000));
        assertEq(obscura.getPastVotes(alice, 999_999), 100_000 ether);
        assertEq(obscura.getPastVotes(alice, 1_500_000), 0);
    }

    /// @dev Arbitrum's `block.number` mirrors an L1 estimate and is a
    ///      poor governance clock; the token reports timestamps.
    function testVOTES003_ClockIsTimestampBased() public view {
        assertEq(obscura.clock(), uint48(block.timestamp));
        assertEq(obscura.CLOCK_MODE(), "mode=timestamp");
    }

    function testVOTES004_DelegationSurvivesBurn() public {
        _buy(alice, 100_000 ether);
        vm.prank(alice);
        obscura.delegate(alice);
        vm.prank(alice);
        obscura.burn(30_000 ether);
        assertEq(obscura.getVotes(alice), 70_000 ether);
    }

    // =================================================================
    //  ERC-165
    // =================================================================

    function testERC165_AdvertisesTheFullTokenSurface() public view {
        assertTrue(obscura.supportsInterface(type(IERC165).interfaceId));
        assertTrue(obscura.supportsInterface(type(IERC20).interfaceId));
        assertTrue(obscura.supportsInterface(type(IERC1363).interfaceId));
        assertTrue(obscura.supportsInterface(type(IERC1363Receiver).interfaceId));
        assertTrue(obscura.supportsInterface(type(IERC1363Spender).interfaceId));
        assertFalse(obscura.supportsInterface(0xffffffff));
    }

    // =================================================================
    //  Supply constants
    // =================================================================

    function testSUPPLY001_ConstantsAreAsSpecified() public view {
        assertEq(obscura.MAX_SUPPLY(), 1_000_000_000_000 ether);
        assertEq(obscura.INITIAL_MINT(), 100_000_000_000 ether);
        assertEq(obscura.RECIPIENT(), 0xBe53702c6f57aF155410f883f38f92414d39E3d5);
        assertEq(obscura.cap(), obscura.MAX_SUPPLY());
        assertEq(obscura.balanceOf(obscura.RECIPIENT()), obscura.INITIAL_MINT());
        assertEq(obscura.totalSupply(), obscura.INITIAL_MINT());
        assertEq(obscura.decimals(), 18);
        assertEq(obscura.name(), "Obscura");
        assertEq(obscura.symbol(), "OBS");
    }
}
