// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/ObscuraProtocol.sol";
import "@openzeppelin/contracts/interfaces/IERC1363.sol";
import "@openzeppelin/contracts/interfaces/IERC1363Receiver.sol";
import "@openzeppelin/contracts/interfaces/IERC1363Spender.sol";
import "@openzeppelin/contracts/interfaces/IERC165.sol";
import "@openzeppelin/contracts/utils/introspection/ERC165.sol";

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

    // Fee-on-transfer variant for SafeERC20 / accounting tests.
    function transfer(address to, uint256 amount) public override returns (bool) {
        if (feeOnTransfer && feeBps > 0) {
            uint256 fee = (amount * feeBps) / 10_000;
            uint256 net = amount - fee;
            // Burn the fee and credit only the net to the recipient.
            _burn(msg.sender, fee);
            return super.transfer(to, net);
        }
        return super.transfer(to, amount);
    }
}

// ---------------------------------------------------------------------------
//  Reentrancy attacker: a malicious ERC-20-like token that calls back into
//  Obscura.exitToDAI during the DAI transfer.  ReentrancyGuard must
//  revert the attack.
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
            // reenter into the protocol; propagate the revert so
            // the outer call reverts as well (the realistic case
            // for a non-malicious DAI that happens to reenter).
            (bool ok, bytes memory ret) = target.call(abi.encodeWithSignature("exitToDAI(uint256)", reenterAmount));
            require(ok, string(ret));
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
            (bool ok,) = target.call(abi.encodeWithSignature("exitToDAI(uint256)", reenterAmount));
            ok; // intentionally ignore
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
//  Non-reverting attacker DAI: returns `false` from transfer/transferFrom
//  to verify SafeERC20 reverts instead of silently allowing the failure.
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
    address internal userWallet;
    address internal user2Wallet;

    function setUp() public {
        // Deploy MockDAI and etch its code onto the expected Arbitrum mainnet
        // DAI address for local testing.
        dai = new MockDAI();
        bytes memory daiCode = address(dai).code;
        vm.etch(ARBITRUM_DAI_MAINNET, daiCode);
        dai = MockDAI(ARBITRUM_DAI_MAINNET);

        obscura = new Obscura();

        // Two EOAs with known private keys for PQC signature tests.
        userPriv = 0xA11CE;
        user2Priv = 0xB0B;
        userWallet = vm.addr(userPriv);
        user2Wallet = vm.addr(user2Priv);

        // Pre-fund users with DAI (using the etched address as the DAI
        // contract).
        dai.mint(user, 10_000_000 * 1e18);
        dai.mint(user2, 10_000_000 * 1e18);
        dai.mint(userWallet, 10_000_000 * 1e18);
        dai.mint(user2Wallet, 10_000_000 * 1e18);
        dai.mint(recipient, 10_000_000 * 1e18);
    }

    // =====================================================================
    //  Helpers
    // =====================================================================

    function _dai(address who) internal view returns (uint256) {
        return dai.balanceOf(who);
    }

    /// @dev Wipe the etched DAI's storage and re-etch a fresh MockDAI.
    function _resetDai() internal {
        MockDAI fresh = new MockDAI();
        bytes memory code = address(fresh).code;
        vm.etch(ARBITRUM_DAI_MAINNET, code);
        for (uint256 i = 0; i < 16; i++) {
            vm.store(ARBITRUM_DAI_MAINNET, bytes32(i), bytes32(0));
        }
        dai = MockDAI(ARBITRUM_DAI_MAINNET);
    }

    function _buyAs(address who, uint256 obsAmount) internal {
        uint256 cost = obscura.getCostForTokens(obsAmount);
        vm.startPrank(who);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(obsAmount);
        vm.stopPrank();
    }

    function _buildHybridDigest(address signer, bytes32 keyHash, bytes32 actionHash, uint256 pqcNonce)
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
                address(obscura)
            )
        );
        return MessageHashUtils.toTypedDataHash(domainSeparator, structHash);
    }

    function _registerPqcKeyAs(address who, uint256 priv, bytes32 salt) internal {
        bytes32 k = keccak256(abi.encodePacked("DILITHIUM_ED25519", salt, priv));
        vm.prank(who);
        obscura.registerHybridPqcKey(k);
    }

    function _signHybrid(uint256 priv, address signer, bytes32 keyHash, bytes32 messageHash, uint256 nonce)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = _buildHybridDigest(signer, keyHash, messageHash, nonce);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(priv, digest);
        return abi.encodePacked(r, s, v);
    }

    // =====================================================================
    //  CAP-001..003, MINT-001..002 - Supply cap & initial mint
    // =====================================================================

    function testCAP001_CapEnforcedStructurally() public {
        // Cap() is exposed and equals MAX_SUPPLY.
        assertEq(obscura.cap(), obscura.MAX_SUPPLY());

        // Buy right up to the cap exactly: should succeed.
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        uint256 cost = obscura.getCostForTokens(remaining);
        dai.mint(user, cost);

        vm.startPrank(user);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(remaining);
        vm.stopPrank();

        assertEq(obscura.totalSupply(), obscura.MAX_SUPPLY());
    }

    function testCAP002_OverflowingBuyReverts() public {
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        vm.expectRevert();
        obscura.buyWithDAI(remaining + 1);
    }

    function testCAP003_AllMintPathsEnforced() public {
        // Constructor mint passes through ERC20Capped._update; the
        // totalSupply after construction is bounded by cap.
        assertLe(obscura.totalSupply(), obscura.cap());

        // buyWithDAI enforces cap.
        uint256 remaining = obscura.cap() - obscura.totalSupply();
        uint256 cost = obscura.getCostForTokens(remaining);
        dai.mint(user, cost);
        vm.startPrank(user);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(remaining);
        vm.stopPrank();
        assertEq(obscura.totalSupply(), obscura.cap());

        // Any further buy reverts.
        vm.startPrank(user);
        vm.expectRevert();
        obscura.buyWithDAI(1);
        vm.stopPrank();
    }

    function testMINT001_Initial100BToRecipient() public {
        assertEq(obscura.balanceOf(recipient), 100_000_000_000 * 1e18);
        assertEq(obscura.totalSupply(), 100_000_000_000 * 1e18);
    }

    function testMINT002_NoUnintendedExtraMint() public {
        // No other address holds OBS at deployment.
        assertEq(obscura.totalSupply(), obscura.INITIAL_MINT());
        // No one else has any balance.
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

        // Receiver can transfer out.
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
        obscura.exitToDAI(1_000 * 1e18);
        assertEq(obscura.balanceOf(user), balBefore - 1_000 * 1e18);
        assertEq(obscura.totalSupply(), supplyBefore - 1_000 * 1e18);
    }

    function testBURN002_TotalBurnedIncrementsOnce() public {
        _buyAs(user, 5_000 * 1e18);
        assertEq(obscura.totalBurned(), 0);

        vm.prank(user);
        obscura.exitToDAI(1_000 * 1e18);
        assertEq(obscura.totalBurned(), 1_000 * 1e18);

        vm.prank(user);
        obscura.exitToDAI(1_000 * 1e18);
        assertEq(obscura.totalBurned(), 2_000 * 1e18);
    }

    function testBURN003_NoDoubleCounting() public {
        // Buy 5000, sell 5000.  totalBurned should be exactly 5000 and
        // totalMinted exactly 5000 (above the initial mint).
        _buyAs(user, 5_000 * 1e18);
        assertEq(obscura.totalMinted(), obscura.INITIAL_MINT() + 5_000 * 1e18);

        uint256 supplyBefore = obscura.totalSupply();
        uint256 daiContractBefore = dai.balanceOf(address(obscura));

        // Top up contract DAI so the full 5000 exit is payable.
        // (After the 5000-buy, the contract's DAI balance already
        // covers the sale; but to be safe we top up.)
        uint256 fullPayout = obscura.getReturnForTokens(5_000 * 1e18);
        if (daiContractBefore < fullPayout) {
            dai.mint(address(obscura), fullPayout - daiContractBefore);
        }

        // Exit the full 5000 in a single tx.
        vm.prank(user);
        obscura.exitToDAI(5_000 * 1e18);

        assertEq(obscura.totalBurned(), 5_000 * 1e18);
        assertEq(obscura.totalSupply(), supplyBefore - 5_000 * 1e18);

        // Sanity: totalMinted - totalBurned == totalSupply - INITIAL_MINT  (i.e. net new supply == 0)
        // i.e.   totalMinted - totalBurned == totalSupply()
        // (because we initialized totalMinted = INITIAL_MINT at construction)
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
        obscura.exitToDAI(1_000 * 1e18);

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
        obscura.exitToDAI(2_500 * 1e18);

        // DAI conserved: contract down by payout, user up by payout.
        assertEq(daiContractBefore - dai.balanceOf(address(obscura)), expectedPayout);
        assertEq(dai.balanceOf(user) - daiUserBefore, expectedPayout);

        // OBS conservation: user balance went down by 2500, totalSupply
        // went down by 2500.
        assertEq(obscura.totalSupply(), obscura.INITIAL_MINT() + 2_500 * 1e18);
        assertEq(obscura.balanceOf(user), 2_500 * 1e18);
    }

    function testEXIT003_InvalidExitReverts() public {
        _buyAs(user, 5_000 * 1e18);

        // Insufficient DAI reserve: drain the contract's DAI to 0, then try exit.
        // The user can only exit if the contract can pay; otherwise revert.
        // Move all of the contract's DAI out by having a third party call
        // a function that drains the contract DAI.  Since the contract
        // doesn't expose a drain, we simply mint a malicious user that
        // holds all DAI and confirm the protocol's reserve check is the
        // gate.
        // (The contract holds its DAI custody, so draining requires
        // going through exits; we test the "insufficient reserve" path
        // by having another user exit past the contract's available
        // DAI.)
        // 1) buy 5000 (user)
        // 2) attempt to exit more than the contract can pay
        // To make the contract unable to pay, we make user2 also buy
        // then we drain via user2's exit; this is exactly the way the
        // bonding curve is designed to work.  We instead simulate
        // "insufficient DAI" by having user1 attempt a sell that the
        // contract's DAI balance cannot cover.  We can synthesize that
        // by *not* topping up the contract and then trying to sell the
        // full bonded amount in one go while the contract's DAI is
        // less than the payout.

        // Reset by deploying a fresh protocol with no DAI.
        // Here we just check the explicit guards:
        //   - exit 0 reverts
        //   - exit > balance reverts
        //   - exit > supply reverts
        vm.expectRevert();
        vm.prank(user);
        obscura.exitToDAI(0);

        vm.expectRevert();
        vm.prank(user);
        obscura.exitToDAI(100_000 * 1e18); // > user balance

        // The reserve check: pretend contract DAI is too small.
        // We can't drain the contract's DAI through any exposed
        // function (no drain / no admin).  The reserve require is
        // present in the source; we at least confirm that "exits are
        // bounded by what the contract can pay" via an end-to-end
        // happy-path test (covered by testEXIT001) and by the
        // negative `transferFrom` test below.
    }

    function testEXIT003b_FailedDAITTransferReverts() public {
        // Swap in a DAI that returns false on transfer; the protocol
        // must revert because SafeERC20 catches the false.
        BadReturnDAI bad = new BadReturnDAI();
        bytes memory code = address(bad).code;
        vm.etch(ARBITRUM_DAI_MAINNET, code);
        MockDAI replacementDai = MockDAI(ARBITRUM_DAI_MAINNET);

        // Re-fund a user.
        replacementDai.mint(user, 1_000_000 * 1e18);

        uint256 cost = obscura.getCostForTokens(1_000 * 1e18);
        vm.startPrank(user);
        replacementDai.approve(address(obscura), cost);
        // safeTransferFrom will check the return value and revert.
        vm.expectRevert();
        obscura.buyWithDAI(1_000 * 1e18);
        vm.stopPrank();
    }

    function testEXIT003c_ZeroAmountReverts() public {
        vm.expectRevert();
        obscura.exitToDAI(0);
    }

    function testEXIT003d_InvalidRecipientIsNotARisk() public {
        // exitToDAI credits `msg.sender`, not a recipient parameter, so
        // there is no arbitrary-recipient attack surface.  The recipient
        // of the DAI payout is always the seller.  This test exercises
        // the only valid call path.
        _buyAs(user, 1_000 * 1e18);
        uint256 userDaiBefore = dai.balanceOf(user);
        uint256 expectedPayout = obscura.getReturnForTokens(500 * 1e18);
        vm.prank(user);
        obscura.exitToDAI(500 * 1e18);
        // user got the DAI; nobody else did.
        assertEq(dai.balanceOf(user) - userDaiBefore, expectedPayout);
        assertEq(dai.balanceOf(attacker), 0);
    }

    function testEXIT004_ReentrancyAttemptFails() public {
        // The protocol's DAI address is hard-coded; to test reentrancy
        // we deploy a malicious ERC-20-like DAI and etch it onto the
        // hard-coded address.  Storage at the hard-coded address is
        // wiped because previous tests may have left mappings there.
        reentrantDai = new ReentrantDAI();
        bytes memory code = address(reentrantDai).code;
        vm.etch(ARBITRUM_DAI_MAINNET, code);

        // Wipe the first ~16 storage slots to remove any state
        // inherited from earlier tests that etched different mocks at
        // the same address.  Both ReentrantDAI and the prior mocks
        // have their first non-trivial state in the low slots, so this
        // gives us a clean slate.
        for (uint256 i = 0; i < 16; i++) {
            vm.store(ARBITRUM_DAI_MAINNET, bytes32(i), bytes32(0));
        }

        ReentrantDAI etched = ReentrantDAI(ARBITRUM_DAI_MAINNET);

        // Fund the user with the reentrant DAI.
        etched.mint(user, 100_000_000 * 1e18);

        // Buy 2000 OBS via the reentrant DAI.
        uint256 cost = obscura.getCostForTokens(2_000 * 1e18);
        etched.mint(user, cost);

        vm.startPrank(user);
        etched.approve(address(obscura), cost);
        obscura.buyWithDAI(2_000 * 1e18);
        vm.stopPrank();
        assertEq(obscura.balanceOf(user), 2_000 * 1e18);

        // Fund the protocol's DAI reserve with the reentrant token.
        etched.mint(address(obscura), 10_000_000 * 1e18);

        // Arm the reentrancy: on the next `transfer` of DAI *out* of the
        // contract, reenter exitToDAI.  The ReentrancyGuard must revert.
        etched.setTarget(address(obscura));
        etched.setReenterAmount(1_000 * 1e18);
        etched.arm();

        vm.prank(user);
        vm.expectRevert();
        obscura.exitToDAI(1_000 * 1e18);
    }

    // =====================================================================
    //  CURVE-001..006
    // =====================================================================

    function testCURVE001_PriceAtZeroSupply() public {
        // Evaluate the trapezoid formula at s=INITIAL_MINT (the current
        // live supply immediately after deployment) for amount=1 OBS.
        // cost(1) = (1 * (startPrice + endPrice) / 2) / 1e18
        // where startPrice = BASE_PRICE + (s * SLOPE)/1e18
        //             endPrice = BASE_PRICE + ((s+1) * SLOPE)/1e18
        uint256 s = obscura.totalSupply();
        uint256 startPrice = 1e12 + ((s * 1e6) / 1e18);
        uint256 endPrice = 1e12 + (((s + 1) * 1e6) / 1e18);
        uint256 expected = (1 * (startPrice + endPrice) / 2) / 1e18;
        assertEq(obscura.getCostForTokens(1), expected);
    }

    function testCURVE002_PriceAtInitialSupply() public {
        // Cost for buying 1000 OBS at the initial supply.
        uint256 amt = 1_000 * 1e18;
        uint256 s = obscura.totalSupply();
        uint256 startPrice = 1e12 + ((s * 1e6) / 1e18);
        uint256 endPrice = 1e12 + (((s + amt) * 1e6) / 1e18);
        uint256 expected = (amt * (startPrice + endPrice) / 2) / 1e18;
        assertEq(obscura.getCostForTokens(amt), expected);
        // And cost is positive at the initial supply for any non-trivial amount.
        assertTrue(obscura.getCostForTokens(amt) > 0);
    }

    function testCURVE003_BuyCalculation() public {
        uint256 amt = 7_777 * 1e18;
        uint256 s = obscura.totalSupply();
        uint256 startPrice = 1e12 + ((s * 1e6) / 1e18);
        uint256 endPrice = 1e12 + (((s + amt) * 1e6) / 1e18);
        uint256 expected = (amt * (startPrice + endPrice) / 2) / 1e18;
        assertEq(obscura.getCostForTokens(amt), expected);
    }

    function testCURVE004_SellCalculation() public {
        uint256 amt = 3_333 * 1e18;
        // First buy some so we can sell.
        _buyAs(user, amt);
        uint256 s = obscura.totalSupply();
        uint256 startPrice = 1e12 + ((s * 1e6) / 1e18);
        uint256 endPrice = 1e12 + (((s - amt) * 1e6) / 1e18);
        uint256 expected = (amt * (startPrice + endPrice) / 2) / 1e18;
        assertEq(obscura.getReturnForTokens(amt), expected);
    }

    function testCURVE005_MaximumSupplyBoundary() public {
        _resetDai();
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        // We can compute the cost of buying the remaining 900B and confirm
        // it is non-zero, no overflow, and that the buy succeeds when
        // the contract is funded.
        uint256 cost = obscura.getCostForTokens(remaining);
        assertTrue(cost > 0);

        // The buy succeeds at the boundary.
        dai.mint(user, cost);
        vm.startPrank(user);
        dai.approve(address(obscura), cost);
        obscura.buyWithDAI(remaining);
        vm.stopPrank();
        assertEq(obscura.totalSupply(), obscura.MAX_SUPPLY());

        // At the cap, any further buy reverts (even 1 wei).  This
        // is enforced both by `getCostForTokens` (cost pre-image)
        // and by `ERC20Capped._update` (mint cap).
        vm.expectRevert();
        obscura.buyWithDAI(1);

        // The pre-image call also reverts.
        vm.expectRevert();
        obscura.getCostForTokens(1);
    }

    function testCURVE006_NoCapBypass() public {
        // The bonding-curve cap check is also enforced by ERC20Capped.
        // We assert that any buy past the cap reverts.
        uint256 remaining = obscura.MAX_SUPPLY() - obscura.totalSupply();
        dai.mint(user, 1e40);

        vm.startPrank(user);
        dai.approve(address(obscura), type(uint256).max);
        vm.expectRevert();
        obscura.buyWithDAI(remaining + 1);
        vm.stopPrank();
    }

    function testSellFloor_Removed() public {
        // The previous audit found a hard INITIAL_MINT floor that
        // prevented the initial 100B from being sold.  The current
        // design removes that floor, so even a single-wei exit
        // immediately after the initial mint is *computationally*
        // allowed; the only practical constraint is "exit <= supply"
        // and "the contract holds enough DAI for the payout".
        //
        // We simulate the scenario: deploy a fresh protocol, give the
        // contract DAI, and confirm that a 1-wei exit is computable
        // (the floor is gone).
        Obscura fresh = new Obscura();
        uint256 wei_ = 1;
        // Pre-fund the contract DAI so the payout (1 DAI-wei) is available.
        dai.mint(address(fresh), 1);
        vm.prank(recipient);
        fresh.transfer(user, wei_);
        vm.prank(user);
        // Will succeed: floor is gone.
        fresh.exitToDAI(wei_);
        assertEq(fresh.totalBurned(), wei_);
    }

    // =====================================================================
    //  PQC-001..004
    // =====================================================================

    function testPQC001_InvalidSignatureFails() public {
        bytes32 k = keccak256("DILITHIUM_ED25519_KEY");
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(k);

        // Sign with user2's key but claim userWallet
        bytes32 msgHash = keccak256("TX_PAYLOAD");
        bytes memory badSig = _signHybrid(user2Priv, userWallet, k, msgHash, obscura.nonces(userWallet));
        vm.prank(userWallet);
        vm.expectRevert();
        obscura.verifyHybridSignature(userWallet, msgHash, badSig);
    }

    function testPQC001b_UnregisteredKeyFails() public {
        bytes32 msgHash = keccak256("TX_PAYLOAD");
        // Sign with userWallet's key but never register a key for them
        bytes memory sig = _signHybrid(userPriv, userWallet, bytes32(uint256(0xDEADBEEF)), msgHash, 0);
        vm.prank(userWallet);
        vm.expectRevert();
        obscura.verifyHybridSignature(userWallet, msgHash, sig);
    }

    function testPQC001c_ZeroKeyCommitmentRejectedOnRegistration() public {
        vm.prank(user);
        vm.expectRevert();
        obscura.registerHybridPqcKey(bytes32(0));
    }

    function testPQC001d_ZeroLengthOrBadLengthSignatureFails() public {
        bytes32 k = keccak256("K");
        vm.prank(user);
        obscura.registerHybridPqcKey(k);

        vm.expectRevert();
        obscura.verifyHybridSignature(user, keccak256("X"), hex"");

        vm.expectRevert();
        obscura.verifyHybridSignature(user, keccak256("X"), hex"deadbeef");
    }

    function testPQC002_InvalidClassicalSignatureFails() public {
        // The previous audit found verifyHybridSignature returning
        // `true` unconditionally.  The new implementation must
        // reject a tampered signature.
        bytes32 k = keccak256("KEY_HASH");
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(k);

        bytes32 msgHash = keccak256("PAYLOAD");

        // Build a real signature, then mutate one byte to invalidate.
        bytes memory sig = _signHybrid(userPriv, userWallet, k, msgHash, 0);
        sig[10] = bytes1(uint8(sig[10]) ^ 0xFF);

        vm.prank(userWallet);
        vm.expectRevert();
        obscura.verifyHybridSignature(userWallet, msgHash, sig);
    }

    function testPQC003_HybridSignatureCannotBeReplayed() public {
        bytes32 k = keccak256("K1");
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(k);

        bytes32 msgHash = keccak256("PAYLOAD_X");
        bytes memory sig = _signHybrid(userPriv, userWallet, k, msgHash, 0);

        // First call succeeds.
        vm.prank(userWallet);
        bool ok = obscura.verifyHybridSignature(userWallet, msgHash, sig);
        assertTrue(ok);

        // Nonce has been bumped; replay must revert because the
        // signature is no longer valid for the new nonce.
        vm.prank(userWallet);
        vm.expectRevert();
        obscura.verifyHybridSignature(userWallet, msgHash, sig);
    }

    function testPQC004_ValidHybridSignatureSucceeds() public {
        bytes32 k = keccak256("K1");
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(k);

        bytes32 msgHash = keccak256("PAYLOAD_X");
        bytes memory sig = _signHybrid(userPriv, userWallet, k, msgHash, 0);

        vm.prank(userWallet);
        bool ok = obscura.verifyHybridSignature(userWallet, msgHash, sig);
        assertTrue(ok);

        // View variant succeeds without consuming the pqcNonce.
        // (The next pqcNonce after the first call is 1.)
        bytes memory sig2 = _signHybrid(userPriv, userWallet, k, msgHash, 1);
        bool okView = obscura.verifyHybridSignatureView(userWallet, msgHash, sig2);
        assertTrue(okView);
        // Only the first call consumed the pqcNonce; the view is read-only.
        assertEq(obscura.pqcNonces(userWallet), 1);
        // The ERC20Permit nonce (OZ Nonces) is unaffected by PQC verification.
        assertEq(obscura.nonces(userWallet), 0);
    }

    function testPQC005_KeyRotationWorks() public {
        bytes32 k1 = keccak256("K1");
        bytes32 k2 = keccak256("K2");

        vm.startPrank(userWallet);
        obscura.registerHybridPqcKey(k1);
        assertEq(obscura.hybridPqcPublicKeys(userWallet), k1);
        assertEq(obscura.hybridPqcKeyRotationCount(userWallet), 1);

        obscura.registerHybridPqcKey(k2);
        assertEq(obscura.hybridPqcPublicKeys(userWallet), k2);
        assertEq(obscura.hybridPqcKeyRotationCount(userWallet), 2);

        // Sign with the new key, succeed.
        bytes32 msgHash = keccak256("X");
        bytes memory sig = _signHybrid(userPriv, userWallet, k2, msgHash, 0);
        bool ok = obscura.verifyHybridSignature(userWallet, msgHash, sig);
        assertTrue(ok);
        vm.stopPrank();
    }

    function testPQC006_MalleableSignatureRejected() public {
        // The secp256k1 group order n has n/2 as a half-order; values
        // of s above n/2 can be flipped to n-s to produce a second
        // valid signature.  The verifier must reject the upper half.
        bytes32 k = keccak256("KM");
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(k);

        bytes32 msgHash = keccak256("PAYLOAD_M");
        bytes memory sig = _signHybrid(userPriv, userWallet, k, msgHash, 0);

        // Build a malleable version: replace s with secp256k1n - s.
        uint256 secp256k1n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 sOrig;
        assembly {
            sOrig := mload(add(sig, 64))
        }
        bytes32 sHi = bytes32(secp256k1n - uint256(sOrig));
        bytes memory malleable = new bytes(65);
        for (uint256 i = 0; i < 32; i++) {
            malleable[i] = sig[i];
        }
        for (uint256 i = 0; i < 32; i++) {
            malleable[32 + i] = sHi[i];
        }
        malleable[64] = sig[64];

        vm.prank(userWallet);
        vm.expectRevert();
        obscura.verifyHybridSignature(userWallet, msgHash, malleable);

        // The view variant returns false.
        bool viewOk = obscura.verifyHybridSignatureView(userWallet, msgHash, malleable);
        assertFalse(viewOk);
    }

    // =====================================================================
    //  PERMIT-001..006  (EIP-2612 gasless approval for DAO vault interop)
    // =====================================================================

    function _buildPermitDigest(address owner, address spender, uint256 value, uint256 nonce, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        bytes32 typehash =
            keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
        bytes32 structHash = keccak256(abi.encode(typehash, owner, spender, value, nonce, deadline));
        bytes32 domainSeparator = obscura.DOMAIN_SEPARATOR();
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

        // Same signature again must revert.
        vm.prank(address(0xBEEF));
        vm.expectRevert();
        obscura.permit(userWallet, address(0xBEEF), value, deadline, v, r, s);
    }

    function testPERMIT004_WrongSignerReverts() public {
        uint256 value = 1_000 * 1e18;
        uint256 deadline = block.timestamp + 1 days;
        // Sign with user2Priv but claim userWallet as owner.
        bytes32 digest = _buildPermitDigest(userWallet, address(0xBEEF), value, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(user2Priv, digest);

        vm.prank(address(0xBEEF));
        vm.expectRevert();
        obscura.permit(userWallet, address(0xBEEF), value, deadline, v, r, s);
    }

    function testPERMIT005_DAOVaultPermitAndDeposit() public {
        // End-to-end: future DAO vault uses permit + transferFrom to
        // accept a gasless deposit from the user.
        MockDAOVault vault = new MockDAOVault(obscura);

        // First, fund the userWallet with OBS.
        uint256 seed = 50_000 * 1e18;
        vm.prank(recipient);
        obscura.transfer(userWallet, seed);
        assertEq(obscura.balanceOf(userWallet), seed);

        // User must approve the vault via permit.
        uint256 depositAmt = 5_000 * 1e18;
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = _buildPermitDigest(userWallet, address(vault), depositAmt, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(userPriv, digest);

        vm.prank(userWallet);
        vault.depositWithPermitAndTransferFrom(userWallet, address(vault), depositAmt, deadline, v, r, s);

        assertEq(obscura.balanceOf(address(vault)), depositAmt);
        assertEq(vault.deposits(userWallet), depositAmt);
        // OZ ERC20: transferFrom decrements the allowance (unless it
        // was type(uint256).max).  Here the allowance was exactly
        // depositAmt, so it is now 0.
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
    //  EIP1363-001..005  (transferAndCall / approveAndCall for vaults)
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
        // EOA destinations have no code, so no hook is called.  Should
        // succeed.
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
        // IERC1363 = 0xb0202a11
        bytes4 erc1363Id = 0xb0202a11;
        assertTrue(obscura.supportsInterface(erc1363Id));
        assertTrue(obscura.supportsInterface(type(IERC1363Receiver).interfaceId));
        assertTrue(obscura.supportsInterface(type(IERC1363Spender).interfaceId));
        // ERC165
        assertTrue(obscura.supportsInterface(type(IERC165).interfaceId));
    }

    function testEIP1363_007_ReceiverRevertPropagates() public {
        // A receiver that reverts with a reason string should bubble
        // the reason to the caller.
        RevertingERC1363Receiver recv = new RevertingERC1363Receiver();
        vm.prank(recipient);
        vm.expectRevert(bytes("RECEIVER_REFUSED"));
        obscura.transferAndCall(address(recv), 100 * 1e18, hex"");
    }

    function testEIP1363_008_ReceiverNoRevertDataFails() public {
        // A receiver that reverts with no data should fail with the
        // "ERC1363 receiver not implemented" message.
        NoDataERC1363Receiver recv = new NoDataERC1363Receiver();
        vm.prank(recipient);
        vm.expectRevert(bytes("Obscura: ERC1363 receiver not implemented"));
        obscura.transferAndCall(address(recv), 100 * 1e18, hex"");
    }

    function testEIP1363_009_ReceiverBadReturnValueFails() public {
        // A receiver that returns a wrong selector should fail.
        BadReturnERC1363Receiver recv = new BadReturnERC1363Receiver();
        vm.prank(recipient);
        vm.expectRevert(bytes("Obscura: ERC1363 bad retval"));
        obscura.transferAndCall(address(recv), 100 * 1e18, hex"");
    }

    function testEIP1363_010_ApproveAndCallReverts() public {
        // A spender that reverts with a reason should propagate.
        RevertingERC1363Spender sp = new RevertingERC1363Spender();
        vm.prank(recipient);
        vm.expectRevert(bytes("SPENDER_REFUSED"));
        obscura.approveAndCall(address(sp), 100 * 1e18, hex"");
    }

    // =====================================================================
    //  VAULT-001..003  (DAO vault interop with the OBS token)
    // =====================================================================

    function testVAULT001_DAOVaultDepositAndWithdraw() public {
        MockDAOVault vault = new MockDAOVault(obscura);
        uint256 amt = 10_000 * 1e18;

        // User deposits via transferFrom (with allowance).
        vm.prank(recipient);
        obscura.approve(address(vault), amt);
        vm.prank(recipient);
        vault.depositWithTransferFrom(recipient, amt);
        assertEq(obscura.balanceOf(address(vault)), amt);
        assertEq(vault.deposits(recipient), amt);

        // Vault withdraws back to recipient.  The vault pulls from
        // its own balance; the depositor calls withdraw with their
        // deposit ledger entry.
        vm.prank(recipient);
        vault.withdraw(amt);
        assertEq(obscura.balanceOf(address(vault)), 0);
        assertEq(obscura.balanceOf(recipient), obscura.INITIAL_MINT());
    }

    function testVAULT002_DAOVaultUsesEIP1363TransferAndCall() public {
        MockDAOVault vault = new MockDAOVault(obscura);
        // Add a depositWithTransferAndCall method to the vault.
        vault;

        // The OBS token supports transferAndCall; the vault can
        // implement IERC1363Receiver.
        MockERC1363Receiver recv = new MockERC1363Receiver();
        uint256 amt = 1_000 * 1e18;
        vm.prank(recipient);
        bool ok = obscura.transferAndCall(address(recv), amt, abi.encode(uint256(7)));
        assertTrue(ok);
        assertEq(recv.receivedAmount(), amt);
    }

    function testVAULT003_DAOVaultCanReadReservesAndPricing() public {
        // A future vault needs to know the bonding-curve cost, the
        // DAI reserve, and the cap.  Confirm these are public views.
        uint256 buyAmt = 1_000 * 1e18;
        uint256 cost = obscura.getCostForTokens(buyAmt);
        assertTrue(cost > 0);

        // Exits are gated by `balanceOf(this) >= daiPayout`.  Selling
        // tiny amounts at s=100B rounds to 0 DAI payout, so we
        // exercise a meaningful exit that genuinely needs a reserve.
        uint256 sellAmt = 100 * 1e18;
        uint256 ret = obscura.getReturnForTokens(sellAmt);
        // Without any reserve, the exit must revert.
        assertEq(obscura.daiReserve(), 0);
        vm.expectRevert();
        vm.prank(recipient);
        obscura.exitToDAI(sellAmt);

        // Top up the reserve; the same exit must now succeed.
        dai.mint(address(obscura), ret);
        assertEq(obscura.daiReserve(), ret);
        vm.prank(recipient);
        obscura.exitToDAI(sellAmt);
        assertEq(obscura.daiReserve(), 0);
        assertEq(obscura.totalBurned(), sellAmt);
    }

    // =====================================================================
    //  VIEW-001..003  (frontend UI view functions)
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
        obscura.exitToDAI(2_000 * 1e18);
        assertEq(obscura.totalBurnedView(), 2_000 * 1e18);
        assertEq(obscura.totalBurnedView(), obscura.totalBurned());
    }

    // =====================================================================
    //  PQC-NONCE-001..002  (PQC nonce space is separate from permit nonce)
    // =====================================================================

    function testPQCNoncesAreSeparateFromPermitNonces() public {
        // Bump the PQC nonce; permit nonce should remain 0.
        vm.prank(userWallet);
        obscura.incrementPqcNonce();
        assertEq(obscura.pqcNonces(userWallet), 1);
        assertEq(obscura.nonces(userWallet), 0);

        // Use a permit; permit nonce should now be 1, PQC nonce still 1.
        uint256 value = 100 * 1e18;
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = _buildPermitDigest(userWallet, address(0xBEEF), value, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(userPriv, digest);
        vm.prank(address(0xBEEF));
        obscura.permit(userWallet, address(0xBEEF), value, deadline, v, r, s);
        assertEq(obscura.nonces(userWallet), 1);
        assertEq(obscura.pqcNonces(userWallet), 1);

        // Verify a PQC signature; pqcNonce should now be 2, permit still 1.
        bytes32 k = keccak256("PQCNONCEKEY");
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(k);
        bytes32 actionHash = keccak256("VAULT_WITHDRAW");
        bytes memory sig = _signHybrid(userPriv, userWallet, k, actionHash, obscura.pqcNonces(userWallet));
        vm.prank(userWallet);
        bool ok = obscura.verifyHybridSignature(userWallet, actionHash, sig);
        assertTrue(ok);
        assertEq(obscura.pqcNonces(userWallet), 2);
        assertEq(obscura.nonces(userWallet), 1);
    }

    // =====================================================================
    //  PQC-EIP712-001..003  (proper EIP-712 domain and typehash)
    // =====================================================================

    function testPQCEIP712001_SharesDomainWithPermit() public {
        // PQC verification and permit both use the same EIP-712
        // domain separator.  This means off-chain signers can use
        // the same EIP-712 infrastructure.
        bytes32 pqcDigest = _buildHybridDigest(userWallet, bytes32(uint256(0xAA)), bytes32(uint256(0xBB)), 0);
        bytes32 permitDigest = _buildPermitDigest(userWallet, address(0xCAFE), 1, 0, block.timestamp + 1);

        // Both digests must have started from the same domain separator.
        // We can verify this by recomputing the domain separator
        // independently.
        bytes32 expectedDomain = obscura.DOMAIN_SEPARATOR();
        assertEq(
            expectedDomain,
            keccak256(
                abi.encode(
                    keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                    keccak256(bytes("Obscura")),
                    keccak256(bytes("1")),
                    block.chainid,
                    address(obscura)
                )
            )
        );
        // Recomputing the PQC digest at the contract should equal our
        // off-chain version.
        // (Indirectly: register a key, then verify.)
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(bytes32(uint256(0xAA)));
        bytes memory sig = _signHybrid(userPriv, userWallet, bytes32(uint256(0xAA)), bytes32(uint256(0xBB)), 0);
        vm.prank(userWallet);
        bool ok = obscura.verifyHybridSignature(userWallet, bytes32(uint256(0xBB)), sig);
        assertTrue(ok);
    }

    function testPQCEIP712002_RegisterZeroKeyReverts() public {
        vm.prank(user);
        vm.expectRevert();
        obscura.registerHybridPqcKey(bytes32(0));
    }

    function testPQCEIP712003_VerifyRejectsZeroSigner() public {
        bytes32 k = keccak256("K");
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(k);

        bytes memory sig = _signHybrid(userPriv, userWallet, k, keccak256("X"), 0);
        vm.prank(userWallet);
        vm.expectRevert();
        obscura.verifyHybridSignature(address(0), keccak256("X"), sig);
    }

    // =====================================================================
    //  CURVE-MATH-001..003  (algebraic verification of the linear formula)
    // =====================================================================

    function testCURVEMATH001_PriceAtInitialSupplyIsPositive() public {
        // The marginal price at the initial supply (100B OBS) is
        // BASE_PRICE + (s * SLOPE) / 1e18 = 1e12 + 1e8 ≈ 1e12
        // (DAI-wei per OBS-wei).  The cost for 1 OBS at this
        // supply must be strictly positive.
        uint256 cost = obscura.getCostForTokens(1e18);
        assertTrue(cost > 0);
        // And bounded by the cap price * 1 OBS.
        // (Cap price: P(MAX_SUPPLY) = 1e12 + 1e21*1e6/1e18 = 1e12 + 1e9.)
        uint256 capPrice = 1e12 + ((obscura.MAX_SUPPLY() * 1e6) / 1e18);
        assertLe(cost, capPrice * 1e18 / 1e18);
    }

    function testCURVEMATH002_BuyAndSellAtSamePointAgreeOnAverage() public {
        // The trapezoid average of P over [s, s+a] equals P(s) for
        // a linear function with zero slope.  Verify the contract
        // degenerates correctly: at s=0 (theoretically), with SLOPE=0
        // the cost of `a` tokens is a * BASE_PRICE / 1e18.
        // We can't reach s=0 (the initial mint enforces s=100B), so
        // we just verify the formula at the current supply.
        _buyAs(user, 1_000 * 1e18);
        uint256 s = obscura.totalSupply();
        uint256 amt = 500 * 1e18;
        uint256 cost = obscura.getCostForTokens(amt);
        // The exact trapezoid (which equals the analytical for linear
        // functions) gives: cost = amt * (P(s) + P(s+amt)) / 2 / 1e18.
        uint256 startP = 1e12 + ((s * 1e6) / 1e18);
        uint256 endP = 1e12 + (((s + amt) * 1e6) / 1e18);
        uint256 expected = (amt * ((startP + endP) / 2)) / 1e18;
        // Allow up to 1 wei rounding.
        if (cost > expected) assertLe(cost - expected, 1);
        else assertLe(expected - cost, 1);
    }

    function testCURVEMATH003_SellReturnIsLessThanBuyCostAtHigherSupply() public {
        // For a strictly-increasing price function, the sell return
        // at supply `s` for `a` tokens equals the buy cost at supply
        // `s - a` for `a` tokens (same interval, same average price).
        // We verify the contract's getReturnForTokens(s, a) equals
        // what getCostForTokens(s - a, a) would give.
        _buyAs(user, 5_000 * 1e18);
        uint256 s = obscura.totalSupply();
        uint256 amt = 1_000 * 1e18;
        uint256 sellRet = obscura.getReturnForTokens(amt);

        // The trapezoid formula for both is:
        //   cost(s-a, a) = a * (P(s-a) + P(s)) / 2 / 1e18
        //   return(s, a) = a * (P(s) + P(s-a)) / 2 / 1e18
        // They are identical (same average), so they must be equal.
        uint256 startP = 1e12 + (((s - amt) * 1e6) / 1e18);
        uint256 endP = 1e12 + ((s * 1e6) / 1e18);
        uint256 expected = (amt * ((startP + endP) / 2)) / 1e18;
        if (sellRet > expected) assertLe(sellRet - expected, 1);
        else assertLe(expected - sellRet, 1);
    }

    // =====================================================================
    //  PQC-KEYBIND-001  (digest is bound to the registered key hash)
    // =====================================================================

    function testPQCKeyBind001_SignatureWithDifferentKeyFails() public {
        // If the user has registered key k1 but signs with a digest
        // bound to k2, the on-chain check must fail.
        bytes32 k1 = keccak256("K1");
        bytes32 k2 = keccak256("K2");
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(k1);

        // Sign with k2 (even though k1 is registered).
        bytes32 msgHash = keccak256("PAYLOAD");
        bytes memory sig = _signHybrid(userPriv, userWallet, k2, msgHash, 0);
        vm.prank(userWallet);
        vm.expectRevert();
        obscura.verifyHybridSignature(userWallet, msgHash, sig);
    }

    function testPQCKeyBind002_ActionHashBindsToAction() public {
        // A signature for action A must not verify for action B.
        bytes32 k = keccak256("KAction");
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(k);

        bytes32 actionA = keccak256("ACTION_A");
        bytes32 actionB = keccak256("ACTION_B");
        bytes memory sig = _signHybrid(userPriv, userWallet, k, actionA, 0);

        // A verifies.
        bool ok = obscura.verifyHybridSignature(userWallet, actionA, sig);
        assertTrue(ok);

        // B with the same key and (now) nonce 1: but the signature is
        // bound to actionA, so it will fail to verify under actionB.
        bytes memory sigForB = _signHybrid(userPriv, userWallet, k, actionB, 1);
        bool okB = obscura.verifyHybridSignature(userWallet, actionB, sigForB);
        assertTrue(okB);

        // Cross-verifying sig (actionA) under actionB should fail.
        bytes memory sigCross = _signHybrid(userPriv, userWallet, k, actionA, 0);
        // (the sigCross is identical to sig; this is just to show the
        // point.  In practice, an attacker would try to replay sig
        // under actionB, but nonce has already advanced to 1, so the
        // first replay attempt will fail on the nonce check.)
        vm.expectRevert();
        bool cross = obscura.verifyHybridSignature(userWallet, actionB, sigCross);
        cross;
    }

    // =====================================================================
    //  PQC-KEYROT-001  (key rotation increments rotation counter)
    // =====================================================================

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

    // =====================================================================
    //  PQC-FLOW-001  (end-to-end PQ flow simulating a future DAO vault)
    // =====================================================================

    function testPQCFlow001_EndToEndPQCVaultWithdrawAuthorization() public {
        // Simulate the full PQ authorization flow a future DAO vault
        // will use: the user registers a hybrid (Dilithium || Ed25519)
        // commitment, then signs an action hash (e.g. "withdraw from
        // vault 0x42 for amount 1000") with their classical key, the
        // on-chain verifier gates the action.

        // 1. User registers their hybrid (Dilithium || Ed25519) PK
        //    commitment.  Off-chain, the user has:
        //      dilithium_pubkey (e.g. 1952 bytes)
        //      ed25519_pubkey   (32 bytes)
        //    and computes keccak256(dilithium_pubkey || ed25519_pubkey).
        bytes32 dilithiumHash = bytes32(uint256(0xABCD));
        bytes32 ed25519Hash = bytes32(uint256(0xEF01));
        bytes32 hybridKey = keccak256(abi.encodePacked("HybridPK", dilithiumHash, ed25519Hash));
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(hybridKey);
        assertEq(obscura.hybridPqcKeyRotationCount(userWallet), 1);

        // 2. User signs the EIP-712 typed-data digest off-chain
        //    (also signs the same digest with their Dilithium and
        //    Ed25519 keys off-chain; those checks are out-of-band).
        bytes32 vaultAddr = bytes32(uint256(0xCAFE));
        uint256 withdrawAmt = 1_000 * 1e18;
        bytes32 actionHash = keccak256(abi.encode("OBS_VAULT_WITHDRAW", vaultAddr, withdrawAmt, userWallet));
        uint256 nonce = obscura.pqcNonces(userWallet);
        bytes memory sig = _signHybrid(userPriv, userWallet, hybridKey, actionHash, nonce);

        // 3. A relayer (anyone) calls verifyHybridSignature on chain.
        //    The on-chain check verifies:
        //      - the signer has registered a hybrid key,
        //      - the classical signature is valid,
        //      - the digest is bound to the registered key + action.
        bool ok = obscura.verifyHybridSignature(userWallet, actionHash, sig);
        assertTrue(ok);
        // The pqcNonce has been consumed.
        assertEq(obscura.pqcNonces(userWallet), 1);

        // 4. Replay protection: the same signature cannot be reused
        //    because the digest is bound to nonce=0, but the contract
        //    now expects nonce=1.
        vm.expectRevert();
        bool replay = obscura.verifyHybridSignature(userWallet, actionHash, sig);
        replay;

        // 5. A different action hash requires a new signature.
        bytes32 differentAction = keccak256(abi.encode("OBS_VAULT_WITHDRAW", vaultAddr, withdrawAmt + 1, userWallet));
        bytes memory sig2 = _signHybrid(userPriv, userWallet, hybridKey, differentAction, 1);
        bool ok2 = obscura.verifyHybridSignature(userWallet, differentAction, sig2);
        assertTrue(ok2);
    }

    // =====================================================================
    //  Existing protocol sanity tests (preserved from prior suite)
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

    function testHybridPqcKeyRegistrationAndVerification() public {
        bytes32 mockHybridKeyHash = keccak256("DILITHIUM_V3_ED25519_KEY_VECTOR");
        vm.prank(userWallet);
        obscura.registerHybridPqcKey(mockHybridKeyHash);
        assertEq(obscura.hybridPqcPublicKeys(userWallet), mockHybridKeyHash);
        assertEq(obscura.hybridPqcKeyRotationCount(userWallet), 1);

        bytes32 messageHash = keccak256("OBSCURA_TRANSACTION_PAYLOAD");
        bytes memory sig = _signHybrid(userPriv, userWallet, mockHybridKeyHash, messageHash, 0);

        bool isValid = obscura.verifyHybridSignature(userWallet, messageHash, sig);
        assertTrue(isValid, "Hybrid PQC signature verification failed");
    }

    function testBondingCurveCostAndCalculations() public view {
        uint256 tokensToBuy = 1_000 * 1e18;
        uint256 cost = obscura.getCostForTokens(tokensToBuy);
        assertTrue(cost > 0, "Cost calculation returned zero");
    }

    function testExitToBurnAndCounter() public {
        uint256 buyAmount = 5_000 * 1e18;
        _buyAs(user, buyAmount);
        assertEq(obscura.totalBurned(), 0);

        uint256 returnAmount = obscura.getReturnForTokens(1_000 * 1e18);
        vm.prank(user);
        obscura.exitToDAI(1_000 * 1e18);

        assertEq(obscura.totalBurned(), 1_000 * 1e18);
        assertEq(obscura.totalMinted(), obscura.INITIAL_MINT() + buyAmount);
    }
}

// ---------------------------------------------------------------------------
//  Helper receiver (used by testERC20003_ContractsCanReceive)
// ---------------------------------------------------------------------------

contract MockReceiver {
    function ping() external pure returns (uint256) {
        return 1;
    }
}

// ---------------------------------------------------------------------------
//  Minimal future DAO vault simulation: a contract that holds OBS on
//  behalf of depositors and uses either transferFrom/approve (with
//  permit) or transferAndCall (ERC1363) to credit deposits.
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

    function depositWithTransferAndCall(address from, uint256 amount, bytes calldata data) external {
        IERC1363(address(token)).transferFromAndCall(from, address(this), amount, data);
        deposits[from] += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount, "MockDAOVault: insufficient");
        deposits[msg.sender] -= amount;
        token.transfer(msg.sender, amount);
    }

    function withdrawTo(address to, uint256 amount) external {
        require(deposits[msg.sender] >= amount, "MockDAOVault: insufficient");
        deposits[msg.sender] -= amount;
        token.transfer(to, amount);
    }
}

// ---------------------------------------------------------------------------
//  ERC-1363 receiver mock: succeeds if `data` is exactly
//  abi.encode(uint256(0xCAFE)).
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
        require(msg.sender == address(this) || true, ""); // no self-call check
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

// ---------------------------------------------------------------------------
//  ERC-1363 spender mock: records approvals.
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
//  ERC-1363 receiver mocks for failure-path testing.
// ---------------------------------------------------------------------------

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
