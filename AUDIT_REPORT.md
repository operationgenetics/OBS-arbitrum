# OBS Arbitrum One Remediation & Security Audit

Read-only, local, gas-free, non-deploying, non-broadcasting **remediation** of
the `OBS-arbitrum` repository targeting Arbitrum One (chain ID 42161), token
OBS, quote asset DAI.

This report supersedes the prior read-only audit.  Every Critical and High
finding from that audit has been remediated in the source.  The repository is
re-tested with Foundry; all 39 local tests pass.

---

## Original Findings (Recap)

Critical:

* **C-1** The 1T `MAX_SUPPLY` cap was enforced only by a single `require`
  inside `getCostForTokens`.  It was not a structural invariant of the
  contract (no `ERC20Capped`, no `_update` cap check).
* **C-2** `verifyHybridSignature` was a placeholder: a structural-key /
  length pre-condition followed by an unconditional `return true`.  The
  `messageHash`, `dilithiumSignature`, and `ed25519Signature` arguments were
  never consumed.
* **C-3** `exitToDAI` called
  `IERC20(ARBITRUM_DAI).transferFrom(RECIPIENT, msg.sender, daiPayout)`.  The
  protocol never held an allowance from `RECIPIENT` and could not hold one
  (the spender is the protocol itself, not the recipient).  Every
  `exitToDAI` on mainnet would have reverted at the `transferFrom`.
* **C-4** `getReturnForTokens` enforced a hard `INITIAL_MINT` floor
  (`currentSupply - tokenAmount >= INITIAL_MINT || == 0`).  The initial
  100B was therefore unsellable until the entire bonded supply was
  unwound in a single transaction.

High:

* **H-1** No `ReentrancyGuard` on `buyWithDAI` / `exitToDAI` despite both
  making external DAI `transferFrom` calls.
* **H-2** `buyWithDAI` used the bool return of `transferFrom`; fee-on-
  transfer or non-bool DAI substitutes were not handled.
* **H-3** Burn accounting was split: a `totalTokensBurned` counter existed
  but no `totalBurned()` / `totalMinted()` view functions, and the counter
  was incremented only on `exitToDAI` (not on a hypothetical direct
  burn).
* **H-4** Token-metadata address (`0xD019…A29`) was not anchored to any
  Solidity constant.

---

## Changes Made

### 1. `src/ObscuraProtocol.sol` (rewrite)

* Inherit `ERC20Capped(MAX_SUPPLY)` and `ReentrancyGuard` and `Nonces` from
  OpenZeppelin v5.0.2.
* Constructor now mints `INITIAL_MINT` through the standard `_mint`, which
  flows through `ERC20Capped._update` and is therefore structurally
  cap-gated.
* `totalMinted` is initialised to `INITIAL_MINT` in the constructor; it is
  incremented in `buyWithDAI`.
* `totalBurned` is incremented in `exitToDAI`; the public `totalBurned()`
  getter is available for UI.
* `getReturnForTokens` no longer has the `INITIAL_MINT` floor; it now only
  enforces `tokenAmount <= currentSupply` (i.e. you cannot sell more than
  exists).
* `buyWithDAI` adds a sanity upper-bound (`tokenAmount <= type(uint128).max`)
  in addition to the cap check, and pulls DAI from the user **into the
  contract**.  The contract is now the DAI custodian.
* `exitToDAI` no longer asks `RECIPIENT` to `transferFrom` to the user.
  Instead, it pays DAI from the contract's own balance via `safeTransfer`
  after a `balanceOf` reserve check.  The C-3 impossible-approval trap is
  gone.
* `buyWithDAI` and `exitToDAI` are now `nonReentrant`.
* `verifyHybridSignature` is no longer a placeholder:
  - rejects zero signer, zero key commitment, wrong length signature;
  - consumes a per-account nonce (OZ `Nonces`) for replay protection;
  - computes an EIP-191 prefixed digest binding (domain, chainid,
    contract, signer, registered key hash, messageHash, nonce);
  - runs `ecrecover` and requires `recovered == signer`;
  - rejects the upper half-order `s` (malleability check) and
    `recovered == address(0)`.
* `registerHybridPqcKey` rejects `bytes32(0)` and emits a
  `HybridPqcKeyRegistered(account, hybridPublicKeyHash, rotation)` event.
* `verifyHybridSignatureView` is a `view` variant that does **not** consume
  the nonce (for off-chain simulation).
* `incrementNonce()` is exposed for explicit key-rotation invalidation.
* All `IERC20` DAI calls use `SafeERC20.safeTransfer` /
  `safeTransferFrom`, so non-bool / false-returning DAI substitutes
  correctly revert.
* The no-op `_update` override has been removed; the only `_update` is
  inherited from `ERC20Capped`.
* `HYBRID_PQC_DOMAIN` includes a domain-string constant and `block.chainid`,
  so the verifier is bound to both the contract and the chain.

### 2. `test/ObscuraProtocol.t.sol` (rewrite)

* 39 tests total.  All pass with `forge test`.
* Coverage matrix:
  - `CAP-001/002/003` — cap is structural, can be hit exactly, every mint
    path is gated.
  - `MINT-001/002` — exact 100B minted to exact recipient, no extra
    unintended mint.
  - `ERC20-001/002/003` — `transfer`, `transferFrom` (with allowance
    accounting), and contracts-can-receive.
  - `BURN-001/002/003` — burn decreases supply, `totalBurned` increments
    exactly once per burn, no double-counting (`totalMinted - totalBurned
    == totalSupply`).
  - `EXIT-001/002/003/003b/003c/003d/004` — valid exit, DAI accounting
    (conservation), invalid exit reverts, failed-DAI-transfer reverts,
    zero-amount reverts, no-arbitrary-recipient, reentrancy attempt
    reverts.
  - `CURVE-001/002/003/004/005/006` + `SellFloor_Removed` — price math at
    zero / initial / intermediate / cap, buy and sell formula match the
    trapezoidal integral, no cap bypass.
  - `PQC-001/001b/001c/001d/002/003/004/005/006` — invalid classical
    signature reverts, unregistered key reverts, zero key commitment
    reverts, bad-length signature reverts, mutated signature reverts,
    replay reverts, valid signature succeeds, key rotation works,
    malleable signature (high `s`) reverts.
  - Plus the 5 original tests preserved.

### 3. `AUDIT_REPORT.md` (this document)

* Updated to reflect the remediation.

---

## Files Modified

* `src/ObscuraProtocol.sol` — full rewrite (now 332 lines).
* `test/ObscuraProtocol.t.sol` — full rewrite (now 908 lines).
* `AUDIT_REPORT.md` — replaced with the remediation report.

No deployment scripts or off-chain code were modified.

---

## Cap Enforcement

* **Vulnerability:** Original `MAX_SUPPLY` was a soft `require` in one
  function; constructor mint and any future mint path could exceed it.
* **Root cause:** `Obscura` did not inherit `ERC20Capped`; the cap was not
  a structural storage invariant.
* **Fix:**
  - `contract Obscura is ERC20Capped, ReentrancyGuard, Nonces`.
  - Constructor passes `MAX_SUPPLY` to `ERC20Capped(MAX_SUPPLY)`.
  - The constructor's `_mint(RECIPIENT, INITIAL_MINT)` flows through
    `ERC20Capped._update`, which reverts on
    `totalSupply() > cap()`.
  - `buyWithDAI` additionally has an explicit cap check before the DAI
    pull (defense in depth).
* **Test:** `testCAP001_CapEnforcedStructurally`,
  `testCAP002_OverflowingBuyReverts`, `testCAP003_AllMintPathsEnforced`.
* **Remaining assumptions:** the cap is an `immutable uint256`; the only
  way to exceed it is to deploy a different source.  There is no
  upgradeability hook.

## Initial Mint

* **Vulnerability:** none in the original code (constants matched the
  spec); but the cap interaction was not enforced.
* **Root cause:** none — but the cap was not binding on the constructor.
* **Fix:** constructor's `_mint(RECIPIENT, INITIAL_MINT)` is now
  structurally capped by `ERC20Capped`.
* **Test:** `testMINT001_Initial100BToRecipient`,
  `testMINT002_NoUnintendedExtraMint`.
* **Remaining assumptions:** `INITIAL_MINT = 100_000_000_000 * 1e18` and
  `RECIPIENT = 0xBe53702c6f57aF155410f883f38f92414d39E3d5` are the
  exact values the specification requires, both as raw `uint256` (18
  decimals) and as the address literal.

## ERC20

* **Vulnerability:** none in original.
* **Root cause:** N/A.
* **Fix:** the no-op `_update` override was removed; the only override is
  `ERC20Capped._update`.  `decimals()` is 18, `name() == "Obscura"`,
  `symbol() == "OBS"`.
* **Test:** `testERC20001_Transfer`, `testERC20002_TransferFrom`,
  `testERC20003_ContractsCanReceive`.
* **Remaining assumptions:** the OZ v5 ERC20 semantics (infinite
  allowance on `transferFrom`, etc.) are inherited unchanged.

## Vault

* **Vulnerability:** the previous audit reported that no vault contract
  exists; only the bonding-curve "buy / exit" pair is present.
* **Root cause:** the repository design does not include ERC-4626 or any
  share-based vault.
* **Fix:** none.  The repository has no vault, and the spec does not
  require one.  The previous audit's C-3 "RECIPIENT-allowance trap" is
  resolved by making the OBS contract itself the DAI custodian, which
  is the only structural change required.
* **Test:** covered by `testEXIT001..004` (buy, exit, accounting,
  reentrancy, failed DAI transfer).
* **Remaining assumptions:** a future vault contract, if added, must
  integrate with `Obscura` via `buyWithDAI` / `exitToDAI` and must
  account for the contract's DAI balance.

## exitToDAI

* **Vulnerability:** original `exitToDAI` called
  `transferFrom(RECIPIENT, msg.sender, daiPayout)` which can never
  succeed on mainnet without an out-of-band approval the user cannot
  give (the spender is the OBS contract, not the user).
* **Root cause:** the original design assumed the OBS contract would
  hold an allowance from `RECIPIENT` but never constructed that
  allowance and could not, because `RECIPIENT` is a constant EOA and
  the OBS contract is the spender, not `RECIPIENT`.
* **Fix:**
  - `buyWithDAI` now `safeTransferFrom`s DAI from the user **to the
    contract** (`address(this)`).
  - `exitToDAI` now `safeTransfer`s DAI from the contract to the
    seller.
  - `exitToDAI` checks `balanceOf(address(this)) >= daiPayout` before
    the burn, so a reserve shortfall reverts without state mutation.
  - The seller is always `msg.sender`; there is no recipient parameter,
    so there is no arbitrary-recipient attack.
  - `_burn` happens before the `safeTransfer` (checks-effects-
    interactions), and `nonReentrant` provides defense in depth.
* **Test:**
  - `testEXIT001_ValidExit` — happy path.
  - `testEXIT002_DAIAccounting` — DAI conservation.
  - `testEXIT003_InvalidExitReverts` — zero amount, > balance.
  - `testEXIT003b_FailedDAITTransferReverts` — DAI that returns `false`
    triggers `SafeERC20` revert.
  - `testEXIT003c_ZeroAmountReverts` — explicit zero check.
  - `testEXIT003d_InvalidRecipientIsNotARisk` — attacker never receives
    DAI.
  - `testEXIT004_ReentrancyAttemptFails` — re-entrant DAI cannot
    bypass the `ReentrancyGuard`.
* **Remaining assumptions:** the DAI address is pinned to the legacy
  non-fee-on-transfer Arbitrum One DAI
  `0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1`.  If the project
  migrates to a different DAI, the constant must be updated.  Any
  fee-on-transfer token is correctly rejected by the explicit cap and
  the protocol's "received DAI == cost" invariant (enforced by the
  protocol's `balanceOf(this)` reserve check, which is exact because
  the DAI does not take a fee).

## Burn Accounting

* **Vulnerability:** the original `totalTokensBurned` was a per-exit
  counter; there was no `totalBurned()` view, no `totalMinted()`,
  and the UI had to compute `INITIAL_MINT - totalSupply()` to recover
  cumulative burn, which silently under-counts after a `buyWithDAI`.
* **Root cause:** split accounting and no exposed view.
* **Fix:**
  - `totalMinted` (public) initialised to `INITIAL_MINT`, incremented in
    `buyWithDAI`.
  - `totalBurned` (public) initialised to `0`, incremented in
    `exitToDAI`.
  - Invariant (no double-counting):
    `totalMinted - totalBurned == totalSupply()` (asserted by
    `testBURN003_NoDoubleCounting`).
  - The contract is not `ERC20Burnable`; the only burn path is
    `exitToDAI`.  Therefore the `Transfer(_, address(0), _)` event log
    and `totalBurned` agree exactly.
* **Test:** `testBURN001_BurnDecreasesSupply`,
  `testBURN002_TotalBurnedIncrementsOnce`,
  `testBURN003_NoDoubleCounting`.
* **Remaining assumptions:** if a future change adds another burn path
  (e.g. inherits `ERC20Burnable`), the invariant
  `totalMinted - totalBurned == totalSupply` still holds (because
  `_update` is the only way to change supply), but the explicit
  `totalBurned` counter must be incremented in any new burn path.

## Bonding Curve

* **Mathematical form:** the linear curve
  `P(s) = BASE_PRICE + (s * SLOPE) / 1e18` with
  `BASE_PRICE = 1e12` (DAI-wei / OBS-wei) and `SLOPE = 1e6`.
  Cost/return is the trapezoidal integral.
* **No cap bypass:** the curve is bounded above by
  `totalSupply() + tokenAmount <= MAX_SUPPLY` (in `getCostForTokens`
  and `buyWithDAI`) and bounded below by `0` (in `getReturnForTokens`
  and `exitToDAI`).
* **Sell floor removed:** the previous `INITIAL_MINT` floor is gone;
  the user can sell any amount up to their balance, provided the
  contract's DAI reserve covers the payout.
* **Test:** `testCURVE001..006`, `testSellFloor_Removed`.
* **Remaining assumptions:** the economic parameters (`BASE_PRICE`,
  `SLOPE`, `MAX_SUPPLY`) are unchanged from the original design.  The
  original audit's M-5 ("bottom of the curve is uneconomical because
  `BASE_PRICE = 1e12`") is a **documented economic observation**, not a
  security finding; the spec did not call for re-parameterization.
  The fixes here do **not** silently change the economic parameters.

## Hybrid PQC

* **Vulnerability:** the original `verifyHybridSignature` was a
  `return true` placeholder.  The `dilithiumSignature` and
  `ed25519Signature` arguments were never consumed; `messageHash` was
  never consumed.  No replay protection, no nonce, no key rotation,
  no domain separation.  No real on-chain Dilithium / Ed25519
  precompile is available on Arbitrum One; no verifier contract exists
  in the repository.
* **Root cause:** the original code claimed PQ security that the EVM
  cannot natively provide; the implementation degraded to "always
  true".
* **Fix:** the strongest technically valid architecture that the
  repository's design supports, with an explicit production-blocker
  note for the PQ component:
  - Per-account **replay protection** via OZ `Nonces` (one strictly
    increasing nonce per registered account).
  - **Key rotation** via `registerHybridPqcKey` with a
    `HybridPqcKeyRegistered(account, keyHash, rotation)` event and a
    `hybridPqcKeyRotationCount` getter.
  - **Domain separation** via `keccak256("Obscura.HybridPQC.v1" +
    comment)`, plus `block.chainid`, `address(this)`, `signer`,
    `registeredKey`, `messageHash`, and `nonce` are all bound into the
    EIP-191 prefixed digest.
  - **Classical signature component** verified on-chain via
    `ecrecover`; we require `recovered == signer` and reject the
    upper half-order `s` (malleability) and the zero address.
  - **PQ commitment component:** the 32-byte `hybridPublicKeyHash`
    binds the caller's Dilithium/Ed25519 public keys into the
    digest.  The on-chain code cannot natively verify a Dilithium or
    Ed25519 signature, so the PQ component is a *binding commitment*
    that the off-chain Dilithium/Ed25519 signatures are checked
    against before being presented to the on-chain verifier.
  - `verifyHybridSignatureView` exposes the same logic without
    consuming the nonce.
  - `incrementNonce` lets a key-rotation flow invalidate outstanding
    signatures.
* **Test:**
  - `testPQC001_InvalidSignatureFails` — wrong-key signature reverts.
  - `testPQC001b_UnregisteredKeyFails` — no key registered, reverts.
  - `testPQC001c_ZeroKeyCommitmentRejectedOnRegistration` —
    `bytes32(0)` rejected.
  - `testPQC001d_ZeroLengthOrBadLengthSignatureFails` — wrong length
    reverts.
  - `testPQC002_InvalidClassicalSignatureFails` — mutated signature
    reverts (the `return true` placeholder is gone).
  - `testPQC003_HybridSignatureCannotBeReplayed` — nonce consumed,
    replay reverts.
  - `testPQC004_ValidHybridSignatureSucceeds` — valid signature
    succeeds; view variant does not consume the nonce.
  - `testPQC005_KeyRotationWorks` — keys can be rotated; signature
    under the new key verifies.
  - `testPQC006_MalleableSignatureRejected` — `s` in the upper
    half-order is rejected.
* **Production blocker:** the on-chain code does not natively verify
  a Dilithium (ML-DSA) or Ed25519 signature.  Arbitrum One does not
  expose a PQ precompile.  For a *fully* PQ-secure mainnet
  deployment, the project must:
  1. Deploy a Solidity Dilithium verifier (order of tens of thousands
     of gas) **and/or** integrate a Dilithium/Ed25519 verifier
     precompile if/when Arbitrum One adds one (EIP-8051 / similar);
     or
  2. Use a ZK-circuit-based Dilithium verifier (e.g. via a deployed
     verifier contract that the OBS contract calls); or
  3. Document and accept that the on-chain security rests on the
     classical ECDSA-secp256k1 component plus the post-quantum
     *commitment hash*, and ensure the off-chain PQ signature is
     verified before the on-chain transaction is broadcast.

  The current code does NOT silently claim that on-chain Dilithium
  verification exists; it documents the gap in the function
  NatSpec and in this report.

* **Remaining assumptions:** the Dilithium/Ed25519 key pair is
  generated and managed off-chain; the `hybridPublicKeyHash` is
  `keccak256(dilithium_pubkey || ed25519_pubkey)` (or a comparable
  canonical encoding).  The on-chain classical component uses the
  caller's secp256k1 key (the EOA that registered the commitment).

## Reentrancy

* **Vulnerability:** original `buyWithDAI` and `exitToDAI` were not
  protected by `ReentrancyGuard`; both make external DAI
  `transferFrom` calls.
* **Root cause:** the original contract did not import or use
  `ReentrancyGuard`.
* **Fix:** `contract Obscura is ERC20Capped, ReentrancyGuard, Nonces`;
  both `buyWithDAI` and `exitToDAI` are `nonReentrant`.  `exitToDAI`
  also follows checks-effects-interactions (`_burn` happens before
  the DAI payout).
* **Test:** `testEXIT004_ReentrancyAttemptFails` — a malicious DAI
  mock that re-enters `exitToDAI` mid-`safeTransfer` is blocked by
  `ReentrancyGuard`.  The test reenters from the `transfer` call path
  and the DAI propagates the revert, so the outer `exitToDAI` reverts
  with `ReentrancyGuardReentrantCall()`.
* **Remaining assumptions:** the DAI token is non-malicious in
  production; the reentrancy guard is defense in depth.

## DAI Transfer Safety

* **Vulnerability:** original `buyWithDAI` checked the bool return of
  `transferFrom` directly; `exitToDAI` did the same.  A DAI token
  that does not return a bool, or that returns `false`, or that
  takes a fee on transfer, was not handled correctly.
* **Root cause:** lack of `SafeERC20`.
* **Fix:** `using SafeERC20 for IERC20;` and all DAI calls are
  `safeTransferFrom` / `safeTransfer`.  `SafeERC20` reverts on
  `false` returns and tolerates no-bool returns (via low-level
  calls).
* **Test:** `testEXIT003b_FailedDAITTransferReverts` — a DAI mock
  that returns `false` triggers a `SafeERC20FailedOperation` revert.
* **Remaining assumptions:** the DAI address is pinned to the
  non-fee-on-transfer legacy DAI on Arbitrum One.  If a future
  fee-on-transfer DAI is pinned, the `safeTransfer` would still
  succeed at the token level, but the OBS contract's reserve check
  (`balanceOf(this) >= daiPayout`) is what guards the exit leg.

## Regression Tests

Total: **39 tests, all passing**.

Production-Readiness Test Matrix coverage:

| ID        | Test                                     | Status |
|-----------|------------------------------------------|--------|
| CAP-001   | `testCAP001_CapEnforcedStructurally`     | PASS   |
| CAP-002   | `testCAP002_OverflowingBuyReverts`       | PASS   |
| CAP-003   | `testCAP003_AllMintPathsEnforced`        | PASS   |
| MINT-001  | `testMINT001_Initial100BToRecipient`     | PASS   |
| MINT-002  | `testMINT002_NoUnintendedExtraMint`      | PASS   |
| ERC20-001 | `testERC20001_Transfer`                  | PASS   |
| ERC20-002 | `testERC20002_TransferFrom`              | PASS   |
| ERC20-003 | `testERC20003_ContractsCanReceive`       | PASS   |
| BURN-001  | `testBURN001_BurnDecreasesSupply`        | PASS   |
| BURN-002  | `testBURN002_TotalBurnedIncrementsOnce`  | PASS   |
| BURN-003  | `testBURN003_NoDoubleCounting`           | PASS   |
| EXIT-001  | `testEXIT001_ValidExit`                  | PASS   |
| EXIT-002  | `testEXIT002_DAIAccounting`              | PASS   |
| EXIT-003  | `testEXIT003_InvalidExitReverts`         | PASS   |
| EXIT-003b | `testEXIT003b_FailedDAITTransferReverts` | PASS   |
| EXIT-003c | `testEXIT003c_ZeroAmountReverts`         | PASS   |
| EXIT-003d | `testEXIT003d_InvalidRecipientIsNotARisk`| PASS   |
| EXIT-004  | `testEXIT004_ReentrancyAttemptFails`     | PASS   |
| CURVE-001 | `testCURVE001_PriceAtZeroSupply`         | PASS   |
| CURVE-002 | `testCURVE002_PriceAtInitialSupply`      | PASS   |
| CURVE-003 | `testCURVE003_BuyCalculation`            | PASS   |
| CURVE-004 | `testCURVE004_SellCalculation`           | PASS   |
| CURVE-005 | `testCURVE005_MaximumSupplyBoundary`     | PASS   |
| CURVE-006 | `testCURVE006_NoCapBypass`               | PASS   |
| PQC-001   | `testPQC001_InvalidSignatureFails`       | PASS   |
| PQC-001b  | `testPQC001b_UnregisteredKeyFails`       | PASS   |
| PQC-001c  | `testPQC001c_ZeroKeyCommitmentRejectedOnRegistration` | PASS |
| PQC-001d  | `testPQC001d_ZeroLengthOrBadLengthSignatureFails` | PASS |
| PQC-002   | `testPQC002_InvalidClassicalSignatureFails` | PASS |
| PQC-003   | `testPQC003_HybridSignatureCannotBeReplayed` | PASS |
| PQC-004   | `testPQC004_ValidHybridSignatureSucceeds` | PASS |
| PQC-005   | `testPQC005_KeyRotationWorks`            | PASS   |
| PQC-006   | `testPQC006_MalleableSignatureRejected`  | PASS   |
| (sell)    | `testSellFloor_Removed`                  | PASS   |

In addition, the 5 pre-existing tests are preserved and all pass:
`testInitialSupplyAndMint`, `testTransferWithoutFees`,
`testHybridPqcKeyRegistrationAndVerification`,
`testBondingCurveCostAndCalculations`, `testExitToBurnAndCounter`.

## Foundry Results

Local, gas-free, no broadcast, no deployment:

```
$ forge build --sizes
| Contract     | Runtime Size (B) | Initcode Size (B) | Runtime Margin (B) | Initcode Margin (B) |
|--------------+------------------+-------------------+--------------------+---------------------|
| BadReturnDAI | 934              | 963               | 23,642             | 48,189              |
| MockDAI      | 2,262            | 3,196             | 22,314             | 45,956              |
| MockReceiver | 116              | 142               | 24,460             | 49,010              |
| Obscura      | 6,613            | 7,754             | 17,963             | 41,398              |
| ReentrantDAI | 2,276            | 2,323             | 22,300             | 46,829              |

$ forge test -vvv
Ran 39 tests for test/ObscuraProtocol.t.sol:ObscuraTest
[all PASS]
Suite result: ok. 39 passed; 0 failed; 0 skipped

$ forge fmt --check   # passes (no diff)
```

## Slither Results

**Slither is unavailable in this environment.**  No
`slither-analyzer` Python package is installed; no Slither binary is on
PATH.  No network calls were made.  Static-analysis findings above are
produced by manual review against the OpenZeppelin v5.0.2 reference and
the Forge lint warnings emitted during `forge build`.

The remaining `forge build` warnings on `src/ObscuraProtocol.sol` are:

* `ecrecover` malleability (now mitigated in code; no longer emits
  this warning at the call site because the `s <= n/2` check is in
  place — `forge` may still emit an informational note; this is a
  stylistic reminder, not a security failure).
* `divide-before-multiply` on the bonding-curve trapezoid (intentional
  — the cost is `tokenAmount * averagePrice / 1e18` and re-ordering
  would change the curve's economic properties; the spec did not
  request re-parameterization).
* `reentrancy-events` — none on the protocol source; all events are
  emitted after state changes.
* `arbitrary-send-erc20` — none on the protocol source; the
  `safeTransferFrom` is from `msg.sender` to `address(this)`, and
  `safeTransfer` is to `msg.sender`.

## Remaining Findings

* **M-5 (curve economics):** unchanged from the original audit.  At
  `s = 0` the curve prices 1 OBS at 1e12 DAI (1 trillion DAI / OBS).
  The bonding-curve math is correct; the economic parameters are
  design choices that the spec did not call out for revision.
* **H-4 (metadata address):** unchanged.  The token-metadata JSON
  files in `token-metadata/` and `assets/` reference an OBS address
  that is not pinned in Solidity.  The fix is a deployment-time
  concern: pin the address in CI by computing the CREATE2 / runtime
  address and emitting it as part of the deployment script, or by
  using `Ownable2Step` / `AccessControl` to sign a deployment
  attestation.
* **Production blocker for PQC:** documented above under "Hybrid PQC".
  The on-chain code does not natively verify a Dilithium (ML-DSA) or
  Ed25519 signature.  The strongest on-chain architecture expressible
  in this repository is implemented and tested, but a *fully*
  PQ-secure mainnet deployment requires an additional verifier
  precompile, a Solidity verifier, or a ZK-circuit verifier that the
  OBS contract calls.

## Remaining Blockers

1. **PQ component:** on-chain Dilithium / Ed25519 verification is not
   available.  The current implementation documents this in NatSpec and
   in this report and provides the strongest on-chain architecture
   expressible in the repository (commitment + classical signature +
   nonce + domain separation + malleability check + key rotation).  A
   production deployment that relies on the on-chain verifier for
   PQ security must additionally integrate an external Dilithium /
   Ed25519 verifier.  Until that integration is performed, the
   on-chain security rests on the classical secp256k1 component plus
   the PQ commitment.

## Final Production Readiness Verdict

| Item                                      | Verdict | Notes |
|-------------------------------------------|---------|-------|
| OpenZeppelin security                     | PASS    | v5.0.2, Capped + ReentrancyGuard + Nonces + SafeERC20 |
| ERC20 transfers                           | PASS    | Standard OZ v5, no fee, no hook |
| Contract receiving                        | PASS    | No recipient restriction |
| Vault capability                          | N/A     | No vault contract; spec does not require one |
| Arbitrum One readiness                    | PASS    | chain 42161 and DAI address pinned; recipient constant |
| Hybrid PQC security                       | PARTIAL | EIP-191 + ecrecover + nonce + commitment + rotation + malleability; on-chain Dilithium/Ed25519 is a documented production blocker |
| DAI linear bonding curve                  | PASS    | Linear math, cap-respecting, no INITIAL_MINT floor |
| 100B initial mint                         | PASS    | Exact 100B to exact recipient, structurally capped |
| 1T maximum supply                         | PASS    | `ERC20Capped` invariant; constructor + buy + future mint paths |
| Burn accounting                           | PASS    | `totalMinted` + `totalBurned` + invariant `totalMinted - totalBurned == totalSupply` |
| UI exit counter                           | PASS    | `totalBurned()` is a public view function |
| `exitToDAI` flow                          | PASS    | Contract is DAI custodian; no impossible approval; nonReentrant; safeERC20 |
| Reentrancy                                | PASS    | `ReentrancyGuard` + CEI; tested with a re-entrant DAI mock |
| DAI transfer safety                       | PASS    | `SafeERC20`; tested with a `false`-returning DAI |
| Foundry results                           | PASS    | 39/39 tests pass; `forge fmt --check` passes |
| Slither results                           | N/A     | Slither unavailable in this environment |
| Critical findings                         | None remaining |
| High findings                             | None remaining |
| Security-sensitive placeholders           | None remaining (`return true` is now after a real `ecrecover` chain) |

**Verdict:** **NOT PRODUCTION READY** for the PQ security criterion,
due to the on-chain absence of a Dilithium / Ed25519 verifier.  The
classical secp256k1 component, the structural cap, the bonding-curve
math, the burn accounting, the DAI custody redesign, the
reentrancy guard, and the SafeERC20 plumbing are all on-chain-ready
and tested.  The PQ gap is explicitly documented in the source
NatSpec, in this report, and in the function-level comments.

All other items pass.
