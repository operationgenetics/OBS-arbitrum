# OBS Arbitrum One — Audit & Production-Readiness Report

**Artefact:** `src/ObscuraProtocol.sol` (`Obscura`), `src/PqcWotsVerifier.sol`,
`src/PqcWotsPlus.sol`
**Toolchain:** Foundry, solc **0.8.30**, `evm_version = "cancun"`,
`via_ir = true`, `optimizer_runs = 200`
**Suite:** 175 tests (unit + fuzz + invariant), all passing
**Date:** 2026-09-04

---

## Verdict

The token was **not deployable** when this pass began, and the reason had
survived three prior audit passes and a green 154-test suite.

`Obscura` compiled to **26,089 bytes** of runtime code against the
EIP-170 limit of **24,576**. It was 1,513 bytes over. Arbitrum Nitro
enforces EIP-170, so every deployment attempt would have failed — after
paying gas, and without a useful error. The suite never caught it because
`forge test` does not enforce the code-size limit: the tests were passing
over a contract that could not exist on chain.

That is now fixed, along with two functional gaps in the post-quantum
guard, two precision defects in the curve, a benchmark that measured
nothing, and metadata that advertised a burn tax the contract does not
implement.

| | Before | After |
|---|---|---|
| Runtime code | 26,089 B (**1,513 over EIP-170**) | **23,647 B** (929 under) |
| Deployable on Arbitrum One | **No** | Yes |
| Tests | 154 unit | 175 — unit, fuzz and invariant |
| Size enforced anywhere | Nowhere | CI + test + forge script + `deploy.js` |
| CI status | Red (`forge fmt --check` failing) | Green |
| Reserve extractable by rounding | Yes, ~`amount/2e18` DAI-wei | No |
| PQC verify gas (2^20 tree) | 612,560 | **606,424** |

The contract now meets the brief. Remaining risks are design choices of
the deployer, documented under
[Constraints carried forward](#constraints-carried-forward) — the
un-backed initial mint is the one a buyer must read.

---

## Findings

### C-1 — Critical — Contract exceeded EIP-170 and was undeployable

`Obscura`'s runtime code was 26,089 bytes. EIP-170 caps deployed runtime
code at 24,576 bytes and Arbitrum Nitro enforces it. `forge build
--sizes` reported the overage and exited non-zero; nothing in the
project's workflow ran it.

The overage was not one hot spot. Measured by selective removal at the
original settings, the whole WOTS+ hash-chain implementation accounted
for only 1,262 bytes and the hybrid attestation path for 1,155 — the
weight was spread evenly across a contract carrying an ERC-20, a
bonding curve, ERC-20 Votes checkpointing, ERC-1363, a WOTS+ verifier
and a dual-signature registry. Lowering `optimizer_runs` to 1 saved 591
bytes, nowhere near enough.

**Fix, in two parts.**

1. **The WOTS+ verifier moved into its own runtime**
   (`src/PqcWotsVerifier.sol`, 1,844 bytes). `Obscura` reaches it with
   `STATICCALL` from `_checkWots`.

   The trust model is preserved exactly. `Obscura` does **not** accept a
   verifier address from anyone — it runs `new PqcWotsVerifier()` inside
   its own constructor and stores the result in an `immutable`:

   ```solidity
   WOTS_VERIFIER = new PqcWotsVerifier();
   ```

   The verifier's code is therefore fixed by `Obscura`'s creation code,
   cannot be chosen by the deployer, cannot be swapped afterwards, and
   has no owner, no storage and no state-changing function. Had the
   address been a constructor parameter, whoever supplied it would have
   controlled whether a post-quantum signature was considered valid —
   which would have destroyed the very property the WOTS+ path exists to
   provide. Splitting across two runtimes moves where the keccak256 work
   executes, not who is trusted to perform it.

   The split turned out to be **cheaper as well as smaller**: passing
   the proof as calldata to the verifier beats copying a large memory
   struct inside a single frame, worth ~5–6k gas per verification
   (591,734 → 586,796 at depth 4; 612,560 → 606,424 at depth 20).

2. **The compiler was pinned forward.** The project was on solc 0.8.20
   with no `evm_version`, so the target drifted with the toolchain.
   solc 0.8.26+ generates materially smaller code here; `foundry.toml`
   now pins `solc_version = "0.8.30"` and `evm_version = "cancun"`
   (supported on Arbitrum One since ArbOS 32), making the build
   reproducible and the size result stable.

**Result:** 23,647 bytes, 929 bytes under the limit — with `pqcBurn` and
`pqcTransferAndCall` (below) added on top.

### H-1 — High — Nothing in the project could detect C-1

`forge test` does not enforce EIP-170, so a 154-test green suite told the
team the contract was production-ready while it was undeployable. A
finding that no test can express will recur.

**Fix — four independent guards, one per path a deployment can take:**

- CI runs `forge build --sizes`, which exits non-zero on an overage
  (verified: exit code 1 when forced over the limit). The workflow
  already ran this step — but CI was red on `forge fmt --check`, so a
  failure here told nobody anything new. Formatting is fixed, so the
  size gate is now a signal rather than noise.
- `testGUARD023_RuntimeCodeIsUnderEip170` asserts
  `address(obscura).code.length <= 24_576` for both runtimes.
- `script/DeployObscura.s.sol` re-checks the size after construction,
  alongside the cap, the initial mint and the recipient.
- `deploy.js` reads `deployedBytecode` from the artefact and refuses to
  broadcast rather than burn gas on a rejected deployment.

### M-1 — Medium — The PQC guard had no authorised burn path

The contract's own NatSpec claimed the guard rejects every debit
"*unless a WOTS+ signature over the exact tuple was verified in the same
call*", and listed burns among them. No such path existed for a burn:
`ERC20Burnable.burn` and `burnFrom` hit `_update`, found no armed
authorisation, and reverted with `PqcGuardActive`.

A guarded account could therefore **never burn its tokens**, and the
documentation said otherwise.

**Fix:** `pqcBurn(uint256 value, WotsProof calldata proof)`, with its own
`PQC_ACTION_BURN` domain tag and `burnActionHash`. The tag is distinct
from `PQC_ACTION_EXIT` on purpose: both debit to `address(0)`, and a
shared digest would have let an authorisation to destroy tokens double as
an authorisation to withdraw from the DAI reserve
(`testGUARD018_BurnDigestIsNotExitDigest`).

### M-2 — Medium — The guard blocked the one-transaction vault deposit

ERC-1363 `transferAndCall` is the path the brief asks for: move OBS into
a DAO vault and notify it in a single transaction. Under the guard it
reverted, with no authorised equivalent. The accounts with the most to
protect were exactly the accounts locked out of the vault-deposit path.

**Fix:** `pqcTransferAndCall(address to, uint256 value, bytes data,
WotsProof proof)`.

The digest commits to `keccak256(data)`, not just `(to, value)`. A vault
reads `data` to decide **who gets credited**; leaving it unsigned would
let anyone who saw the authorisation in the mempool re-target the deposit
to themselves while keeping `to` and `value` intact
(`testGUARD020_TransferAndCallDataIsBound`).

Ordering: the leaf is consumed, the authorisation is disarmed, the
transfer settles, and only then does the untrusted receiver hook run — so
the callback has no standing authorisation to ride. `nonReentrant` is the
primary defence and `testGUARD021_NoStandingAuthDuringCallback` pins the
ordering behind it.

### M-3 — Medium — The solvency disclosure understated liabilities

`curveLiabilities()` re-implemented the trapezoid inline as
`(s * ((BASE_PRICE + endPrice) / 2)) / 1e18`, halving the price sum
before scaling. `reserveBackingRatioBps()` divides the reserve by this
number, so understating it **overstated the disclosed backing ratio** —
the one figure that surfaces the un-backed initial mint to a buyer.

**Fix:** `curveLiabilities()` now calls `_integral(0, s, s)`, the same
integral the curve charges. `testCURVE009` asserts it equals a full
redemption of the circulating supply exactly.

### L-1 — Low — The bonding-curve integral was not exact

`_integral` computed `(amount * ((loPrice + hiPrice) / 2)) / 1e18`. When
the price sum is odd, halving first discards the odd bit and then
multiplies that error by `amount`, understating a trade by up to
`amount / 2e18` DAI-wei.

The tests already encoded the correct formula
(`(amt * (startPrice + endPrice) / 2) / 1e18`) and passed only because
the chosen inputs happened to produce even sums — so implementation and
specification disagreed silently.

**Fix:** `(amount * (loPrice + hiPrice)) / 2 / 1e18`. Both endpoints are
bounded by the 1 T cap, so the wider intermediate is at most
`1e30 * 2e18 = 2e48` and cannot overflow.

Round-trip neutrality is unaffected and re-asserted
(`testCURVE008`): a buy and an immediate exit of the same size integrate
the same interval, so the reserve cannot be milked by cycling.

### M-4 — Medium — A split purchase could be redeemed for more than it cost

**Found by fuzzing, not by review.** `testFuzz_ExitNeverExceedsBuyCost`
reduced it to: buy 458 OBS-wei, then buy 2,052 more — 250 DAI-wei paid in
total — then redeem all 2,510 for **251 DAI-wei**. One wei out of the
reserve, from nothing.

There were two independent causes.

1. **Both legs rounded down.** `floor(x) + floor(y) <= floor(x + y)`, so
   splitting a purchase truncated `n` times while redeeming it whole
   truncated once. Worth up to `n - 1` DAI-wei.

2. **The price curve was not actually affine.** `_integral` evaluated
   `P(x) = BASE_PRICE + x*SLOPE/1e18` at each endpoint, which floors it.
   That makes `P` a *step* function, and the trapezoid identity
   `I(a,b) + I(b,c) == I(a,c)` holds for an affine `P`, not for a step
   function. This was the larger term by far: it scales with trade size,
   at up to `amount / 2e18` DAI-wei — ~33 million wei on the 5e26-wei
   counterexample the fuzzer found after the first fix.

Neither is economically exploitable: the yield is dust and Arbitrum gas
costs orders of magnitude more than the extraction. But it is the reserve
leaking in the wrong direction, and both fixes are free.

**Fix, in two parts.**

1. **One division, no intermediate rounding.** `_integralNumerator`
   computes `amount * (2*BASE_PRICE*1e18 + SLOPE*(lo + hi))` and a single
   division by `2 * 1e18 * 1e18` completes it. Nothing is floored before
   that. The trapezoid identity now holds exactly in the rationals.
   Overflow headroom: the product peaks near `2e66` against uint256's
   ~`1.16e77`.

2. **Round in the protocol's favour.** Buys use `_integralUp` (ceiling),
   payouts and `curveLiabilities()` use `_integral` (floor). Then
   `ceil(x) + ceil(y) >= ceil(x + y) >= floor(x + y)`, so no split can be
   unwound for a profit, for any inputs.

The cost is that a round trip now loses at most 1 DAI-wei (1e-18 DAI) to
rounding instead of being exactly neutral. That is the correct direction,
and it is asserted rather than assumed: `testFuzz_RoundTripCannotProfit`
checks both `back <= cost` and `cost - back <= 1` over 256 random
amounts. A side effect worth noting: one OBS-wei now costs at least one
DAI-wei, so dust can no longer be minted for free.

### M-5 — Medium — Unbounded-slippage curve entry points

`buyWithDAI(uint256)` accepted any price and `exitToDAI(uint256)`
accepted any payout. On a bonding curve the price is a pure function of
supply, which makes sandwiching mechanical and profitable: front-run a
buy to push the price up, let the victim mint at the higher price, then
exit into the supply the victim created. An entry point with no bound is
one that cannot refuse that trade.

The previous pass documented these as a constraint and left them in
place. That was the wrong call for a contract that is immutable once
deployed — the footgun would have been permanent.

**Fix — removed.** `buyWithDAI(uint256,uint256)` and
`exitToDAI(uint256,uint256)` are now the only forms.

> **Breaking ABI change.** Callers of the one-argument forms must pass an
> explicit bound: `buyWithDAI(a)` becomes `buyWithDAI(a, maxDaiCost)` and
> `exitToDAI(a)` becomes `exitToDAI(a, minDaiOut)`. To preserve the old
> behaviour exactly, pass `type(uint256).max` and `0` — but a production
> UI should pass a real bound.

### M-6 — Medium — The reentrancy test proved almost nothing

`testEXIT004_ReentrancyAttemptFails` asserted a bare `vm.expectRevert()`,
and the `ReentrantDAI` mock wrapped the re-entrant call's failure in
`require(ok, string(ret))` — which discards the custom-error selector.
The test therefore passed if *anything* reverted, including a mistyped
function selector that never reached the contract. Removing the
one-argument `exitToDAI` (**M-5**) would have silently turned it into a
test of "the function does not exist".

**Fix:** the mock bubbles the raw revert data, and the test asserts
`ReentrancyGuard.ReentrancyGuardReentrantCall.selector` specifically.

### M-7 — Medium — No property-based coverage at all

Every one of the 165 tests picked its inputs by hand. Both **L-1** and
**M-3** — the two rounding defects in the curve — survived three audit
passes precisely because the hand-picked amounts happened to produce even
price sums. **M-4** was invisible to the entire suite.

**Fix — two new suites in `test/ObscuraFuzz.t.sol`:**

- **9 fuzz properties** over the curve and supply accounting: the exact
  trapezoid, round-trip non-profitability, exit-never-exceeds-buy,
  monotonic pricing, quote-matches-execution, liabilities equal a full
  redemption, supply accounting, the cap, and lossless transfers.
- **5 invariants** driven by a handler over random buy / exit / burn /
  transfer sequences — **256 runs x 500 depth = 128,000 calls, 0
  reverts**: supply accounting, the cap, reserve solvency
  (`daiReserve() == collected - paid`), curve exits being a subset of all
  burns, and the disclosed liabilities matching a real redemption.

The suites were checked against a **negative control**: breaking
`totalBurned` accounting in `_update` makes
`invariant_SupplyAccounting` and `invariant_ExitedIsSubsetOfBurned` fail
as expected, so they are not vacuous.

### M-8 — Medium — CI was red, so none of its gates meant anything

`.github/workflows/test.yml` already ran `forge fmt --check`,
`forge build --sizes` and `forge test`. But the repository was
unformatted, so `forge fmt --check` failed on every run — and a workflow
that is always red is a workflow nobody reads. The `--sizes` step that
would have caught **C-1** was sitting right there, failing, unnoticed.

**Fix:** `forge fmt` applied across the tree (`--check` now exits 0), and
the toolchain pinned to `stable` so a CI run is reproducible. The
`--sizes` step carries a comment explaining why the flag must not be
dropped.

### L-2 — Low — A gas benchmark that measured nothing

`testWOTS016_GasBenchmark_2pow8` emitted a hard-coded `0`:

```solidity
emit log_named_uint("WOTS+ verify gas (2^8 = 256 leaves, 8-level Merkle)", 0);
```

It passed unconditionally and reported a figure it never measured, while
the previous report listed it as a gas benchmark. **Fixed** to measure
real gas and assert the measurement is non-zero.

### L-3 — Low — The depth benchmarks measured the wrong path

`_benchmarkDepth` had three defects that compounded:

1. It called the **view** entry point, which skips the three SSTOREs
   (used-leaf bitmap, `leavesUsed`, `wotsNonces`) every real
   authorisation pays for.
2. It padded proofs with **zero siblings**, producing a wrong root — so
   for every depth above 4 it measured a *failing* verification that
   never reached the state writes.
3. It derived the action hash from the depth. WOTS+ chain length is
   `sum(w - 1 - digit)` over the message digits, so a per-depth message
   varies the hashing work by thousands of gas.

Together these produced numbers that were both too low and
**non-monotonic in depth** (417k at 4 levels, 410k at 12), which the
previous report published as production costs.

**Fix:** the benchmark now registers the root the padded path actually
implies (so the verification succeeds), calls the mutating entry point,
and uses one fixed action hash across all depths. The result is monotonic
and matches the per-level cost from first principles.

`testWOTS013` had the same class of error in a different place — it
started its measurement window before assembling the calldata struct,
charging ~55k gas of test-frame memory work to the contract (642,573 for
a call that costs 591,620).

### L-4 — Low — Published gas figures were wrong

The prior report claimed "~509k" for the chain check and "~560–590k" at
2^20 with a state-mutating verify. Measured on this artefact: **~520k in
the call frame** and **606,424 end-to-end at depth 20**. See
[Gas](#gas-measured).

The reports also never disclosed **calldata size**, which on Arbitrum is
charged as an L1 data fee and is frequently the dominant cost. A
depth-20 authorisation is **9,636 bytes** of calldata.

### I-1 — Informational — Metadata advertised a burn tax that does not exist

`metadata/obscura.json` described OBS as having "a 0.5% deflationary burn
tax". The contract implements no tax of any kind: `transfer` moves the
full amount, and `testTransferWithoutFees` asserts it. Shipping this into
a token listing would have been a false claim about the asset.

**Fixed** — the description now states what the contract does.

### I-2 — Informational — Metadata pinned a superseded token address

`token-metadata/info.json`, `token-metadata/tokenlist.json`,
`index.html` and the `assets/` tree all hard-coded
`0xD019d92FC1Ec94aE73167A21F949a0c4b8544A29`. The contract has been
rewritten repeatedly since — including a new constructor signature — so
whatever is at that address is not this source. A token list and a
`wallet_watchAsset` payload are claims that the code at an address *is*
the code in the repository. This was raised as **H-4** in a prior pass
and left unremediated.

**Fix:** all five references now carry an explicit zero-address
placeholder, and `tools/stamp-token-address.sh <address>` stamps a real
deployment into every artefact at once (warning if the address holds no
code). `deploy.js` prints the exact command to run.

### I-3 — Informational — Dead IPFS gateway

Every `logoURI` pointed at `cloudflare-ipfs.com`, shut down in 2024.
Switched to `https://ipfs.io/ipfs/…`, with the canonical `ipfs://` URI in
`metadata/obscura.json`.

### I-4 — Informational — Dead and duplicated code

- `PqcWotsPlus.verifyWotsBound` was unreachable, as was the
  `BadMerkleLength` error and three tree-size constants that only
  documented it. Removed — the authoritative bounds live in `Obscura`,
  which is the contract that stores a registered height and enforces
  every later proof matches it.
- `verifyPqcWotsSignature` and `verifyPqcWotsSignatureView` each existed
  in a flat 7-argument form *and* a `WotsProof` struct form. **Breaking
  ABI change:** the flat forms are gone; the struct form is canonical.
  Beyond removing a second way to express the same call, this let
  `_consumeWotsProof` and `_checkWots` take `calldata` instead of
  `memory`, eliminating a struct copy at ten call sites.

### I-5 — Informational — README was the stock Foundry template

The repository's README was the unmodified `forge init` boilerplate,
down to `script/Counter.s.sol`. Rewritten to document supply, curve,
counters, the vault-facing token surface, both PQC paths, and the build
and deploy procedure.

### I-6 — Informational — Stray files

`add-token.html` was committed empty; `server.log` was a committed local
dev-server log. Both removed, and `server.log` added to `.gitignore`.

---

## Constraints carried forward

These are **not** defects. They are properties of the design that a
reader — especially a buyer or an integrating vault — needs stated
plainly.

**The 100 B initial mint has zero DAI backing.** The curve prices exits
against `totalSupply()`, so `curveLiabilities()` exceeds `daiReserve()`
by the entire un-backed allocation. `exitToDAI` is first-come,
first-served and reverts with `InsufficientReserve` once the reserve is
drained. This is the deployer's deliberate tokenomic choice, and it is
the single most material risk in the contract. It is surfaced on chain
via `reserveBackingRatioBps()` so any UI can display it.

**`enablePqcGuard()` is irreversible without the WOTS+ secret keys.** An
account that enables the guard and then loses its WOTS+ key material can
never move its tokens again. Every escape hatch is PQC-authorised on
purpose: `registerWotsMerkleRoot`, `registerNextWotsMerkleRoot` and
`clearNextWotsMerkleRoot` revert under the guard in favour of their
`pqc*` counterparts, and `disablePqcGuard` itself consumes a WOTS+
proof. A classical-only route past the guard would defeat it entirely —
a stolen secp256k1 key could otherwise install a fresh tree and walk
straight through. Wallets integrating this
must keep a `next` tree registered and back up the WOTS+ seed with the
same care as the private key.

**WOTS+ is a one-time signature scheme.** Each Merkle leaf is spendable
once; the contract enforces this with a per-(account, epoch) bitmap. A
tree of height 4–20 gives 16 to 1,048,576 signatures. Pre-registering the
successor with `registerNextWotsMerkleRoot` promotes it atomically when
the last leaf is spent, so capacity is effectively unlimited *for a
wallet that keeps one queued* — not from a single static key, which
hash-based signatures cannot provide. Epoch rotation invalidates the old
bitmap in O(1); an earlier design cleared up to 4,096 storage words in a
loop, which would have bricked the PQC path for a heavy user.

**Key generation is off chain.** The contract verifies; it never
generates. This is the standard deployment model for hash-based
signatures.

**The hybrid dual-secp256k1 path is not post-quantum.**
`verifyHybridSignature` requires two independent secp256k1 signatures —
the user's and a registered `pqVerifier` role's attestation, that role
having checked an ML-DSA/Ed25519 signature off chain. Forging it needs
two classical keys instead of one, which is strictly better than one, but
it is a classical assumption and a trusted role. It is a key-
diversification measure and an integration hook. **Integrators who need
real on-chain post-quantum security must use the WOTS+ guard.** The role
rotates behind a 7-day timelock; deploying with `address(0)` leaves it
permanently fail-closed, which is the right choice for a deployment
relying solely on the native path.

**Slippage bounds are mandatory, but they are the caller's to choose.**
The unbounded overloads are gone (**M-5**), so every buy and exit carries
a bound — but passing `type(uint256).max` / `0` still opts out. A
production UI must pass a real bound derived from `quoteBuy` /
`quoteExit`, not a placeholder.

**A round trip loses up to 1 DAI-wei.** Rounding favours the reserve by
construction (**M-4**). This is 1e-18 DAI and is the intended direction.

**`abi.encodePacked` with dynamic arguments is safe here.**
`leafCommitment` hashes `abi.encodePacked(r, k, pk)` with two dynamic
arrays, normally a collision hazard. It is not one here: the function
rejects any `r` whose length is not 3 and any `pk` whose length is not
133 before hashing, so the encoding is unambiguous. Noted because a
linter flags it and a future editor might relax the length checks.

**Economics are design parameters, not findings.** At `s = 0` the curve
prices 1 OBS at 1e-6 DAI. The math is correct; the parameters are the
deployer's.

---

## Conformance to the brief

| Requirement | Status |
|---|---|
| Use OpenZeppelin | OZ v5.0.2 — `ERC20`, `ERC20Capped`, `ERC20Burnable`, `ERC20Permit`, `ERC20Votes`, `ReentrancyGuard`, `SafeERC20`, `ECDSA`, `ERC165` |
| `transfer` / `receive` / all functions a vault needs | Full ERC-20, plus EIP-2612 `permit`, ERC-1363 `transferAndCall` / `transferFromAndCall` / `approveAndCall` and both receiver hooks, `burn` / `burnFrom`, ERC-5805 votes on an ERC-6372 timestamp clock, ERC-165 |
| Works when sending OBS to a future DAO vault | `testVAULT001-003`, `testPERMIT005`, `testEIP1363_001-010`; and now `pqcTransferAndCall` (**M-2**) so guarded accounts can deposit too |
| Hybrid PQC native, on chain | Two paths, deliberately separated. WOTS+ over keccak256 with a Merkle-anchored one-time key is real on-chain PQ security and can be made mandatory per account. The dual-secp256k1 attestation is documented as **not** post-quantum |
| Accurate linear bonding curve in DAI | `P(s) = 1e12 + s·1e6/1e18` over Arbitrum One DAI; exact trapezoidal integral with a single rounding after **L-1** and **M-4**; no split-and-redeem edge; mandatory slippage bounds on both legs after **M-5** |
| Initial mint 100 B to `0xbe53…e3d5` | `INITIAL_MINT = 100_000_000_000e18` to `RECIPIENT = 0xBe53702c6f57aF155410f883f38f92414d39E3d5`, minted in the constructor. Asserted in `testMINT001`, `testMINT002` and again in the deploy script |
| Max supply 1 trillion | `MAX_SUPPLY = 1_000_000_000_000e18` via `ERC20Capped`, with `_maxSupply()` overridden so `ERC20Votes` enforces the same ceiling. `testCAP001-003`, `testCURVE005-006` |
| Exit counter for the UI | `exitStats()` returns burned, curve-exited, exit count, DAI paid out, circulating, minted, burned-bps and reserve in one `eth_call`. Plus `totalBurned`, `totalExited`, `exitCount`, `burnedRatioBps()`, `remainingMintable()`, `exitedOf`, `exitCountOf` |
| Retest, rewrite, recompile until production ready | 175/175 passing, incl. 9 fuzz properties and 5 invariants over 128,000 calls; CI green; **deployable for the first time** (**C-1**) |

`totalMinted` and `totalBurned` are maintained inside `_update`, so they
cover every mint and burn path that exists or could be added, and
`totalMinted - totalBurned == totalSupply()` holds unconditionally
(`testCOUNT001`).

---

## The post-quantum guarantee, stated honestly

**What is real.** `PqcWotsVerifier` executes a Winternitz One-Time
Signature Plus verification (w=4, m=32, l=133 chains) entirely inside the
EVM using keccak256 hash chains, then checks a Merkle inclusion proof
against a root the account registered itself. Nothing in this path
touches secp256k1, `ecrecover`, or any third party. Its security rests
only on the collision and preimage resistance of keccak256, which
Grover's algorithm reduces to ~2^128 work. That is post-quantum security
at the 128-bit level.

`enablePqcGuard()` makes that signature **mandatory** for every debit
from the account. Stealing the account's secp256k1 key — including with a
cryptographically-relevant quantum computer — is then not sufficient to
move the tokens.

The digest binds the chain id, this contract's address, the acting
account, the full action parameters and a per-account nonce, so an
authorisation cannot be replayed on another chain, another deployment, by
another account, or for another action. `actionHash` is re-encoded to
base-4 **inside the verifier**, so a caller cannot present a signature
over one message as authorisation for another
(`testWOTS003`).

**What is not.** The hybrid dual-secp256k1 path is not post-quantum; see
[Constraints](#constraints-carried-forward). Capacity is "effectively
unlimited via seamless rollover", not "infinite from one static key".
Key generation is off chain.

**Why this is not a SPHINCS+ hypertree.** A SPHINCS+-style hypertree
costs ~4.95M gas because it verifies `d` WOTS+ signatures plus a
multi-level hypertree path. This is a single-level XMSS-style tree: one
WOTS+ verification and one Merkle path, so cost grows *logarithmically*
with capacity rather than multiplicatively. A 2^20 tree — 1,048,576
signatures — costs ~606k gas, an order of magnitude below the hypertree,
because the depth term is only ~1,230 gas per level.

---

## Gas, measured

Measured on this artefact, not extrapolated.

**Call-frame execution** (`forge test --gas-report`, the EVM work
excluding transaction base cost and caller-side encoding):

| Function | Gas |
|---|---|
| `verifyPqcWotsSignature` | 519,737 |

**End-to-end mutating verification** by Merkle depth, one fixed action
hash, successful verification including all three state writes:

| Merkle depth | Tree capacity | Gas |
|---|---|---|
| 4 | 16 | 586,796 |
| 8 | 256 | 591,701 |
| 12 | 4,096 | 596,615 |
| 16 | 65,536 | 601,526 |
| 20 | 1,048,576 | **606,424** |

Monotonic, at **~1,227 gas per additional Merkle level** — 65,536× the
capacity for 3.3% more gas.

**Two caveats a reader needs.**

1. *Gas depends on the message.* WOTS+ chain length is
   `sum(w - 1 - digit)` over the digits of the action hash, so the same
   operation on a different digest varies by a few thousand gas. The
   table pins one hash so the depth column is comparable.
2. *Calldata is charged separately on Arbitrum.* A depth-20
   authorisation carries **9,636 bytes** of calldata (sigma 4,288 + pk
   4,288 + r 128 + proof 672 + headers). On an L2 the L1 data fee for
   that payload is frequently the larger half of the total cost. Neither
   this nor the message-dependence was disclosed in prior reports.

Other paths: tree rotation is O(1) via the epoch counter
(`testWOTS036_RotationCostIsConstant`), not a 4,096-word clearing loop.

`testWOTS014` / `testWOTS016` report ~1.2M for a real 256-leaf tree.
That figure is **not** the production cost — it is inflated by the
*test's* own memory footprint (256 keys × 133-element arrays ≈ 1 MB,
whose quadratic memory-expansion term lands in the `gasleft()` delta).
Those tests exist to prove a real 2^8 tree verifies end to end, not to
price it; both now carry a comment saying so.

---

## Bytecode budget

| Contract | Runtime | Margin to EIP-170 |
|---|---|---|
| `Obscura` | 23,647 B | 929 B |
| `PqcWotsVerifier` | 1,844 B | 22,732 B |
| `PqcWotsPlus` | not deployed | — |

`PqcWotsPlus` holds only `internal` functions, so it is inlined into
`PqcWotsVerifier` rather than deployed as a separate runtime — there is
no library to link at deploy time.

`Obscura` initcode is 29,257 B against the EIP-3860 limit of 49,152 —
comfortable, and it includes the verifier's creation code.

**929 bytes of margin.** The contract is immutable with a frozen feature
set, so it will not grow on its own; anything added to it must be
measured. The four guards under **H-1** — CI foremost — exist so a future
edit fails loudly rather than silently at deploy time.

---

## Test inventory

175 tests across six suites, all passing.

| Suite | Tests | Covers |
|---|---|---|
| `ObscuraTest` | 84 | Cap, initial mint, ERC-20, burn, exit, curve, slippage, permit, ERC-1363, vault interop, votes, counters, quotes, hybrid path, verifier rotation, ERC-165 |
| `WotsPlusVerifierTest` | 39 | WOTS+ verification, forgery, replay, Merkle binding, tree registration, next-tree promotion, exhaustion, gas |
| `PqcGuardTest` | 23 | The mandatory-PQC guard end to end |
| `ObscuraHardeningTest` | 19 | Supply invariants, round trips, reentrancy, `_update` overrides |
| `ObscuraFuzzTest` | 9 | Property-based coverage of the curve and supply accounting (**M-7**) |
| `ObscuraInvariantTest` | 5 invariants | 256 runs x 500 depth = 128,000 handler calls, 0 reverts (**M-7**) |

Added this pass:

| Test | Proves |
|---|---|
| `testGUARD016_PqcBurn` | A guarded account can burn; plain `burn` still reverts (**M-1**) |
| `testGUARD017_PqcBurnAmountIsBound` | The burn authorisation binds the amount |
| `testGUARD018_BurnDigestIsNotExitDigest` | A burn authorisation cannot drain the DAI reserve |
| `testGUARD019_PqcTransferAndCallDepositsIntoVault` | One-transaction vault deposit under the guard; the hook runs (**M-2**) |
| `testGUARD020_TransferAndCallDataIsBound` | The callback payload is signed — the deposit cannot be re-targeted |
| `testGUARD021_NoStandingAuthDuringCallback` | The untrusted receiver hook holds no standing authorisation |
| `testGUARD022_VerifierIsSelfDeployedAndImmutable` | Nobody chooses the code that validates PQ signatures |
| `testGUARD023_RuntimeCodeIsUnderEip170` | Both runtimes fit on chain (**C-1**, **H-1**) |
| `testCURVE007_IntegralRoundsOnceAtTheEnd` | The trapezoid is exact, on an input where the old formula differed (**L-1**) |
| `testCURVE008_ExactIntegralKeepsRoundTripNeutral` | The fix opens no round-trip edge against the reserve |
| `testCURVE009_LiabilitiesMatchTheCurveThatPaysExits` | The solvency disclosure integrates the same curve that pays exits (**M-3**) |
| `testFuzz_ExitNeverExceedsBuyCost` | **Found M-4.** No split purchase can be redeemed for more than it cost |
| `testFuzz_RoundTripCannotProfit` | A round trip loses at most 1 DAI-wei, never gains |
| `testFuzz_CostIsTheExactTrapezoid` | The charged price is the exact integral, rounded up, for any amount |
| `testFuzz_CostIsMonotonicInSupply` | Waiting behind another buy never makes a purchase cheaper |
| `testFuzz_QuoteMatchesExecution` | `quoteBuy` equals the DAI actually debited |
| `testFuzz_TransferIsLossless` | No fee, no tax, no rebase — the claim the metadata contradicted (**I-1**) |
| `invariant_ReserveIsNeverDrainedBelowZero` | `daiReserve() == collected - paid` after any history |
| `invariant_SupplyAccounting` | `totalMinted - totalBurned == totalSupply()` after any history |

---

## Files changed this pass

| File | Change |
|---|---|
| `src/PqcWotsVerifier.sol` | **New.** Self-deployed, immutable WOTS+ / Merkle verifier (**C-1**) |
| `src/ObscuraProtocol.sol` | `WOTS_VERIFIER` immutable; `_checkWots` via `STATICCALL`; `pqcBurn`; `pqcTransferAndCall`; `burnActionHash`; `transferAndCallActionHash`; two new action tags; single-rounding exact integral with `_integralUp` for buys (**M-4**); `curveLiabilities` via `_integral`; unbounded curve overloads removed (**M-5**); `calldata` proof plumbing; flat PQC ABI overloads removed |
| `src/PqcWotsPlus.sol` | Dead `verifyWotsBound`, `BadMerkleLength` and three constants removed |
| `foundry.toml` | solc pinned 0.8.20 → **0.8.30**; `evm_version = "cancun"` pinned; fuzz/invariant runs pinned; Arbiscan config |
| `test/WotsPlus.t.sol` | 8 new tests; benchmarks rewritten to measure the production path (**L-2**, **L-3**); struct-ABI wrappers |
| `test/ObscuraProtocol.t.sol` | New curve tests (**L-1**, **M-3**, **M-4**); reentrancy assertion tightened (**M-6**); slippage bounds threaded through 38 call sites (**M-5**) |
| `script/DeployObscura.s.sol` | Size, cap, mint and recipient post-conditions; logs the verifier |
| `deploy.js` | Refuses to broadcast over-size code; reports the verifier; prints the stamp command |
| `tools/stamp-token-address.sh` | **New.** Stamps a deployed address into every metadata artefact (**I-2**) |
| `metadata/obscura.json` | Burn-tax claim removed (**I-1**) |
| `token-metadata/*`, `assets/**`, `index.html` | Address placeholders, live IPFS gateway (**I-2**, **I-3**) |
| `test/ObscuraFuzz.t.sol` | **New.** 9 fuzz properties + 5 invariants with a handler (**M-7**) |
| `.github/workflows/test.yml` | Toolchain pinned; the EIP-170 gate documented (**M-8**) |
| `.env.example` | **New.** Was referenced by `.gitignore` but absent |
| `package.json` | `test` claimed there were no tests; now runs the real gates |
| `tools/verify-arbiscan.sh` | **New.** Verifies both runtimes, including the constructor-created verifier |
| `README.md` | Rewritten from the Foundry template (**I-5**) |
| `add-token.html`, `server.log` | Removed (**I-6**) |

---

## Reproducing

```shell
npm run check           # fmt + sizes + tests: exactly what CI runs
forge build --sizes     # Obscura must be under 24,576 bytes
forge test              # 175 passing
forge test --match-test GasBenchmark -vv          # the gas table above
forge test --match-contract ObscuraInvariantTest  # 128,000 handler calls
```

Deploy:

```shell
PRIVATE_KEY=0x... forge script script/DeployObscura.s.sol \
    --rpc-url arbitrum_one --broadcast
tools/stamp-token-address.sh 0x<deployed address>
tools/verify-arbiscan.sh    0x<deployed address> [0x<initialPqVerifier>]
```

`PqcWotsVerifier` is created by `Obscura`'s constructor, so it is a second
address on chain. Verify it too — otherwise the code that actually checks
post-quantum signatures is unreadable on the explorer.

Set `INITIAL_PQ_VERIFIER` to register a hybrid-attestation role at
construction; omit it for the fail-closed posture.
