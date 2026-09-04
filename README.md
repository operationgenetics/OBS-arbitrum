# Obscura (OBS) — Arbitrum One

Immutable, admin-less ERC-20 with a linear DAI bonding curve, on-chain
burn/exit counters, and a native on-chain post-quantum authorisation path.

There is no owner, no admin, no mint authority, no upgrade hook and no
pause. Supply, recipient and curve parameters are compile-time constants.

## Contracts

| File | Role |
|---|---|
| `src/ObscuraProtocol.sol` | The `Obscura` token: ERC-20 surface, bonding curve, counters, PQC guard. |
| `src/PqcWotsVerifier.sol` | Stateless WOTS+ / Merkle verifier. `Obscura` deploys it in its own constructor and stores it in an `immutable`. |
| `src/PqcWotsPlus.sol` | The WOTS+ hash-chain and Merkle primitives, as an internal library. |

`Obscura` runtime code is **23,647 bytes** against the EIP-170 limit of
24,576. The verifier lives in a second runtime because the two together
do not fit; see [`AUDIT_REPORT.md`](AUDIT_REPORT.md), finding **C-1**.
CI (`forge build --sizes`), `testGUARD023_RuntimeCodeIsUnderEip170`, the
forge deploy script and `deploy.js` all re-check the limit, because
`forge test` does not.

## Supply

| Constant | Value |
|---|---|
| `MAX_SUPPLY` | 1,000,000,000,000 OBS (1 trillion), enforced by `ERC20Capped` |
| `INITIAL_MINT` | 100,000,000,000 OBS (100 billion), minted at construction |
| `RECIPIENT` | `0xBe53702c6f57aF155410f883f38f92414d39E3d5` |
| `decimals` | 18 |

Everything above the initial mint can only enter circulation by being
bought on the curve with DAI.

## Bonding curve

Price of one OBS-wei at supply `s`, in DAI-wei:

```
P(s) = BASE_PRICE + (s * SLOPE) / 1e18      BASE_PRICE = 1e12, SLOPE = 1e6
```

`P` is affine, so a trade of `a` tokens costs the exact trapezoid
`a * (P(lo) + P(hi)) / 2`. The contract folds every scale into a single
division, so nothing is rounded at an intermediate step — evaluating `P`
at each endpoint first would floor it, turning the curve into a step
function and breaking the trapezoid identity across a split trade.

Rounding is deliberately **asymmetric**: buys round up, payouts round
down. A buy-then-exit round trip therefore loses at most 1 DAI-wei
(1e-18 DAI) rather than being exactly neutral. That is the safe
direction — it makes it impossible to split a purchase and redeem it
whole for a profit. See finding **M-4**.

Both `buyWithDAI` and `exitToDAI` require an explicit slippage bound.
There is no single-argument overload: on a bonding curve the price is a
pure function of supply, which makes sandwiching mechanical and
profitable, so an entry point that accepts any price is one that cannot
refuse that trade. Pass `type(uint256).max` / `0` to opt out explicitly.

Priced in whole OBS: 0.000001 DAI at zero supply, 0.1 DAI at the 100 B
initial supply, 1.0 DAI at the 1 T cap.

Reserve currency is Arbitrum One DAI
(`0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1`).

> **Solvency.** The 100 B initial mint is created with zero DAI backing,
> so `curveLiabilities()` exceeds `daiReserve()` by that whole
> allocation. Exits are first-come-first-served and revert with
> `InsufficientReserve` once the reserve is drained. This is a deliberate
> tokenomic choice, and `reserveBackingRatioBps()` reports it on chain so
> any UI or vault can display it.

## Exit / burn counters (for the UI)

`exitStats()` returns everything a burn counter needs in one `eth_call`:

```solidity
(burned, exitedViaCurve, exits, daiPaidOut, circulating, minted, burnedBps, reserve)
```

Also available: `totalBurned`, `totalMinted`, `totalExited`, `exitCount`,
`totalDaiPaidOut`, `totalDaiCollected`, `burnedRatioBps()`,
`remainingMintable()`, `exitedOf(address)`, `exitCountOf(address)`.

`totalMinted` and `totalBurned` are maintained inside `_update`, so they
cover every mint and burn path and the invariant
`totalMinted - totalBurned == totalSupply()` holds unconditionally.

## Token surface for a DAO vault

Beyond the ERC-20 basics the token implements:

- **EIP-2612 `permit`** — approve by signature, so a vault deposit is one
  transaction with no prior `approve`.
- **ERC-1363 `transferAndCall` / `transferFromAndCall` / `approveAndCall`**
  — move OBS and notify the vault in a single call. The token also
  implements `onTransferReceived` / `onApprovalReceived`.
- **ERC-20 Votes (ERC-5805) with an ERC-6372 timestamp clock** —
  `delegate`, `getPastVotes`, `getPastTotalSupply` for future governance.
  The clock is timestamp-based because Arbitrum's `block.number` tracks
  an estimate of L1 height and is unsuitable as a governance clock.
- **`ERC20Burnable`** — `burn` / `burnFrom`.
- **ERC-165** — the full interface set is advertised.

## Post-quantum authorisation

Two independent mechanisms, with very different trust assumptions.

**Native WOTS+ (real, on-chain, no third party).** An account registers a
Merkle root over its own one-time WOTS+ public keys
(`registerWotsMerkleRoot`, height 4–20, i.e. 16 to 1,048,576 signatures).
`enablePqcGuard()` then makes a WOTS+ signature **mandatory** for every
debit from that account — transfer, `transferFrom`, ERC-1363, burn and
curve exit. Security rests only on keccak256 preimage resistance
(~2^128 against Grover), and never on `ecrecover`.

Guarded entry points: `pqcTransfer`, `pqcTransferAndCall`, `pqcApprove`,
`pqcBurn`, `pqcExitToDAI`, `pqcRotateWotsMerkleRoot`,
`pqcRegisterNextWotsMerkleRoot`, `pqcClearNextWotsMerkleRoot`,
`disablePqcGuard`. Every one of these is PQC-authorised, so a stolen
secp256k1 key has no escape hatch.

Cost is ~587k gas at a 16-leaf tree rising to ~606k at 2^20 leaves
(~1,230 gas per extra Merkle level).

Pre-register the successor tree with `registerNextWotsMerkleRoot` and it
is promoted atomically when the active tree's last leaf is spent, so a
wallet never loses signing capability. Watch
`wotsTreeApproachingExhaustion(account)` or the
`WotsTreeApproachingExhaustion` event.

> **`enablePqcGuard()` is irreversible without the WOTS+ secret keys.**
> An account that enables it and loses its WOTS+ key material can never
> move its tokens again.

**Hybrid dual-secp256k1 attestation.** `verifyHybridSignature` requires
the user's signature *and* a registered `pqVerifier` role's attestation
over the same EIP-712 digest, the role having checked an ML-DSA/Ed25519
signature off chain. This is key diversification and an integration hook.
It is **not** post-quantum on its own; use the WOTS+ path for that. The
role rotates behind a 7-day timelock, and deploying with `address(0)`
leaves it permanently fail-closed.

## Build, test, deploy

Requires Foundry. The build is pinned to **solc 0.8.30** with
`evm_version = "cancun"` and `via_ir = true`; both are pinned so the
bytecode is reproducible and stays under EIP-170.

```shell
forge build --sizes     # must report Obscura under 24,576 bytes
forge test              # 175 tests, incl. fuzz + invariant suites
npm run check           # fmt + sizes + tests, the same gates CI runs
```

Copy `.env.example` to `.env` and fill it in before deploying.

```shell
PRIVATE_KEY=0x... forge script script/DeployObscura.s.sol \
    --rpc-url arbitrum_one --broadcast
```

Set `INITIAL_PQ_VERIFIER` to register a hybrid-attestation role at
construction; omit it for the fail-closed posture. The script asserts the
code size, the cap and the initial mint before it finishes.

After deploying, stamp the address into the metadata artefacts — they
ship with a zero-address placeholder on purpose — and verify **both**
runtimes, since `PqcWotsVerifier` is created by the constructor and is a
second address Arbiscan knows nothing about:

```shell
tools/stamp-token-address.sh 0x<deployed address>
tools/verify-arbiscan.sh    0x<deployed address> [0x<initialPqVerifier>]
```

## Audit

[`AUDIT_REPORT.md`](AUDIT_REPORT.md) records the findings, what was fixed
and what remains a documented constraint.
