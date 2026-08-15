# FWA (FWAToken) — Contract Security Mapping Package

**Target:** `FWAToken` / "Fake World Assets" (FWA) — `0xa0df17b5ac76ababa36e1450e2cbcd18a620c845`
**Chain:** Ethereum mainnet (chainid 1)
**Snapshot:** block **25,761,097** (2026‑08‑15), read live via Etherscan V2 API (source + `eth_call` / `extsload` / `getLogs`).
**Scope:** This is a *defensive attack‑surface map* for a downstream audit. It resolves the target's dependency graph in **both** directions, follows every proxy through to the code that runs, and records the **live on‑chain state** that decides what is currently true. **It does not assess exploitability** — it exists so the audit cannot be blindsided by a contract it never looked at.

---

## 0. How to read this / bottom line

The FWA token's own code is a fixed‑supply Solady ERC20 with a **transfer lock**: FWA cannot move between ordinary wallets. It moves only when one side is (a) a mint/burn, (b) the **owner**, (c) a whitelisted **distributor**, or (d) the **Uniswap v4 PoolManager** within a per‑tx allowance the hook bumps. That single design choice is what makes the *surroundings*, not the token, the real attack surface:

1. **One EOA `0x019817ad…` owns the entire core** (token, hook, rewards router, core engine, VRF service, and the core fee splitter). It is a **pure EOA — not a multisig, not a timelock**. That key is the whole protocol's admin authority and its single point of failure.
2. **The owner has whitelisted 26 distributor contracts** (all still enabled). Each can move FWA past the lock. They are the classic "separate contract handed authority over the token" surface — including several the audit **cannot read** (6 are unverified) and several owned by **different parties** than the main protocol.
3. The largest value pools are: **1,422.9 ETH** in the core engine (user listing backing + escrow, *not* owner‑drainable directly), **~11.0M FWA** in the rewards router (owner‑rescuable once a state flag is flipped), **~10.4M FWA** in a bearer‑pack wrapper, **~3.3M FWA** in a Merkle claim (owner‑rescuable), and **~376 ETH** across fee splitters + an active buyback reserve.

Everything terminal in the graph resolves to: an EOA, a verified contract, recognized public infrastructure, or one of the enumerated **blind spots in §8**. The graph has stopped growing.

---

## 1. Target — `FWAToken`

| Field | Value |
|---|---|
| Address | `0xa0df17b5ac76ababa36e1450e2cbcd18a620c845` |
| Name / symbol | Fake World Assets / **FWA**, 18 decimals |
| Verified / proxy | Yes / **No** (immutable logic, Solidity 0.8.30) |
| Total supply | **992,826,373.23 FWA** (fixed; buybacks `burn`, so supply only decreases) |
| Owner | `0x019817ad02a31b990433542097be29d97613e8cb` (see §2) |
| Self balance | 14,431.63 FWA (launch rounding dust held on the token) |
| ETH balance | 0 (the token is its own buyback sink; empty now) |
| `launched` | true |
| Route split (bps) | depositor **3000** / purchaser **4000** / burn **3000** *(owner changed from the 4000/4000/2000 default)* |
| `buybackSqrtPriceLimitX96` | **4295128740 = `MIN_SQRT_PRICE + 1`** — the protective buyback price floor is set to its **absolute minimum**, i.e. effectively no floor (recorded as live state; not an exploitability claim) |
| `lastBuybackBlock` | 25,761,087 |

**Own‑code surface (from source):**
- `launch(sqrtPriceX96, tickLower, tickUpper)` — `onlyOwner`, one‑shot; seeds the single‑sided v4 pool, LP NFT burned to `0xdead`.
- `buyback()` — permissionless; spends ≤1 ETH of contract ETH buying FWA via the v4 unlock/swap path, routes to depositors/purchasers/burn, pays a 0.5% caller bounty.
- `setDistributor / setPool / setRouteSplit / setBuybackSqrtPriceLimitX96` — all `onlyOwner`.
- `increaseTransferAllowance(uint256)` — **hook‑only**; bumps a transient (per‑tx) allowance so the PoolManager can move FWA through the lock during pool ops.
- Transfer guard `_afterTokenTransfer`: allow mint/burn, distributor↔any, owner↔any, PoolManager↔any (capped by the transient allowance). Everything else reverts.

---

## 2. Central authority — the owner EOA (upstream #1)

| Field | Value |
|---|---|
| Address | **`0x019817ad02a31b990433542097be29d97613e8cb`** |
| Type | **Pure EOA** — no code, **not** EIP‑7702‑delegated, **not** a multisig/timelock |
| ETH balance | 1,082.58 ETH · nonce 775 (established operator, not fresh) |
| Owns (`owner()` confirmed on‑chain) | **FWAToken, FWATokenHook, FWARewards, FWA core, FWAVRFService**, and `Splitter` (core fee sink) |

**What this one key can do to FWA's value, today:**
- Whitelist **any** address as a distributor → that address can then move FWA freely past the lock.
- Set the token's `pool` router and route split; set the buyback price ceiling.
- On the **hook**: set `feeAddress` (recipient of 1% of every trade), flip `externalBuysEnabled`, register `isPool` buyers.
- On the **rewards router**: `rescueTokens(to)` to sweep the router's **~11M FWA** to any address — gated by `core.canRescueRewards()`, which the owner can turn true (see §3.3).
- On **FWAClaim / RebateDistributor**: define arbitrary Merkle roots / `rescue()` the held FWA (~3.3M + 5.2k FWA).
- On the **buyback executors**: `emergencyWithdrawETH/Token` (currently 199 ETH sweepable in one of them).
- Redirect core protocol fees by changing `payoutAddress`; raise the `Splitter` owner‑share to 100% and `sweep()` it.

It **cannot** directly transfer the 1,422.9 ETH held in the core engine (no such owner function exists — §3.3).

---

## 3. Downstream graph — what the target leans on

### 3.1 Canonical infrastructure (verified, known‑good)
All are at their canonical mainnet addresses and verified on Etherscan under the expected names; none are proxies (except Permit2's standard design). The token's `poolManager()/positionManager()/permit2()` were read on‑chain and equal these exactly, so no look‑alike has been substituted.

| Role | Address | Verified name |
|---|---|---|
| v4 PoolManager | `0x000000000004444c5dc75cb358380d2e3de08a90` | `PoolManager` |
| v4 PositionManager | `0xbd216513d74c8cf14cf4747e6aaa6420ff64ee9e` | `PositionManager` |
| Permit2 | `0x000000000022d473030f116ddee9f6b43ac78ba3` | `Permit2` |
| Chainlink VRF (core) | `0xd7f86b4b8cae7d942340ff628f82735b7a20893a` | `VRFCoordinatorV2_5` (owner‑settable via `setAddr`) |

### 3.2 FWATokenHook — `0x2c67eba8a50af0db5fba55f725247a75cbda6444`
Verified, `Ownable`, owner = **MAIN_EOA**. **Genuine mined v4 hook**: address low‑14 bits `0x2444` exactly encode its declared permissions (`beforeInitialize`, `afterAddLiquidity`, `afterSwap`, `afterSwapReturnsDelta`).
- Charges a flat **1% fee both directions**, routed to `feeAddress` = **`0x7400824e…` (`OwnerSplitter`, §3.6)**.
- `externalBuysEnabled` = **true** (market open to organic buyers; before this only registered `isPool` buyers could buy).
- Registered buyer `isPool`: the FWARewards router (`true`).
- Power over FWA: it is the **only** caller permitted to `increaseTransferAllowance`, i.e. it enables PoolManager↔party FWA moves during pool operations (bounded to swap/liquidity deltas).

### 3.3 FWA core engine — `0xb276f62db0ce8ca2ca5bc522695be604521eac1c` (on‑chain name `FWA`)
Verified, `Ownable + ReentrancyGuard`, owner = **MAIN_EOA**. The spine: an NFT listing / acquisition / Chainlink‑VRF game with a segment‑tree selection pool. **Holds 1,422.9 ETH** (user listing backing + escrowed fees) and `nextListingId` ≈ 156,967.
- **No owner ETH‑drain path.** The only `onlyOwner` functions are config setters `setUint / setBool / setAddr / setRewards`. All ETH exits are game‑logic settlement/refund/withdraw paths; the owner's economic take is bounded, capped protocol fees accrued to `payoutAddress`.
- Owner‑settable pointers: `payoutAddress` (`setAddr PAYOUT_ADDRESS`), VRF coordinator (`setAddr VRF_COORDINATOR`, gated on no in‑flight requests), `whitelistManager`; toggles `withdrawOnly`, `acquisitionsEnabled`, `whitelistEnabled`, `retainedToProtocol`.
- **`canRescueRewards()` = `withdrawOnly && unsettledAcquisitionCount == 0`.** Currently **false** (`unsettledAcquisitionCount = 2`). This is the gate on the router's 11M‑FWA rescue — the owner can flip `withdrawOnly` on and, once the queue drains, open that hatch.
- Downstream refs: `rewards` → FWARewards; `vrfService` → FWAVRFService; `token` → FWA; `payoutAddress` → `Splitter`.

### 3.4 FWARewards router — `0x6a1a1c0cfb3d3c538e13d36d608a5bcaa992fc78`
Verified, `Ownable`, owner = **MAIN_EOA**. This is the token's `pool` router (**and** distributor #1). **Holds ~10,996,970 FWA.** Receives depositor/purchaser buyback slices via `onTokenReceived` and runs the emission/epoch reward accounting.
- **Escape hatch:** `rescueTokens(to)` sweeps the **entire** held FWA to any `to`; and `withdrawTokenBuyAllowanceAsETH()`. Both gated by `core.canRescueRewards()` (currently false). Also `sweepEmptyEpoch(epoch,to)`.
- Immutables verified on‑chain: `token`=FWA, `tokenHook`=hook, `tokenPoolManager`=PoolManager, `fwa`=core.

### 3.5 FWAVRFService — `0xa084c33fb7a467307452898b8d58165ebd2e5d9f`
Verified, `Ownable`, owner = **MAIN_EOA**, holds 2.57 ETH. Bounded helper: prices purchaser VRF fees, funds the Chainlink native subscription, reimburses approved `operators` for processing. Owner sets operators / fee config / can withdraw surplus ETH. No FWA authority.

### 3.6 Value sinks (fee splitters)
| Contract | Address | ETH now | Control | Payout |
|---|---|---|---|---|
| `OwnerSplitter` (hook fee sink) | `0x7400824eec17f86cc74385862810710f9c46ec04` | 14.37 | **Ownerless** | permissionless `payoutFees()` → **80/10/10** to hardcoded EOAs `0x3b78975E…dC71` / `0x8e5963F8…17a3` / `0xFc3C962F…1774` |
| `Splitter` (core fee sink = `payoutAddress`) | `0x1c175b9f0e8c73ed3e677e1cbb1b5a2dd4373bfe` | 162.15 | owner = **MAIN_EOA** | `ownerShareBps` = **9000**; owner may raise to 100% and `sweep()` the full balance after a 365‑day deadline (voids unclaimed). Secondary EOA `0x8e5963f8…`; NFT snapshot pool = `FundingWorks` `0xb33d…` (verified ERC721) |

### 3.7 The v4 pool (genuine)
`poolId = 0x230ecd3c…804d`; currency0 = ETH, currency1 = FWA, fee 0, tickSpacing 60, hook = the real FWATokenHook. Live `slot0`: `sqrtPriceX96 = 24067382009490056161742053699686`, tick 114,331, **liquidity 7.9186e22 (real)**, price ≈ **92,278 FWA/ETH**. PoolManager holds **24,920,743 FWA**. **Genuine.** Because of the transfer lock, FWA AMM liquidity can only exist where a distributor or the PoolManager holds it — so **no rogue/second AMM pool is possible without the owner whitelisting it**.

---

## 4. Upstream graph — what holds power *over* the target

The transfer lock's exemption list **is** the upstream authority surface. Beyond the owner (§2) and hook (§3.2):

### 4.1 The 26 distributors (all currently enabled; none ever revoked)
Each `isDistributor == true` address can move FWA past the lock. They split into four classes:

**A. Bespoke, verified, owned by the MAIN_EOA**

| Contract | Address | FWA held | Notable authority |
|---|---|---|---|
| FWARewards (router) | `0x6a1a1c0c…fc78` | 10,996,970 | owner `rescueTokens` (gated) — §3.4 |
| FWAClaim | `0xd4085d38…5655` | 3,270,296 | Merkle airdrop; **owner `rescue(to,amount)` drains held FWA**, `setMerkleRoot` re‑allocates arbitrarily |
| FWATokenWrapper | `0x470879ab…f3e7` | 10,370,000 | ERC721 bearer‑pack escrowing FWA; `UNLOCK_BLOCK 25,683,500` **already passed**; owner `setRenderer` (external call target), `setFWA` (transfer gatekeeper), `recoverExcessERC20` |
| FWABuyback | `0x8ddd3e53…ccdd` | 0 (reserve spent) | owner `emergencyWithdrawETH/Token`; bought FWA → `owner()`; no slippage floor |
| FWABuyback | `0xabc98d86…a6bf` | 0 FWA / **199 ETH** | same shape; **199 ETH currently owner‑sweepable** |
| RebateDistributor | `0xeb23ab86…7493` | 5,216 | owner `setRoot()` = de‑facto sweep of held FWA (no separate rescue fn) |

**B. Bespoke, verified, owned by DIFFERENT parties** *(the main owner handed FWA‑transfer authority to contracts other people control)*

| Contract | Address | FWA held | Owner | Notes |
|---|---|---|---|---|
| PullPool | `0xb2d80254…2bf3` | 141,505 | `0xcb43078c…` | pooled‑buy escrow; `ConfigGuard 0xadae8bad…` (verified, staticcall); feeRecipient EOA `0xea194a18…` |
| PullPool | `0x03c45c9c…29d7` | 176,967 | `0xcb43078c…` | newer variant using **4 linked delegatecall libs**: `RefundLib 0x1496d556…`, `SettlementLib 0x5b786a97…`, `NftLib 0xa30360ea…`, `RewardsLib 0xb7ec36ca…` (**all verified**); `ConfigGuard 0xe9516162…` |
| GroupPull | `0xd23dcbfd…4187` | 32,157 | `0xcb43078c…` | front‑end buying from PullPool `03c4`; owner `setPool()` can repoint to an arbitrary pool‑shaped contract; owner `skim()` |
| FWAPRecycler | `0x69402b71…947f` | 0 | `0x3561b02b…` (EOA) | rFWAP share vault; `treasury` EOA `0x3561b02b…`; `transferValidator` = Limit Break `CreatorTokenTransferValidator` |
| FWAPHouse | `0x0000…e56073987eaf8694fe54fca2f53de` | 9,576 / 16.3 ETH | `0x3561b02b…` (EOA) | share/receipt vault; `RECEIPT_TOKEN` FWAPHouseNft `0x0000…c45cbb`, `ENTRY_QUEUE` `0x0000…a8b781` (both verified); `treasury` EOA `0xde51e6ca…` |
| FWAPHouseEth | `0x0000…007209d66e4128f17e82348d9348ac50` | 29,725 | House‑gated | FWAPeth shares; the House is the **sole unbounded mint/burn** authority; `INITIALIZER` EOA `0x3561b02b…` |

> `0xcb43078c…` is an **EIP‑7702‑delegated smart‑EOA** whose delegate is Uniswap's `CaliburEntry` (`0x612373d7…`, verified). `0x3561b02b…` is a pure EOA. So the PullPool/GroupPull and FWAPools sub‑ecosystems are controlled by keys **separate from the main protocol owner**.

**C. Recognized public infrastructure (verified, permissionless routers)** — whitelisted so FWA can be traded through DEX aggregators. Because they are permissionless, whitelisting them **widens the transfer‑lock bypass to anyone who routes FWA through them**.
- 0x Protocol: `MainnetSettler 0x0889e932…`, `…MetaTxn 0x82cc35ea…`, `…Intent 0x59da89ba…`, `AllowanceHolder 0x0000…22734`
- Relay: `RelayRouterV3 0xb92fe925…`, `RelayApprovalProxyV3 0xccc88a9d…`
- Rainbow: `RainbowRouter 0x0000…3010e2`

**D. Unverified (source unavailable) — see the gap list, §8.**
- `0x8f10b468…` (+ impl `0x440c1a97…`), `0xeb1dcaf9…`, `0xb8acca87…`, `0xba78bce0…`, `0xff8b830d…`, `0xd5beec09…` — plus one EOA distributor `0xda6012c3…` (535.8 FWA).

### 4.2 Standing approvals
- **Token → Permit2:** `uint256` max (set at launch, never revoked).
- **Permit2 (token, FWA → PositionManager):** amount `uint160`‑max, expiration `uint48`‑max, nonce 0 — the **PositionManager can pull FWA from the token contract at any time** (only ~14.4k FWA dust is currently there).
- **Users → aggregators:** unlimited FWA approvals to 1inch v6, LiFi, KyberSwap `MetaAggregationRouterV2`, OKX `TokenApprove`, Uniswap v2/v3/Universal, Rainbow, Relay. Trade‑side only (not project‑granted authority). The single largest approval magnet, `0xf9280799…` (89 unlimited approvals), is an **unverified** contract.

---

## 5. Value‑at‑risk snapshot (block 25,761,097)

| Where | Amount | Who can move it |
|---|---|---|
| FWA core engine | **1,422.9 ETH** | game settlement/withdraw logic only; **no direct owner drain** |
| FWARewards router | **~11.0M FWA** | owner `rescueTokens` once `core.canRescueRewards()` flipped true (owner‑reachable) |
| FWATokenWrapper | **~10.4M FWA** | pack holders (unlock passed) + owner recover paths |
| FWAClaim | **~3.3M FWA** | claimants (Merkle) + **owner `rescue`/`setMerkleRoot`** |
| `Splitter` (core fees) | **162.2 ETH** | owner (share up to 100%, post‑deadline `sweep`) + NFT snapshot holders |
| FWABuyback `abc9` | **199 ETH** | **owner `emergencyWithdrawETH`** |
| FWAPHouse cluster | 16.3 ETH + ~39k FWA | House logic / `0x3561b02b…` operator |
| `OwnerSplitter` (hook fees) | 14.4 ETH | permissionless payout to 3 fixed EOAs |
| FWAVRFService | 2.57 ETH | owner surplus withdrawal |
| **~25.0M FWA total** sits inside named distributor contracts; **~1,818 ETH** across protocol contracts (excl. the pool + owner's personal 1,082 ETH). | | |

---

## 6. Genuineness checks performed
- **Canonical infra** = token's on‑chain pointers match the canonical v4 PoolManager/PositionManager/Permit2 and Chainlink VRFCoordinatorV2_5 (verified names, canonical addresses, not look‑alikes).
- **Hook** address flags `0x2444` == declared permissions → a correctly mined v4 hook (PoolManager also enforces this at init, which succeeded).
- **Pool** carries the real hook + real currencies + real (non‑zero) liquidity; the transfer lock structurally prevents a rogue second pool.
- **Shared building blocks:** PullPool's linked libraries (RefundLib/SettlementLib/NftLib/RewardsLib), both `ConfigGuard`s, the pack `renderer`, FWAPHouseNft/EntryQueue, and the `FundingWorks` snapshot NFT are all **verified**; the Recycler's `transferValidator` is Limit Break's canonical `CreatorTokenTransferValidator`; the pools‑owner's 7702 delegate is Uniswap's `CaliburEntry`.

---

## 7. Full resolved graph (diagram)

```mermaid
graph TD
    subgraph AUTH["UPSTREAM AUTHORITY"]
      OWNER["MAIN EOA 0x019817ad<br/>pure EOA, no multisig"]
      POOLSOWN["0xcb43078c<br/>EIP-7702 -> Calibur"]
      FWAPOWN["0x3561b02b (EOA)"]
    end

    FWA["FWAToken 0xa0df17b5<br/>transfer-locked"]

    OWNER -->|owner| FWA
    OWNER -->|owner| HOOK["FWATokenHook 0x2c67eba8"]
    OWNER -->|owner| ROUTER["FWARewards 0x6a1a1c0c<br/>~11.0M FWA"]
    OWNER -->|owner| CORE["FWA core 0xb276f62d<br/>1422.9 ETH"]
    OWNER -->|owner| VRFS["FWAVRFService 0xa084c33f"]

    HOOK -->|1% fee| OSPL["OwnerSplitter 0x7400824e<br/>14.4 ETH -> 3 EOAs"]
    HOOK -.->|bumps allowance| FWA
    FWA -->|poolKey| POOL["v4 pool ETH/FWA<br/>real liquidity"]
    HOOK --- POOL
    PM["PoolManager 0x0000..4444c5"] --- POOL
    POSM["PositionManager 0xbd216513"]
    PERMIT2["Permit2 0x0000..78ba3"]
    FWA -.->|max approval| PERMIT2 -.->|max| POSM

    CORE -->|rewards| ROUTER
    CORE -->|vrfService| VRFS -->|VRF sub| VRFC["Chainlink VRFCoordinatorV2_5"]
    CORE -->|payoutAddress| SPL["Splitter 0x1c175b9f<br/>162 ETH, owner=EOA"]
    ROUTER -->|onTokenReceived| FWA

    subgraph DISTS["DISTRIBUTORS (26, can bypass lock)"]
      CLAIM["FWAClaim ~3.3M FWA"]
      WRAP["FWATokenWrapper ~10.4M FWA"]
      BUY1["FWABuyback abc9 199 ETH"]
      REB["RebateDistributor"]
      PP["PullPool x2 / GroupPull"]
      FH["FWAPHouse cluster"]
      X0["0x Settler + AllowanceHolder"]
      RELAY["Relay routers"]
      RB["Rainbow router"]
      UNV["6 UNVERIFIED (blind spots)"]
    end

    OWNER -->|setDistributor + owner| CLAIM & WRAP & BUY1 & REB
    POOLSOWN -->|owner| PP
    FWAPOWN -->|owner| FH
    FWA -->|isDistributor| DISTS
```

---

## 8. GAP LIST — what could not be resolved (the audit's own blind spots)

These are the places the audit is flying blind. Ranked by how much they could hide.

1. **Six unverified distributor contracts (source unavailable — bytecode only).** Each is a whitelisted distributor, so each can move FWA past the transfer lock regardless of its (small) current balance. What each might hide:
   - **`0x8f10b468…` + impl `0x440c1a97…` (both unverified).** Etherscan flags it a proxy; bytecode shows OZ `AccessControl` + **`DELEGATECALL`**. An access‑controlled, delegatecall‑using contract with distributor power and unreadable logic — the highest‑value blind spot here. *Could hide:* arbitrary role holders and an upgradeable/delegated implementation that can move FWA or self‑authorize.
   - **`0xba78bce0…`** — bytecode is a full ERC20 + EIP‑2612 permit + `redeem(uint256)` (looks like a wrapper/vault token). *Could hide:* a mint/redeem path or signer that mobilises FWA it custodies.
   - **`0xeb1dcaf9…`** (holds 372 FWA), **`0xb8acca87…`** (58 FWA; `claim()`/`router()`), **`0xff8b830d…`** (0.9 FWA), **`0xd5beec09…`** (0 FWA) — Ownable/ERC20‑spender‑shaped routers/claim contracts. *Could hide:* owner sweep paths, arbitrary‑call routing, or standing approvals over FWA.
   - Plus one **EOA distributor** `0xda6012c3…` (535.8 FWA) — an externally‑keyed address with lock‑bypass rights; whoever holds the key can move FWA freely.
2. **`canRescueRewards()` is a live toggle, not a constant.** The router's 11M‑FWA rescue and the purchaser‑allowance ETH exit are gated by `withdrawOnly && unsettledAcquisitionCount==0`, both owner‑influenced. Treat the 11M FWA as owner‑reachable, not locked.
3. **Cross‑party ownership.** PullPool/GroupPull are owned by an EIP‑7702 smart‑EOA (`0xcb43078c…` → Calibur) and the FWAPools cluster by EOA `0x3561b02b…`. Their key custody / signer sets are **off‑chain and unknown**; a compromise of either party's key turns their (verified) contracts into a lock‑bypass for FWA. Their controller keys are outside this map.
4. **Permissionless aggregator whitelisting.** 0x Settler/AllowanceHolder, Relay, and Rainbow being distributors means the transfer lock does **not** constrain FWA that flows through those permissionless settlement contracts. Their internal logic is public/audited, but the *policy consequence* — anyone can route FWA through them — is the item to weigh.
5. **`0xf9280799…`** — the single largest FWA‑approval magnet (89 unlimited user approvals) is an **unverified** contract. Not project‑granted authority, but unreadable code holding the right to pull many users' FWA.
6. **Second‑hop admin of recognized infra.** Limit Break's `CreatorTokenTransferValidator` (Recycler's transfer policy) is a **proxy** (`impl 0x721c002d… = ModuleCollectionAndListManagement`, verified) controlled by Limit Break, not FWA — noted, not resolved further.
7. **Off‑chain ownership custody generally.** Every "owner = EOA" in this map is only as safe as that private key. The main owner `0x019817ad…` is a single un‑delegated EOA; there is no multisig or timelock anywhere in the admin surface.

---

## Appendix — reproduction
- Live reads via Etherscan V2 (`module=proxy` `eth_call`/`eth_getStorageAt`, `module=logs`, `module=contract getsourcecode/getcontractcreation`) at chainid 1.
- Pool state read via `PoolManager.extsload` at `keccak256(abi.encode(poolId, 6))` (slot0) and `+3` (liquidity); `poolId = keccak256(abi.encode(currency0,currency1,fee,tickSpacing,hooks))`.
- Distributor set enumerated from `DistributorSet(address,bool)` logs and confirmed with live `isDistributor(addr)`.
- Machine‑readable node registry: [`nodes.json`](./nodes.json).
