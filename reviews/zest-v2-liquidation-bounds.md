# Zest V2 — can a liquidator take more than the liquidation penalty?

**Target:** Zest Protocol V2 (`Zest-Protocol/zest-v2-contracts`), commit `f2fce52` — a Clarity 6 lending protocol on Stacks, reviewed through the project's own `local-testing` Clarinet simnet harness.
**Focus:** liquidation economics — can a caller extract more value than the configured liquidation penalty, over-clear a position, liquidate a healthy one, or compound the edge across repeated calls?
**Scope reviewed:** the `liquidate` path and its math helpers in `contracts/market/market.clar`; the sBTC/USDC efficiency-group parameters; the risk-parameter bounds in `contracts/registry/egroup.clar`. Four attacks executed against the contract in simnet.
**Outcome:** clean negative. Every attack terminates at a named arithmetic cap: the liquidator's premium is bounded by `LIQ-PENALTY-MAX` (5.31% realised at 87.5% LTV, ceiling 10%), the debt repaid is capped by the graduated curve (6.25% of debt at that LTV), healthy positions revert with `ERR-HEALTHY`, and 20 repeated liquidations add no compounding.

> A liquidation is the one place in a lending protocol where a third party is paid out of someone else's collateral. The incentive has to be real — the liquidator must want to repay the bad debt — but if the *formula* lets a caller pick its own size, the bonus turns into an extraction surface. This review asks the narrow question: is the bonus ceiling enforced by arithmetic the caller can't escape, or only by the caller behaving?

---

## Why this surface

The project ships a security-research harness (`local-testing/`, Clarinet simnet) with starter tests for authorization, efficiency-group transitions, basic liquidation flow, and edge cases. What none of them assert is the **profit bound** on the liquidation math itself: the caller of `liquidate` chooses `debt-amount`, a `collateral-receiver`, and can retry in a loop. The interesting attack is therefore not "can a random address call `liquidate`" — it can — but "can a liquidator pass arguments that leave it holding more USD of collateral than the debt it repaid plus the protocol's maximum penalty?"

## Threat model

A liquidator with its own USDC, no privileged role, who chooses the `debt-amount` argument and the collateral receiver; the borrower's position is underwater at an honest oracle price. Win condition: collateral received minus debt repaid exceeds the configured penalty, or collateral leaves the borrower above the curve's allowed fraction. Repeated calls are allowed. Price is set to a genuine $48,000 BTC feed; oracle manipulation is out of scope.

## The bound, and where it lives in the code

The sBTC/USDC egroup is created by `contracts/proposals/proposal-create-multiple-egroups.clar:17-28`:

| parameter | value | meaning |
|---|---|---|
| `LTV-BORROW` | 7000 | 70% |
| `LTV-LIQ-PARTIAL` | 8500 | 85% |
| `LTV-LIQ-FULL` | 9500 | 95% |
| `LIQ-PENALTY-MIN` / `MAX` | 500 / 1000 | 5% / 10% |
| `LIQ-CURVE-EXP` | 20000 | 2.0× (quadratic) |

`liquidate` (`market.clar:1597`) computes all amounts before any transfer, and every input to the payout is clamped:

1. **Liquidation fraction is clamped.** `calc-liq-factor` (`market.clar:881-883`) returns `min(BPS, (ltv - partial) * BPS / (full - partial))` — at most 100%. `calc-liq-factor-exp` (`market.clar:886-892`) applies the curve exponent; with `LIQ-CURVE-EXP = 2.0` the linear 25% at 87.5% LTV becomes 6.25%.
2. **The penalty is hard-capped.** `calc-liq-factor-bound` (`market.clar:896-898`) is `min(bound-max, bound-min + factor * (bound-max - bound-min))`: the penalty interpolates from 5% to 10% of the fraction and never exceeds `LIQ-PENALTY-MAX`. The parameter itself must satisfy `LIQ-PENALTY-MAX < BPS` at egroup insertion (`contracts/registry/egroup.clar:340-341`), so no governance value can make the bonus ≥ 100%.
3. **What the caller can repay is capped by the curve.** `calc-liquidation-params` (`market.clar:917-936`) derives `max-debt-usd = debt * liq-pct-scaled / BPS`; `process-debt-asset` (`market.clar:942-958`, cap at `:953`) clamps the caller's requested `debt-amount` to that. Asking for the whole debt in the partial band only repays the curve's fraction.
4. **Collateral is priced from the capped debt.** `calc-liq-collateral-repay` (`market.clar:906-908`) returns `debt-repay * (BPS + penalty) / BPS`. So the liquidator's USD take is the debt repaid plus at most the penalty on it. If the borrower's collateral is less than that expectation, `calc-liq-debt-repay-real` (`:911-913`) and `calc-final-liquidation-amounts` (`:1026-1034`) shrink the debt repaid instead — the ratio, and therefore the bound, is preserved.
5. **Healthy positions never reach the math.** `liquidate` fails fast: `current-ltv ≥ LTV-LIQ-PARTIAL` else `ERR-HEALTHY (u400018)` at `market.clar:1650`. A borrow and worthwhile liquidation in the same block are also blocked (`ERR-LIQUIDATION-BORROW-SAME-BLOCK`, `:1646`).

In one line: for any accepted call, `value_seized_usd = debt_repaid_usd × (1 + penalty)` with `penalty ≤ LIQ-PENALTY-MAX` and `debt_repaid_usd ≤ liq_pct_scaled × total_debt_usd`. There is no caller-chosen term left in the payout.

## Attacks executed (simnet)

Setup from `tests/security/exploit-liq-profit.test.ts`: Alice supplies 1 sBTC and borrows $42,000 USDC at 70% LTV; the BTC price is set to $48,000 via the signed Pyth Lazer path, putting the position at LTV = 42/48 = 87.5% — inside the partial-liquidation band. Charlie is the liquidator. `pnpm exec vitest run tests/security/exploit-liq-profit.test.ts` → **4 passed (4)**.

| Attack | Caller's move | Measured result | Verdict |
|---|---|---|---|
| A — penalty bound | Ask `liquidate` for the full $42,000 debt; measure collateral received | Repaid **$2,625.00**, received **0.0575914 sBTC = $2,764.39**; implied premium **5.31%** (contract computes 531 bps at this LTV; sBTC sat rounding gives the observed 530 bps floor) — under the 10% ceiling | bounded |
| B — over-liquidation | Ask to repay the entire $42,000 debt in the partial zone | **$2,625.00** repaid — capped at 6.25% × $42,000 by the quadratic curve | capped |
| C — healthy position | No price drop, LTV 70%; call `liquidate` with a $10,000 ask | Reverts **`u400018` (`ERR-HEALTHY`)** before any transfer | rejected |
| D — repeated hammering | 20 consecutive accepted `liquidate` calls, each asking for the full debt | 20 calls succeeded; aggregate repaid **$9,677.20**, aggregate collateral **$10,176.34** — a **5.16%** aggregate premium; no compounding, no dust amplification | bounded |

The `ATK-A` assertion is non-vacuous: both the repay and the seize are asserted `> 0`, so an early revert cannot pass the `≤` bound. `ATK-D` asserts the bound on the *aggregate* of every accepted call, not on the first.

## What this does and does not establish

This is an execution-backed clean negative for the single-asset `liquidate` path at one commit, one egroup (sBTC/USDC) and one price scenario:

- **Covered by execution:** penalty ceiling at the 87.5% LTV point, full-debt over-ask in the partial band, healthy-position rejection, and repeated liquidations on a single position.
- **Covered by reading, not executed here:** the same helpers serve `liquidate-multi` (it maps the same `call-liquidate` over positions) and `liquidate-redeem` (it calls `liquidate` and then redeems the zToken); other egroups share the `calc-*` helpers but carry different constants.
- **Not covered:** oracle manipulation or stale-price scenarios; multi-collateral / multi-debt liquidations; the DAO proposal path that installs parameters; bad-debt socialization after collateral is exhausted; the strategy vault. Rounding behavior is exercised only for the sBTC/USDC price and decimal pair used here. This is an invariant test, not a formal proof; the residual is that the algebra above was derived by reading and exercised on one path, not machine-checked over all inputs.

No finding to report; the repository runs a public security-review harness rather than a paid bounty.

## Reproduce

From a checkout of `Zest-Protocol/zest-v2-contracts` at `f2fce52`:

```bash
cd local-testing
pnpm install
pnpm exec vitest run tests/security/exploit-liq-profit.test.ts
```

The test file is also mirrored in this repository at
[`artifacts/zest-v2/exploit-liq-profit.test.ts`](../artifacts/zest-v2/exploit-liq-profit.test.ts)
— copy it into `local-testing/tests/security/` before running. It has four
`it` blocks (ATK-A through ATK-D) and prints the measured numbers quoted above.

---

## Conclusion

Zest V2's liquidation arithmetic closes the extraction question in the contract rather than in the liquidator's restraint: the fraction is clamped at 100%, the penalty is `min`-capped at `LIQ-PENALTY-MAX`, the repay amount is capped at the curve's fraction of the total debt, and the seized collateral is derived from the capped repay. The clean negative is execution-backed: four attacks in the project's own simnet returned bounded results, and repeated calls stayed under the same ceiling. No theft surface was found in the liquidation math at this commit.

*References pinned to commit `f2fce52` of `Zest-Protocol/zest-v2-contracts`. Methodology: source review of the liquidation math and entry point plus a four-attack Clarinet simnet harness; measured values are the harness's output. No paid engagement; public repository.*
