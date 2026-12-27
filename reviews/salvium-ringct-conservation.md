# Salvium — a latent inflation path in RingCT balance verification

**Target:** Salvium (`salvium` core, v1.2.0 / Monero-0.18.4 lineage), RingCT
conservation in `verRctSemanticsSimple`.
**Focus:** amount conservation — can value be minted past the balance check?
**Outcome:** **Not exploitable in the current configuration.** One balance path
is safe only because of a gate enforced *elsewhere*, not because the balance
check constrains it. This is a defense-in-depth finding with a one-line fix,
reported as hardening (the project runs no bug bounty).

> This is a near-miss, and it is written up as one. There is no live exploit.
> The reason it is worth publishing is the *shape* of it: a conservation check
> that is correct today only by action at a distance — exactly the kind of
> structural fragility a checklist review walks past.

---

## Background

Salvium is a Monero fork in the Haven lineage, adding staking, yield, token
creation and a (currently disabled) conversion path. Like Monero it enforces
amount conservation in RingCT by checking that output commitments balance
against pseudo-output commitments: the verifier forms `sumOutpks` from the
output masks plus cleartext `fee·H` and (for burns/stakes) `amount_burnt·H`,
and requires it to equal `sumPseudoOuts` (`src/ringct/rctSigs.cpp`,
`verRctSemanticsSimple`). Binding the cleartext `amount_burnt` into the balance
as an `H`-coefficient is the correct fix to the Haven-class "record a bigger
burn than you consumed" bug, and it holds.

Salvium adds one term to this equation that Monero does not have: `p_r`, a
"blinding-factor remainder." It is meant to be a pure-`G` commitment to the
difference of blinding factors (value-free), and it carries a Schnorr
proof-of-knowledge, `PRProof`, that `p_r` is a known multiple of the base point
`G` — i.e. that it contains no `H` (no value) component.

## The asymmetry

In `verRctSemanticsSimple`, `p_r` is added to the output side of the balance
**unconditionally**, for every RCT type the function accepts
(`src/ringct/rctSigs.cpp:2055`):

```cpp
// Account for the "blinding factor remainder" term `p_r`
addKeys(sumOutpks, rv.p_r, sumOutpks);
```

But the proof that `p_r` is value-free is checked **only for a subset of types**
(`rctSigs.cpp:1995`):

```cpp
if (rv.type == RCTTypeFullProofs || rv.type == RCTTypeSalviumZero || rv.type == RCTTypeSalviumOne)
  CHECK_AND_ASSERT_MES(PRProof_Ver(rv.p_r, rv.salvium_data.pr_proof), false, "Invalid p_r commitment to difference");
```

The function accepts five types (`rctSigs.cpp:1993`): `RCTTypeSimple`,
`RCTTypeBulletproofPlus`, `RCTTypeFullProofs`, `RCTTypeSalviumZero`,
`RCTTypeSalviumOne` (enum values 2, 6, 7, 8, 9 in `rctTypes.h`). Two of them —
`RCTTypeSimple` and `RCTTypeBulletproofPlus` — are **not** in the `PRProof`
gate, yet their `p_r` is still added to the balance.

So for a `BulletproofPlus` signature, a prover can set
`p_r = r·G + v·H` — a term that silently carries `v` units of value — and the
balance equation will absorb it with no proof that it is value-free. The output
sum is inflated by `v`, the balance still closes, and `v` units are minted from
nothing. `p_r` is serialized for all types, so it is fully prover-controlled.

## Why `SalviumOne` is genuinely safe

For the types that *are* gated, `PRProof` closes the hole. `PRProof_Ver`
(`rctSigs.cpp:705`) is a Schnorr proof of knowledge of the discrete log of
`p_r` to base `G`. Injecting a value term `v·H` would require knowing the
discrete log of `H` with respect to `G`, which is the standard
nothing-up-my-sleeve unknown. So a `SalviumOne` `p_r` provably contains no
value. The check itself is sound.

## Why it is not live

Two independent gates keep the unproven types out of blocks:

1. **`check_tx_outputs` forces the type.** From `HF_VERSION_CARROT` (= 10;
   current tip is HF14), every user transaction must be `RCTTypeSalviumOne`
   (`src/cryptonote_core/blockchain.cpp:4150`):
   ```cpp
   if (tx.rct_signatures.type != rct::RCTTypeSalviumOne) { ... reject ... }
   ```
   This runs unconditionally on the transaction-pool admission path, and every
   transaction in a block must have come through the pool — so a
   `BulletproofPlus` user transaction cannot reach block validation.
2. **The `tx_rules` engine** independently narrows the allowed RCT types to
   `SalviumOne` for user transaction types from HF10 onward.

Both gates point at `SalviumOne`, which *is* `PRProof`-enforced. So the minting
`p_r` can be *formed*, but it cannot be *admitted*.

## Empirical confirmation

To be sure this was a real property of the code and not a misreading, I built a
harness linking Salvium's **own** compiled ed25519 / commitment / `PRProof`
code (`crypto-ops.c`, `keccak.c`) and its verbatim `genC` / `PRProof_Gen` /
`PRProof_Ver` / balance routines. Results:

- An honest balanced transaction passes both the balance stage and `PRProof`
  (the harness is not vacuous).
- A real 1000-unit mint (outputs exceed inputs by 1000, with
  `p_r = C_in − C_out` absorbing the `−1000·H`) **passes the balance stage** on
  `BulletproofPlus`, which has no `PRProof` check.
- The *same* `p_r` is **rejected** by `PRProof_Ver` on `SalviumOne`.
- The mint strictly requires the value-bearing `p_r`; a pure-`G` `p_r` fails the
  balance check.
- 20,000 structured and random forgery attempts against the `SalviumOne`
  `PRProof` all fail — consistent with its reduction to the discrete log of `H`.

(The balance and `PRProof` stages exercised the real compiled functions; the
HF/`tx_rules` gates were reproduced as faithful re-encodings with the real
enum/HF constants, because the full daemon is not buildable offline. The point
confirmed is narrow and exact: the balance stage mints, and only the
`SalviumOne`-bound `PRProof` stops it.)

## The actual finding: non-local safety

The balance check is a *conservation* check; its one job is to be true only when
value is conserved. Here it is *not* self-sufficient: on two of the five types
it accepts, it will certify a non-conserving transaction as balanced. Today that
is harmless because an upstream type gate guarantees those two types never
arrive. The safety is real but it lives in a different file, enforced by a
different invariant, for reasons unrelated to conservation.

That is a defense-in-depth failure, and it is fragile to ordinary future change:

- If a later hard fork re-admits a legacy type (`Simple` / `BulletproofPlus`)
  for user transactions — e.g. for backward compatibility — this becomes a
  **live critical inflation bug** the moment the gate relaxes.
- If a new RCT type is ever added to the `p_r` balance path and someone forgets
  to add it to the `PRProof` gate list, same result. The two lists
  (types-that-add-`p_r` and types-that-prove-`p_r`) must be kept in lockstep by
  hand, with nothing in the balance check itself enforcing the coupling.

## Recommended hardening

Make the balance check self-sufficient, so conservation does not depend on a
gate elsewhere:

- **Either** verify `PRProof` for *every* type that contributes `p_r` to the
  balance (move the `addKeys(... p_r ...)` and the `PRProof_Ver` under the same
  condition, so a type cannot add `p_r` without proving it),
- **or** for any accepted type that does not carry a `PRProof`, assert
  `p_r == identity` before adding it, so an unproven `p_r` can only ever
  contribute zero.

Either change is a few lines and removes the action-at-a-distance entirely: the
balance equation would then be sound no matter what the type gates do in future.

## A related observation (same shape)

The same "latent, gated by a disabled feature" pattern appears once more: a
received block's `pricing_record` (oracle price) is not signature-validated on
the block-validation path — `verifySignature` is reachable only from the
miner-side `create_block_template`. It is inert today because conversions are
disabled end-to-end (`CONVERT` rejected, no conversion outputs produced or
accounted), so the unauthenticated price feeds nothing. But if conversions are
re-enabled, receipt-side price-signature validation and conversion-output
accounting must both be added. Noted as hardening, not a live issue.

---

## Conclusion

Salvium's conservation is bound correctly everywhere it is reachable: burns and
stakes commit cleartext amounts into the balance, the per-block protocol
transaction recomputes payouts from the database, token creation is defended on
every axis, and the richest historical vector (conversion) is disabled. The one
structural weakness is not an exploitable bug but a *non-local* one: a balance
check that certifies non-conserving transactions for two input types, kept safe
only by an unrelated type gate. The value of flagging it is precisely that it is
invisible to a test-it-and-move-on review — it passes every test today — and yet
it is one routine hard-fork decision away from minting money.

*References pinned to HEAD `006a842`. Methodology: read-only source review plus a
real-crypto harness over the project's own commitment and proof routines.
Reported as a hardening recommendation; the project runs no bug bounty.*
