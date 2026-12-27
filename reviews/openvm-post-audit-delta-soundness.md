# OpenVM — Post-Audit-Delta Soundness Review

**Target:** OpenVM (Axiom) `v2.1.0` and its proving backend `openvm-stark-backend v2.1.0` — a modular RISC-V zkVM built on the SWIRL proof system (fractional-sumcheck LogUp GKR + WHIR PCS).
**Focus:** proof-system *soundness* — can a prover make the verifier accept a false execution? — with a second, sharper question layered on top: **are the fixes complete?**
**Scope reviewed:** the native SWIRL verifier (GKR, constraint folding, proof decoding), the recursion / continuation / deferral circuits, the proof codec, and the cryptographic guest libraries (pairing, ECC/ECDSA, field canonicity).
**Outcome:** no soundness defect found in the examined surface. This is a *scoped* clean negative, and the point of the writeup is the method: how you review a target that has already been audited eight times and partially proven in Lean, without wasting the effort re-reading what the proofs already cover.

---

## Why this review is shaped differently

Most of my soundness writeups walk a fresh surface class by class. OpenVM does not reward that, and pretending otherwise would be dishonest: by `v2.1.0` it carries **six Cantina competitions, a Nethermind formal-verification engagement on the rv32im core, a zkSecurity review of the SWIRL system, and a Lean formalization (`openvm-fv`)**. Re-reading the formally-verified core by hand is the single lowest-value thing a reviewer can do with that target — the machine already checked it.

So the rational surface is not "the code." It is:

1. **The unaudited delta** — code that changed *after* the last audit. The zkSecurity engagement was against `v2.0.0`; everything in `v2.1.0` that touches a constraint or a decoder is, by definition, unreviewed by that engagement.
2. **Fix completeness** — every audit finding gets a patch, and a patch is new code written under time pressure, often touching one call site when a sibling needs the same treatment. The classic regression is "fixed on curve A, forgot curve B."
3. **The non-verified perimeter** — the Lean work covers the VM's extracted AIR constraints; it does **not** cover the cryptographic *guest libraries* (pairing, ECDSA), which is exactly where OpenVM's one real production soundness bug (CVE-2026-46669) lived.

This review is built around those three. The useful artifact here is less a map of defenses than a demonstration that the recently-churned surface holds — which is the question an integrator actually has after a point release.

---

## Threat model

A malicious prover with full control of the witness, all prover-chosen randomness, and the encoded proof bytes, who wins by getting the verifier to accept a statement false under the intended semantics — a wrong execution, a minted value, a forged signature inside a guest, a reused opening. Prover liveness, performance, and griefing are out of scope. Added to the usual model is the **incomplete-fix** adversary: someone who reads the public patch for a disclosed finding and looks for the call site the patch missed.

---

## Method (reproducible)

The repository ships its own audit report at `audits/v2/v2.0.0-zksecurity-report.pdf`. I extracted its **27 findings (`#00`–`#26`)** and treated them as a labelled map of where this system is historically weak: zero-interaction GKR edge cases (`#00`, `#07`, `#0e`), non-canonical encodings (`#05`, `#11`, `#13`), in-field overflow (`#03`, `#04`, `#14`), deferral-tree forgery (`#02`, `#09`), and the residue-witness pairing hint (`#26`).

Then, for both repos, I cloned the `v2.0.0` tag alongside `v2.1.0` and diffed, to isolate exactly which of those weak spots were touched by post-audit patches — the unaudited surface. Each hypothesis below is one weak class, pushed against the *current* code, asking whether the fix is complete and whether a sibling was missed.

All references are pinned to `v2.1.0`; line numbers drift, so spot-check your own checkout.

---

## 1 — Did the proof-decode refactor drop a canonicity check?

**Hypothesis.** `v2.1.0` moved all proof decoding out of `proof.rs` into a new `crates/stark-backend/src/decode.rs` and threaded a size-limit parameter through it. Finding `#05` ("non-canonical proof encodings allow proof malleability") was closed in the old decoder by a check that the trailing padding bits of the AIR-presence bitmap are zero — a canonical-encoding guard. Refactors of canonicity code are the textbook place to silently lose exactly that kind of check.

**What defends it.** The check survived, correctly rewritten. `decode.rs:151`:

```rust
if !num_airs.is_multiple_of(8) && bitmap.last().unwrap() >> (num_airs % 8) != 0 {
    return Err(Error::other("trace_vdata bitmap padding bits set"));
}
```

This shifts out the `num_airs % 8` valid bits of the final byte and rejects any nonzero padding — the same invariant as before, and the `is_multiple_of(8)` short-circuit even removes the `num_airs == 0` panic the naive port would have introduced. Trailing-byte malleability (`#06`) is independently closed one layer up in `crates/verify/src/codec.rs:62-64` and `:81-83` (including a `single_frame()` + window bound on the zstd path). The new size limits are *caps* (`check_len`, `decode.rs:490`), not equalities — but that is by design and documented at `decode_using_vk`: the decoder is a DoS bound, and exact shape plus cryptographic validity are re-checked by the verifier, which is the real security boundary.

**Verdict:** clean. The canonicity guard is preserved verbatim-in-effect; the refactor is a DoS-hardening layer, not a soundness boundary.

---

## 2 — Native SWIRL GKR fractional-sumcheck verifier

**Hypothesis.** The LogUp argument reduces `Σ p̂(y)/q̂(y) = 0` through a GKR of sumchecks (`verifier/fractional_sumcheck_gkr.rs`). The standard sumcheck forges apply: a round polynomial whose degree is unbounded, a fold that does not enforce `g(0)+g(1)=claim`, or a challenge drawn before the value it must bind is observed.

**What defends it.** Textbook construction. Layer and sub-round counts are shape-checked up front; the round-zero numerator is forced to zero (`:82`, `p_cross_term != ZERO → err`) and the denominator bound to the committed `q0_claim` (`:89`). Each sumcheck sub-round sends three evaluations and *derives* the fourth as `s(0) = claim − s(1)` (`:194`), so the fold identity `s(0)+s(1)=claim` holds by construction rather than by a checkable-and-skippable assertion; the degree-3 polynomial is pinned by its four points. Every round polynomial is observed into the transcript before the next challenge is sampled, and the final reduced point and evaluation are equality-checked (`:85`, `:93`). The zero-interaction escape — the `#07`/`#0e` class — is handled in the caller (see §3).

**Verdict:** clean. Degree bounded, fold forced, transcript ordering correct.

---

## 3 — Zero-interaction GKR and the constraint fold

**Hypothesis.** Findings `#00`/`#07`/`#0e` all turned on AIRs that contribute *no* interactions: a GKR instance with an empty product is a degenerate case, and the patches for them are the kind that fix the common path and forget the empty one. Also `#04`: the per-interaction denominator mixes in the `bus_index`, and an off-by-one there allowed interaction forgery.

**What defends it** (`verifier/batch_constraints.rs`). The zero-interaction case is explicit: when `total_interactions == 0` the GKR is skipped entirely and the proof's `q0_claim` is *required* to equal `ONE` (`:100-105`), the identity for an empty denominator product — the degenerate branch is pinned, not left to drift. The bus-index mix is `from_u16(bus_index) + ONE` (`:358`), the `+ 1` being precisely the `#04` fix that prevents a zero bus index from collapsing a term; `bus_index` is drawn from the verifying key, not the prover. The multilinear sumcheck rounds reuse the derived-`s(0)` fold (`:185`) and bound the degree to `max_constraint_degree + 1`, and the whole argument terminates at `cur_sum == evaluated_claim` (`:382`), tying the sumcheck to the actual constraint and interaction evaluations. This file was *not* in the post-audit delta — it is the audited `v2.0.0` logic — which is itself the answer: the fixes live elsewhere and this did not regress.

**Verdict:** clean. Empty-product branch pinned to `ONE`; bus-index overflow closed; fold and final binding intact.

---

## 4 — WHIR Merkle query-reuse (a `v2.1.0` fix, checked for completeness)

**Hypothesis.** `v2.1.0` adds a `query_idx` field to the Merkle-verification bus message across `recursion/src/transcript/merkle_verify/air.rs` and the WHIR opened-value AIRs. A field added to a bus message is a soundness fix — almost certainly against *query aliasing*, where two WHIR queries that climb structurally-identical Merkle paths could share one in-circuit verification, letting a prover open fewer positions than the protocol samples. The failure mode of such a fix: the new field is a free prover-chosen label that only has to agree send-to-receive, so the prover can still collapse distinct queries.

**What defends it.** `query_idx` is not a free label — it is *anchored to the transcript*. The initial-opened-values AIR receives the `(proof_idx, query_idx, position)` tuple from a dedicated `verify_query_bus` (`whir/initial_opened_values/air.rs:285`) that originates from the query-sampling circuit, then propagates it unchanged up the Merkle climb, where it rides in every send/receive of the `MerkleVerifyBusMessage` (`:194`, `:212`, `:229`). Two queries can no longer share a verification because their messages differ in a transcript-bound coordinate. The surrounding constraints also hold the height class (`#02`/`#09`): the last Merkle row forces `height + 1 == total_depth` (`:134-136`) and binds the computed root to the committed commitment (`:241-250`).

**Verdict:** clean. The new binding is anchored to sampled queries, not prover-chosen, so it actually closes the aliasing it was written for.

---

## 5 — The residue-witness pairing hint (`#26`), on *both* curves

**Hypothesis.** Finding `#26` — OpenVM's one production-class soundness bug — was a pairing check (`guest-libs/pairing`) that accepted a prover-supplied scaling factor after only a non-zero check. With no further constraint a prover sets `c = 1`, scaling factor `= f⁻¹`, and the check `f · s = cᵏ` passes for *any* `f`, forging the pairing. The fix adds a subfield membership test. This is a two-curve library (BN254, BLS12-381); the canonical incomplete-fix is "patched one, missed the other."

**What defends it.** Both curves carry the membership test, and I checked that the test is not merely *necessary* but *sufficient*. `try_honest_pairing_check` for each curve forces the scaling factor into the proper subfield `F_{p⁶} ⊂ F_{p¹²}` by requiring its odd `F_{p²}` coordinates to vanish (`c[1] = c[3] = c[5] = 0`), and independently rejects a zero witness. The question a reviewer still has to answer is whether `F_{p⁶}` membership is enough, or whether the verifier must *also* pin the factor to a root of unity. It is enough, and here is why:

> For `u ∈ F_{p⁶}`, `u^{p⁶−1} = 1`. The final-exponentiation exponent is `w = (p¹²−1)/r = (p⁶−1)(p⁶+1)/r`, and since `r | Φ₁₂(p) | (p⁶+1)`, the quantity `(p⁶+1)/r` is an integer, so `u^w = (u^{p⁶−1})^{(p⁶+1)/r} = 1` *automatically*. With `r | λ` giving `c^{λw} = 1`, the accepted equation `f · u = c^λ` forces `f^w = 1` — a trivial pairing. No separate root-of-unity constraint is required; subfield membership subsumes it.

That matches the gnark references cited inline in the code, and it holds identically for the BN254 (`u`) and BLS12-381 (`s`) variants.

**Verdict:** clean, and complete on both curves. The `#26` fix is cryptographically sufficient, not just syntactically present.

---

## 6 — ECDSA / ECC canonicity hardening: is it uniform?

**Hypothesis.** The `v2.1.0` changelog lists a cluster of guest-library canonicity fixes — "assert reduction of the selected root before testing parity during decompression," reduction in `PublicKey::from_affine`, modular `ct_eq` across `k256`/`p256`/`ff_derive`. Point decompression is signature-critical: it recovers `y` from `x` and a parity bit, and if the parity is read off a *non-canonical* representation of `y`, a prover can flip root selection and recover the wrong point — forging an ECDSA recovery. A per-call-site fix list is exactly where one decompressor gets the assert and another does not.

**What defends it.** The hardening is applied *structurally*, in one place, rather than per call site — which is why it is uniform. The checked byte accessor itself asserts canonicity: `extensions/algebra/guest/src/lib.rs:187`

```rust
fn as_le_bytes(&self) -> &[u8] {
    self.assert_reduced();
    self.as_le_bytes_unchecked()
}
```

Every parity test that reads `y.as_le_bytes()[0] & 1` therefore panics on a non-canonical `y`, so the generic Weierstrass `decompress` (`extensions/ecc/sw-macros/src/lib.rs:393`) is safe *without* needing its own explicit assert — it uses the checked accessor, and the unchecked variant is reserved for the packed EC-point memory layout where reduction is established separately. The `k256`/`p256` entry points add a belt-and-braces gate on the input: `decompress` only proceeds when `x.is_reduced()` (`guest-libs/k256/src/point.rs:184`). Because the invariant is enforced at the accessor, there is no sibling call site to miss.

**Verdict:** clean. Canonicity is a property of the accessor, not a checklist — so the fix cannot be partial.

---

## Systemic observations (not vulnerabilities)

- **The formal-verification perimeter is a real boundary, and it is documented.** zkSecurity's own finding `#23` notes that the Lean theorems "do not assume a uniform extraction-derived constraint interface" — i.e. the proofs are about the *extracted* constraints, and the extraction-to-circuit interface is a trust seam the proofs do not cross. An integrator relying on "it's formally verified" should know the verification covers the VM AIRs, not the native Rust verifier, the recursion DSL, or the guest libraries. Those are audited, not proven.
- **What I did not do.** I deliberately did not re-read the Lean-covered rv32im core, the algebra/bigint field-emulation primitives, or the native compiler — re-deriving machine-checked proofs by hand is negative-value. This review is scoped to the post-audit delta, fix completeness, and the non-verified cryptographic perimeter. It is not a substitute for the full audits it builds on.

---

## Conclusion

OpenVM `v2.1.0` is one of the most hardened zkVM targets in the field, and the interesting work on such a target is not "find the bug a reviewer would see" — the audits and the Lean proofs already consumed that surface. It is to confirm that the *recently-changed* surface holds: that a decode refactor kept its canonicity guard, that a bus-field fix is anchored rather than free, that a pairing patch is cryptographically sufficient and applied to both curves, that a canonicity invariant is enforced structurally so it cannot be partially applied. Across the six post-audit / fix-completeness threads I drove, each terminated at a mechanism that holds. The review is a scoped clean negative.

The artifact worth keeping is the method: given a target you cannot out-audit by brute force, the high-value review is a differential one — map the known weaknesses from the shipped report, isolate the unaudited delta by diffing releases, and interrogate each fix for completeness, including the cryptographic question the syntax alone does not answer.

*References pinned to `openvm v2.1.0` / `openvm-stark-backend v2.1.0`. Methodology: read-only differential source review against an explicit soundness-plus-incomplete-fix threat model, using the project's shipped `v2.0.0` audit report as the weakness map and a `v2.0.0 → v2.1.0` diff to isolate the unreviewed surface.*
