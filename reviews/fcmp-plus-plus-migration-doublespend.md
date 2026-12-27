# FCMP++ — can the ring→FCMP++ migration double-spend?

**Target:** Monero FCMP++ (Full-Chain Membership Proofs++), the upcoming
replacement for ring signatures.
**Revisions reviewed:** monerod `seraphis-migration` (tag `v0.19.0.0-beta.3.1`,
spot-checks re-confirmed at `41d83c8`); the proof system in `monero-oxide` at
rev `31c26d96`.
**Focus:** transition safety — during migration both schemes are live; can one
output be spent twice (once per scheme), or can a proof spend an output the
prover does not own? Either is silent inflation.
**Outcome:** **Clean negative at the implementation level.** The double-spend
seam is closed *by construction* at three independent layers, and the historical
key-image torsion vector is defended in two. The honest residual is the formal
ZK-soundness of the proof system itself — cryptographer territory, named below.

> In a currency, the worst failure is not a crash or a leak — it is *silent
> inflation*: value created with no trace, breaking the supply invariant. A
> migration that runs two spend schemes side by side is exactly where that risk
> concentrates, because the question "can scheme A spend what scheme B already
> spent?" has to be answered by glue code, not by either scheme alone. This
> review is that question, traced end to end.

---

## Background

FCMP++ replaces Monero's ring signatures with a **full-chain membership proof**:
instead of hiding the real spend among a small ring of decoys, the prover shows
in zero knowledge that the output being spent is *somewhere in a curve-tree
commitment to the entire output set*, and re-randomizes it so the specific leaf
is hidden. The anti-double-spend primitive is unchanged in spirit: each output
has a **key image** (FCMP++ calls it the linking tag) `L = x·Hp(O)`, the same
construction legacy CLSAG uses for `I = x·Hp(O)` — same hash-to-point `Hp`, same
on-chain output key `O`, same secret `x`. Spending publishes the key image; the
network rejects any key image it has seen.

During migration, both paths accept transactions. So the pivotal safety question
is whether the key image **unifies** across the two schemes, and whether the
proofs and the consensus glue force it to be well-formed. If an attacker could
make the FCMP++ path accept a *different* key image for the same output than the
CLSAG path produced, they could spend once each way and mint the difference.

---

## The double-spend soundness chain (three independent layers)

### 1. The key image is one value, regardless of scheme

FCMP++'s linking tag is defined as `L = x·Hp(O)` over the **on-chain** output key
`O` — identical to the CLSAG key image for the same output
(`src/fcmp_pp/fcmp_pp_rust`, linking-tag definition at the reviewed revision).
One output yields one key image no matter which path spends it. (Carrot changes
how `O` is *derived at output creation*, but the key image is taken over the
on-chain `O`, so the value does not fork.)

### 2. The proof forces the key image to a real output you own

Two bindings make a well-formed `L` mandatory:

- **Proof ↔ input.** The verifier requires the key image the SAL proof commits
  to equal the input's `txin_to_key.k_image`, by direct comparison in
  `tx_verification_utils.cpp` (the same memcmp discipline the legacy path uses at
  `:74`/`:81`). The proof cannot claim one key image while the input spends
  another.
- **Key image ↔ the real leaf.** Inside the proof
  (`monero-oxide`, `crypto/fcmps/src/circuit.rs`, `first_layer()` at rev
  `31c26d96`), `incomplete_add_pub` binds the re-randomized `Ĩ = r_i·U + I` to the
  leaf's `I` variable, and a second `incomplete_add_pub` binds `R = r_i·V +
  r_r_i·T`. Crucially `i_blind_u.dlog` and `i_blind_v.dlog` are asserted equal —
  and these are *circuit variables*, not witnesses checked after the fact, so
  even deleting the assertion does not help a prover: the honest verifier builds
  the circuit with one consistent `r_i`, and a proof that used two different
  scalars simply fails to verify. The leaf `(O, I, C)` is then proven to be in
  the tree up to the root (`tuple_member_of_list` chained to the root). So `Ĩ`
  is nailed to a genuine tree leaf's `I`, and `L = x·I` cannot be aimed at an
  arbitrary `I'` of an output the prover does not own.

The SAL proof's transcript closes the loop against malleability:
`SpendAuthAndLinkability::challenge()` and `Input::transcript()` bind the
signable transaction hash, the full input tuple `(Õ, Ĩ, C̃, R)`, the key image
`L`, and all six proof commitments — so `L` is not post-hoc malleable
(`monero-oxide/ringct/fcmp++`, rev `31c26d96`).

### 3. One global spent set, checked for FCMP++ too

FCMP++ inputs are ordinary `txin_to_key` inputs — not a new input type — so they
flow through the *same* spent-key-image check as every legacy input.
`check_tx_inputs` runs `have_tx_keyimg_as_spent(in_to_key.k_image)`
(`blockchain.cpp:3148`; lookup backed by `has_key_image` in the DB) on **every**
input, and the FCMP branch is placed so this check runs first, with an explicit
source comment that the loop must continue precisely so the key-image spend check
executes for all key images.

**The attack dies, symmetrically.** Spend `O` via CLSAG → its key image enters
the global spent set. Retry via FCMP++ → layer 2 forces the proof's `L` to equal
that same key image → layer 3's spent-set check rejects it. The reverse ordering
is identical. There is no key-image value an attacker can reach via one scheme
that the other scheme will treat as fresh.

---

## The historical vector: key-image torsion — defended twice

Monero's real, historically-exploited double-spend class was **torsion**: the
ed25519 group has a small order-8 subgroup, and a key image with a torsion
component could be mutated into several distinct-looking-but-equivalent values,
each passing as "unspent." FCMP++ defends it in two independent layers:

1. **C++ consensus.** `core::check_tx_inputs_keyimages_domain`
   (`cryptonote_core.cpp:1044`) rejects any key image for which
   `scalarmultKey(ki2rct(k_image), curveOrder()) != identity()` — i.e. `ℓ·I ≠ 0`,
   the classic prime-order-subgroup domain check (`:1052`). It is called
   unconditionally from `check_tx_semantic` (`:887`), which runs on both mempool
   admission and block validation.
2. **Rust decode.** The key image is decoded through
   `ed25519_point_from_bytes` (`fcmp_pp_rust/src/lib.rs:182`), which calls
   `<Ed25519>::read_G` — a decoder that returns a point only when it is
   torsion-free. The key image used by the proof goes through exactly this path
   (`:419`). There is no `from_bytes_unchecked` escape; even that routine routes
   through the checked decoder.

A torsioned key image therefore fails to decode *and* fails the consensus domain
check — two independent rejections. I confirmed the Rust layer empirically with
an in-tree test calling the real `ed25519_point_from_bytes` FFI: a canonical
order-8 point is rejected, the basepoint decodes.

> **A note on rigor.** My first pass found only the output-side torsion check
> (`verPointsForTorsion`, applied to outputs entering the tree, not to key
> images) and I briefly concluded the key-image torsion defense rested on the
> Rust decoder alone. That was wrong: I had grepped for one function name and
> missed the older `scalarmultKey(..., curveOrder())` form of the same check. On
> re-examination — building the check, not just reading for a string — the C++
> consensus layer is present and unconditional. The earlier "single layer /
> defense-in-depth gap" note was withdrawn. I record the correction because the
> method that caught it (verify by construction, not by keyword) is the point.

---

## Adjacent surface, also verified

- **Anchor validity.** An FCMP++ transaction anchors its membership proof to a
  curve-tree root at a chosen `reference_block`. The consensus checks on that
  anchor are sound: bounds (not future, not pre-fork, tree-layer count must match
  the DB's canonical value at that block), root authority (the root is fetched
  from the DB, never attacker-supplied), and — the subtle one — reorg safety: the
  verified-transaction cache is keyed on the *actual* dereferenced root under a
  tree-root domain separator, so a reorg that changes the root at
  `reference_block` invalidates the cached verdict and forces re-verification. No
  stale-root trust. (One *privacy*, not safety, observation: there is no max-age
  on `reference_block`; anchor choice is a metadata signal. Out of scope here.)
- **Curve-cycle parameters.** The proposed Helios-383 / Selene-383 2-cycle
  parameters were independently re-derived (primality, the cycle via
  `[q]G = O` / `[p]G = O` with Hasse, on-curve base points, non-anomalous,
  MOV-safe, CM discriminant, twist factorizations) — 37/37 internal-consistency
  checks pass, matching the published values. This is an independent
  re-verification; a prior "Security Assessment for the Helios–Selene Curve
  Cycle" already exists.

---

## Honest residual — where the real risk lives

This review is an **implementation-soundness** read-through: that the code binds
what it claims to bind, and that the consensus glue leaves no cross-scheme gap.
It does **not** re-derive the **formal ZK-soundness** of the proof system, namely:

- that a verifying BP+/generalized-Schnorr conjunction *implies knowledge* of an
  `x` with `L = x·I` **and** that the output is in the tree; and
- that the `discrete_log` / divisor gadget soundly proves `point = scalar·gen`
  (Eagen divisors over the Selene/Helios tower, inside generalized Bulletproofs).

Those are cryptographer-grade obligations, and they are where any residual
double-spend or forgery risk now lives — not in the glue. The code itself points
there, citing "Cypher Stack's Review of the FCMP++ Composition"; Trail of Bits
has also reviewed this surface. My contribution stops at the boundary of what
source reading can establish, and names what is beyond it.

---

## Conclusion

The ring→FCMP++ migration glue is mature and careful. The cross-scheme
double-spend seam — the single most dangerous question in the whole transition —
is closed by construction: one key image per output, a proof that forces it to a
real owned leaf, and one global spent set that checks it. Torsion, the historical
exploit class, is defended in two independent layers. The clean result is not an
absence of risk but a *relocation* of it: the entire remaining double-spend
surface is concentrated in the formal soundness of the proof system, which is
precisely where audit effort and formal verification should be spent — and where
it already is.

*Methodology: read-only source review across monerod (`seraphis-migration`) and
the `monero-oxide` proof crate at the pinned revisions above, with the key-image
torsion defense confirmed by an in-tree test against the real decode FFI, and
load-bearing C++/Rust citations re-confirmed at `41d83c8`. Proof-crate internals
are cited by revision and function; line numbers in monerod are at `41d83c8` and
drift between revisions.*
