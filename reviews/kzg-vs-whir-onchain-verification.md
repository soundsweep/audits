# Trusted vs Transparent — the on-chain "last mile" of two zkVMs

**Systems compared:** zkSync Airbender (zkOS) and Intmax V3.
**Focus:** the final proof layer — how a large internal zk proof is turned into
something a chain can verify cheaply, and the trust assumption each choice
carries.
**Nature of this document:** a comparative architecture review, read-only
against both codebases, not a bug hunt. Neither system is being faulted; the
point is the engineering trade-off and where a soundness reviewer should look in
each.

---

## Why the last mile is the interesting part

Both of these systems prove execution with a **transparent** inner argument —
FRI over a small field, hash-committed, no secret setup. zkSync Airbender is a
Mersenne-31 STARK; Intmax V3 builds on Plonky2 over Goldilocks. If the story
ended there, there would be nothing to compare: both rest on a hash function and
Fiat–Shamir, and nothing else.

The story does not end there, because a raw FRI/STARK proof is large and
expensive to verify on-chain. So each project makes a **last-mile decision**:
how to present the proof to the chain. That single decision is where the two
diverge, and it is the most consequential trust choice in either system — more
consequential than any individual opcode constraint, because it governs *what a
verifier has to believe* to accept any proof at all.

- **zkSync Airbender** compresses the STARK and wraps it in a **Plonk SNARK over
  BN254 with a KZG commitment** — small, constant-size, pairing-verified by
  Ethereum's precompiles, but dependent on a **trusted setup**.
- **Intmax V3** keeps the proof **transparent all the way to the chain** using a
  **WHIR** multilinear polynomial commitment — no setup and no toxic waste, at
  the cost of a larger, hash-heavy proof.

This is the KZG-vs-WHIR trade-off in two shipping systems. Below is what each
actually does, cited to source, and what each must get right to stay sound.

---

## Side A — zkSync Airbender: STARK → Plonk/BN254/KZG

The inner proof is a Mersenne-31 FRI STARK (transparent; its Fiat–Shamir and
grinding were reviewed separately and are clean). To reach the chain, Airbender
recursively compresses that STARK and then runs a final **SNARK wrapper**:

- The wrapper is a **Plonk** prover built on the matter-labs `bellman` /
  `snark_wrapper` / `boojum` stack (`wrapper/Cargo.toml`;
  `wrapper/src/gpu/snark.rs`).
- The curve is **BN254** — the alt-bn128 pairing curve Ethereum exposes as
  precompiles, named `Bn256` in this stack (27 references across the wrapper).
- It is **not transparent**: it consumes a structured reference string loaded
  from disk —
  `get_trusted_setup(crs_file) -> Crs<Bn256, CrsForMonomialForm>`
  (`wrapper/src/lib.rs:492`), and the GPU path refuses to run without it
  (`wrapper/src/lib.rs:575–576`, *"Trusted setup must be set"*). A monomial-form
  CRS of this shape is a KZG/Powers-of-Tau setup.

**What you get.** A constant-size proof verified by a couple of pairings. On
Ethereum this is the cheap, boring, production-proven path: a few hundred
thousand gas regardless of how much computation the STARK covered.

**What you must trust.** The CRS. A KZG SRS is generated once, from secret
randomness ("toxic waste") that **must be destroyed**. Anyone who holds it can
forge proofs for false statements that still verify. In practice this is
mitigated by a multi-party ceremony (sound as long as *one* participant was
honest), but the assumption is real, external to the code, and permanent for the
lifetime of that SRS.

**The dangerous seam — and why it holds here.** A wrapper is only as honest as
its *binding*: the in-circuit SNARK must actually re-check what the STARK
claimed, not merely assert it. Airbender does this in-circuit
(`zkos-wrapper/wrapper/src/circuits/risc_wrapper.rs`): the program/end-state hash
is recomputed and `enforce_equal`'d for all 8 words, and the memory
`grand_product == ONE` / `delegation_set == ZERO` identities and the
Fiat–Shamir challenges are **re-derived inside the SNARK** rather than trusted
from the STARK. (This is class 8 of the Airbender soundness review in this repo;
it was driven to a named defense and is clean.) So the trust reduces cleanly to
the CRS — the one assumption the design deliberately accepts.

---

## Side B — Intmax V3: Plonky2 → MLE / sumcheck / WHIR (transparent)

Intmax keeps the proof transparent to the chain. Its on-chain argument is a
multilinear-polynomial system:

- A **multilinear-extension (MLE) + sumcheck** verifier
  (`plonky2/mle/src/verifier.rs`, `prover.rs`; `zkp/src/utils/mle_prover.rs`),
  with LogUp-style lookups.
- Commitments via **WHIR**, a FRI-successor hash-based multilinear PCS
  (`plonky2/mle/src/commitment/whir_pcs.rs`: *"WHIR-based multilinear polynomial
  commitment scheme,"* integrating the arkworks `whir` crate over a Goldilocks
  field).
- The transcript is a **Keccak-256 duplex sponge** (`Keccak256Chain`,
  `DomainSeparator` in the same file) — Fiat–Shamir over a concrete hash.
- **No setup of any kind:** a search for `trusted_setup` / `srs` / `crs` /
  `powers of tau` across the MLE crate returns nothing. The commitment binds on
  the hash function alone (Poseidon/Merkle internally, Keccak at the transcript).

**What you get.** No ceremony, no toxic waste, nothing external to trust beyond
a hash modeled as a random oracle — and, as a hash-based scheme, a credible
post-quantum story. The price is proof size and verifier work: WHIR/FRI proofs
are kilobytes, not a pair of group elements, and verification is many hash
evaluations rather than two pairings, which is materially heavier (and pricier)
to run on-chain.

**The dangerous seam — where a forge would hide.** With no SRS to trust, all the
soundness weight moves onto the argument itself:

1. **Fiat–Shamir integrity** — every challenge must be drawn *after* the values
   it binds, from a transcript that commits them in the right order and with
   clean domain separation. A sponge misuse (absorbing a value after the
   challenge, or a domain-separation collision) is the classic transparent-proof
   forge. The `DomainSeparator` / session-split machinery is exactly the code to
   scrutinize.
2. **Sumcheck round soundness** — each round's degree bound and the final
   evaluation-point consistency must be enforced; a dropped check lets a prover
   walk a false sum to a true-looking leaf.
3. **WHIR proximity/soundness parameters** — the folding and query counts set
   the list-decoding soundness error, analogous to FRI's; they are a parameter
   argument, not a code bug, but they are load-bearing.
4. **Field-embedding boundaries** — `whir_pcs.rs` converts GoldilocksField
   (u64) ↔ arkworks `Field64` via canonical serialization; a non-canonical
   encoding slipping through the boundary is a concrete implementation risk
   unique to this glue.

None of these is a trusted-setup risk; all of them are *implementation and
parameter* risks. That is the essence of the transparent trade: you delete the
ceremony assumption and take on a larger, more delicate verifier.

---

## The trade-off, side by side

| | zkSync Airbender (KZG) | Intmax V3 (WHIR) |
|---|---|---|
| Inner proof | Mersenne-31 FRI STARK | Plonky2 / Goldilocks |
| On-chain layer | Plonk SNARK, BN254, KZG | MLE + sumcheck + WHIR |
| Trusted setup | **Yes** — KZG CRS (ceremony, toxic waste) | **No** — hash-based, transparent |
| Proof size | Constant, tiny (group elements) | Larger (kilobytes, FRI-style) |
| On-chain verify cost | Low, fixed (2 pairings via precompiles) | Higher (many hashes) |
| Post-quantum | No (pairing/discrete-log) | Plausibly (hash/RO only) |
| Upgrade/ceremony risk | SRS is permanent; new circuits may need new setup | None |
| Where a forge hides | CRS integrity + the in-circuit STARK re-binding | Fiat–Shamir, sumcheck rounds, WHIR params, field-embedding glue |

---

## Reading it as an auditor

The two designs don't rank; they sit at different points on one axis, and the
reviewer's job is different at each:

- For the **KZG** path, almost all the in-code soundness risk is concentrated in
  **one place** — the wrapper's in-circuit re-verification of the STARK's
  claims. Get that binding right (Airbender does) and the residual risk is the
  external CRS, which no amount of code review can discharge; it is an
  operational assumption about a ceremony.
- For the **WHIR** path, there is **no external assumption to carry**, but the
  soundness surface is spread across the transcript discipline, the sumcheck
  checks, the commitment parameters, and the field-conversion glue — more
  surface, each piece delicate, all of it in code you *can* review.

Put bluntly: KZG moves trust *out of the code* (into a ceremony) and shrinks the
proof; WHIR keeps trust *in the code* (where it can be audited) and pays for it
in size and gas. A chain optimizing for cheap, boring Ethereum verification
reasonably chooses the former; a system that refuses any setup assumption — or
wants a post-quantum posture — reasonably chooses the latter. Both choices are
coherent, and both were implemented soundly in the versions examined.

---

*Both systems reviewed read-only at a pinned checkout; line numbers drift, so
spot-check against your own. The Airbender wrapper binding is treated in full as
class 8 of the companion [Airbender soundness review](zksync-airbender-zkvm-soundness.md).*
