# Security audits & soundness reviews

Independent security research by **soundsweep**, focused on **zero-knowledge /
zkVM soundness**, cryptographic-protocol correctness, and **execution-backed
adversarial review of on-chain protocol invariants**.

The method is the same across every entry: take an explicit threat model, form
one concrete attack hypothesis per systemic class, and drive each to a
conclusion — either a break, or **the exact line of code that defends it**. A
"clean" result is only worth publishing when every thread terminates at a named
mechanism rather than at a shrug. The write-ups are maps of *where the
soundness lives*, which is the artifact worth having whether you are extending a
system, re-auditing it, or deciding how far to trust it.

## Work with me

Available for independent, fixed-scope soundness reviews: zkVM proof systems,
AIR constraint systems, cryptographic protocol correctness, and post-audit-delta
/ fix-completeness reviews. See **[ENGAGEMENTS.md](ENGAGEMENTS.md)** for scope,
method, and deliverables, or open an
**[audit inquiry](https://github.com/soundsweep/audits/issues/new?template=audit-inquiry.yml)**.

## Reviews

| Date | Target | Type | Focus | Outcome |
|---|---|---|---|---|
| 2026-12 | [zkSync Airbender (zkOS)](reviews/zksync-airbender-zkvm-soundness.md) | STARK/FRI RISC-V zkVM | proof-system soundness — can a prover verify a false execution? | Clean negative — 9 forge classes, each terminated at a named defense |
| 2026-12 | [zkSync Airbender vs Intmax V3](reviews/kzg-vs-whir-onchain-verification.md) | comparative architecture review | the on-chain "last mile": KZG trusted setup vs transparent WHIR, and where a forge hides in each | Trade-off map; both sound as examined |
| 2026-12 | [Salvium](reviews/salvium-ringct-conservation.md) | RingCT conservation (Monero/Haven-lineage) | can value be minted past the balance check? | Latent, non-exploitable — a conservation path safe only by an upstream type gate; one-line hardening fix |
| 2026-12 | [Monero FCMP++](reviews/fcmp-plus-plus-migration-doublespend.md) | ring→FCMP++ migration safety | can the migration double-spend across schemes, or spend an output you don't own? | Clean negative — double-spend seam closed at 3 independent layers, torsion defended twice; residual = formal proof soundness |
| 2026-12 | [OpenVM (Axiom)](reviews/openvm-post-audit-delta-soundness.md) | SWIRL zkVM — post-audit-delta review | on a zkVM already 8×-audited and partly Lean-proven, does the *recently-changed* surface still hold, and are its fixes complete? | Clean negative (scoped) — fixes verified complete, incl. a proof that the pairing patch's subfield check is cryptographically *sufficient*, not just present |
| 2026-12 | [Monero fork family](reviews/monero-fork-family-patchgap.md) | patch-gap / fix-completeness sweep across 8 CryptoNote chains + 2 HW wallets | which of upstream's already-shipped fixes is each child still missing, and does a child's divergence re-open a closed bug class? | Verified gap matrix; one unported consensus fix reported (Beldex); HW wallets clean by architecture |
| 2027-01 | [Zest Protocol V2](reviews/zest-v2-liquidation-bounds.md) | Clarity lending protocol (Stacks) | liquidation economics — can a liquidator extract more than the configured penalty? | Clean negative — 4 simnet attacks bounded: premium ≤ 10%, over-ask capped, healthy positions rejected, repeats do not compound |

## Tooling

- **[zkuc](https://github.com/soundsweep/zkuc)** — a mechanized under-constraint
  checker for AIR circuits. Encodes a circuit's compiled constraints and lookups
  into an SMT solver and asks whether any witness can produce a wrong output or
  break a global invariant, pairing every proof with a non-vacuity check. Built
  and validated against Airbender's opcode and delegation circuits.

## Coverage

Breadth across the areas where deep soundness work is scarce:

- **STARK / FRI zkVMs** — constraint systems, lookup arguments, delegation /
  precompiles, memory consistency, Fiat–Shamir, the STARK→SNARK wrapper.
- **Transparent proof systems** — MLE / sumcheck / LogUp / WHIR verifiers, and
  lattice (Regev) AIR constructions.
- **Monero-family privacy** — RingCT, FCMP++, confidential-asset issuance and
  conservation.
- **Bitcoin / BitVM** — circuit soundness and value-binding in BitVM-style
  bridges.
- **Ecosystem-wide patch-gap mapping** — tracking a parent's shipped security
  fixes across its forks and reimplementations, verified at the function level
  and tied to concrete impact.
- **Hardened & formally-verified targets** — differential *post-audit-delta*
  review and fix-completeness analysis: using a shipped audit report plus a
  release-to-release diff to isolate the unreviewed surface, and interrogating
  each patch for the cryptographic question its syntax alone doesn't answer.
- **DeFi / lending protocol invariants** — execution-backed adversarial tests
  of liquidation math: penalty bounds, over-liquidation caps, health checks,
  and repeated-call compounding, run in the protocol's own local simnet
  (Clarity / Stacks; example: Zest V2).

## Notes

All source references in a review are pinned to the commit reviewed; line
numbers drift, so spot-check against your own checkout. Write-ups are released
under [CC BY 4.0](LICENSE).
