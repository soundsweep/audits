# Security audits & soundness reviews

Independent security research by **soundsweep**, focused on **zero-knowledge /
zkVM soundness** and cryptographic-protocol correctness.

The method is the same across every entry: take an explicit threat model, form
one concrete attack hypothesis per systemic class, and drive each to a
conclusion — either a break, or **the exact line of code that defends it**. A
"clean" result is only worth publishing when every thread terminates at a named
mechanism rather than at a shrug. The write-ups are maps of *where the
soundness lives*, which is the artifact worth having whether you are extending a
system, re-auditing it, or deciding how far to trust it.

## Reviews

| Date | Target | Type | Focus | Outcome |
|---|---|---|---|---|
| 2026-12 | [zkSync Airbender (zkOS)](reviews/zksync-airbender-zkvm-soundness.md) | STARK/FRI RISC-V zkVM | proof-system soundness — can a prover verify a false execution? | Clean negative — 9 forge classes, each terminated at a named defense |
| 2026-12 | [zkSync Airbender vs Intmax V3](reviews/kzg-vs-whir-onchain-verification.md) | comparative architecture review | the on-chain "last mile": KZG trusted setup vs transparent WHIR, and where a forge hides in each | Trade-off map; both sound as examined |
| 2026-12 | [Salvium](reviews/salvium-ringct-conservation.md) | RingCT conservation (Monero/Haven-lineage) | can value be minted past the balance check? | Latent, non-exploitable — a conservation path safe only by an upstream type gate; one-line hardening fix |
| 2026-12 | [Monero FCMP++](reviews/fcmp-plus-plus-migration-doublespend.md) | ring→FCMP++ migration safety | can the migration double-spend across schemes, or spend an output you don't own? | Clean negative — double-spend seam closed at 3 independent layers, torsion defended twice; residual = formal proof soundness |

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

## Notes

All source references in a review are pinned to the commit reviewed; line
numbers drift, so spot-check against your own checkout. Write-ups are released
under [CC BY 4.0](LICENSE).
