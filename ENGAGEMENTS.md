# Engagements

Independent security research and soundness reviews by **soundsweep**.

I review zero-knowledge and cryptographic systems for one question: *can a
malicious prover, witness, or peer make the verifier accept something false?*
The same method applies to every engagement: take an explicit threat model, form
one concrete attack hypothesis per systemic class, and drive each to a
conclusion — either a break with a reproducible artifact, or the exact source
mechanism that defends it.

## Scope

- **zkVM / STARK / FRI proof systems** — constraint systems, AIR chips and
  precompiles, lookup arguments, memory-consistency arguments, Fiat–Shamir /
  transcript ordering, PCS (KZG, WHIR, BaseFold), recursion and wrapper layers.
- **Mechanized under-constraint analysis** — SMT sweeps of compiled AIR
  constraints and lookups using [`zkuc`](https://github.com/soundsweep/zkuc);
  each UNSAT is paired with a non-vacuity check and mutation-tested.
- **Cryptographic protocol correctness** — Monero / RingCT / FCMP++ and
  confidential-asset conservation, Bitcoin / BitVM-style bridges, value-binding
  and double-spend seams.
- **Post-audit-delta and fix-completeness reviews** — use the shipped audit
  report and the release diff to isolate the unreviewed surface, then ask
  whether each fix is complete and whether a sibling was missed.
- **Differential fuzzing and adversarial test harnesses** — interpreter vs
  compiled-path oracles, structured grammar fuzzing, regression tests.
- **DeFi / lending protocol invariants** — liquidation curves and penalty
  bounds, over-liquidation caps, health checks, and repeated-call compounding,
  attacked through the protocol's own simnet harness or a custom one
  (Clarity / Stacks; example: Zest V2).

## Method and deliverables

1. **Threat model** agreed before work starts (what the adversary controls,
   what counts as a break, what is out of scope).
2. **Source-cited findings** pinned to the reviewed commit; every "clean"
   thread ends at a named defense rather than a shrug.
3. **Reproducible artifacts** where applicable: PoCs, minimized inputs, SMT
   queries, test harnesses, or regression tests.
4. **Honest scope** — what was reviewed, what was not, and the residual risk.

Deliverables are private by default (Markdown or PDF report). Public write-ups
are possible by agreement and are released under CC BY 4.0.

## Engagement shapes

- **Fixed-scope review** — one repository, release, or subsystem; typically one
  to three weeks depending on surface.
- **Post-audit delta / fix-completeness review** — a release-to-release diff
  against an existing audit report.
- **Time-boxed retainer** — a set number of review days per month for an
  ongoing protocol.
- **Under-constraint sweep** — mechanized AIR sweep with `zkuc` plus manual
  triage of any SAT candidates.
- **Contest preparation / second review** — an independent pass before a public
  audit or mainnet launch.

Scope, timeline, and fee are agreed in writing before work starts. KYC is
available for paid engagements.

## Start an engagement

Open an [audit inquiry](https://github.com/soundsweep/audits/issues/new?template=audit-inquiry.yml)
with the project, repository and commit, the surface you want reviewed, and
your target timeline. If the issue tracker is not appropriate for your project,
open a minimal issue and ask for a private channel.
