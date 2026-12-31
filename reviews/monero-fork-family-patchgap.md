# The Monero fork family — a patch-gap and consensus-divergence sweep

**Target:** eight production CryptoNote/Monero-derived chains — Monero
`v0.18.5.5` (reference), Wownero, Salvium, Beldex, Zephyr, Scala, Haven, ArQmA —
plus the Ledger and Trezor Monero apps. Source at 2026-12-31.
**Focus:** does each chain carry the security fixes its upstream already
shipped, and where a child's design diverges from the parent, does that
divergence re-open a closed class of bug?
**Outcome:** no fund-theft or inflation bug; a verified map of which protection
each chain has and lacks, one reported consensus gap (Beldex), and two
hardware-wallet clean negatives reasoned from architecture rather than diff.

> A fix merged into a parent after a fork point is a *published* description of
> a bug that, in the child, is still live. The whole family can be mapped from
> one careful read of the reference — and the map is the artifact worth having,
> whether you run one of these chains, trust its proofs, or are deciding how far
> to.

---

## Why this shape of review

Forks inherit their parent's code and its bugs, but not its later fixes unless
someone ports them. So the cheapest high-signal question you can ask a fork is
not "is there a novel bug" but "which of the parent's *already-public* fixes is
missing here" — each gap comes with a ready-made description, a severity, and a
patch. The same logic generalizes past a literal fork: to a reimplementation
(Trezor) and a re-architecture (Ledger's APDU primitives), where the question
becomes whether the new shape still upholds the invariant the original fix
established.

This is the fix-completeness method applied across an ecosystem instead of
across one release.

## Method

1. **Reference set.** Enumerate the security-relevant fixes present in the
   current Monero release that postdate each fork's merge base: reserve-proof
   soundness (`#10470` amount↔commitment, `#11152` key-image torsion),
   transaction-parsing hardening (`#11371` trailing-data/EOF, `#11065`
   max-size-before-parse), alt-chain liveness (`#9400`/`#9395`), and the most
   recent consensus touch (`#11817`, alt-chain timestamp window).
2. **Validate the reference first.** Before trusting "upstream is fixed," read
   `#11817` in the release line by line: the alt-chain timestamp vector is now
   bounded to the check window and tops up from the main chain, so the alt-chain
   median matches the main-chain path. The baseline is sound, so a gap is a real
   gap and not reference error.
3. **Scoped presence test.** Test each fix by its *semantic* signature scoped to
   the function that carries it — the reserve-proof checks matched inside the
   `check_reserve_proof` body, not file-wide. This matters: several forks use
   the prime-order check (`isInMainSubgroup`) in output scanning and multisig
   but not in the reserve-proof path, so a file-wide grep reports a false
   "present." Every cell below was confirmed against the actual function.
4. **Architecture-aware pass for the hardware wallets.** Rather than diff Ledger
   against Trezor (their designs differ too much), isolate the invariant behind
   each of Ledger's own audit-remediation commits and ask whether the other
   implementation even exposes that surface, then confirm the invariant holds.
5. **Consensus angle for Beldex.** Beldex derives from Oxen/Loki. Map the
   published Session/Oxen attack paper (IACR ePrint 2026/773, Yu & Haines,
   EuroS&P 2026) to Oxen's remediation (`oxen-core` PR #1875, HF23) and test
   whether Beldex carries either half.

## Results

### Verified patch-gap matrix (1 = present, 0 = missing)

| Target | #10470 amount↔commitment | #11152 KI torsion | #11371 tx_extra/EOF | #11065 max-size | #9400 alt-chain |
|---|---|---|---|---|---|
| Monero v0.18.5.5 | 1 | 1 | 1 | 1 | 1 |
| Wownero | 1 | 1 | 1 | 1 | 1 |
| Salvium | 0 | 0 | 0 | 0 | 1 |
| Beldex | 0 | 0 | 0 | 0 | 0 |
| Zephyr | 0 | 0 | 0 | 0 | 0 |
| Scala | 0 | 0 | 0 | 0 | 0 |
| Haven *(dormant)* | 0 | 0 | 0 | 0 | 0 |
| ArQmA | 0 | 0 | 0 | 0 | 0 |

The two reserve-proof columns were confirmed inside each `check_reserve_proof`
body. In every missing case the amount is still taken straight from the decoded
ECDH value (`rct::h2d(ecdh_info.amount)`) rather than through `decodeRct`, which
is what binds the amount to the output commitment; and the key image is
deduplicated but never required to be in the prime-order subgroup. Impact is on
*attestation*: a reserve proof (proof-of-reserves, proof-of-funds) can overstate
a balance or present a spent output as unspent. It is not an on-chain value bug.

### Beldex — an unported consensus fix (reported)

Beldex carries neither half of Oxen PR #1875:

- the block-signing (Pulse/POS) quorum is still `7/11+1` on mainnet
  (`master_node_rules.h`), not the `16/24+1` (≥ 2/3) Oxen moved to;
- `master_node_info::can_transition_to_state` (`master_node_list.cpp`) has no
  decommission-credit guard, so the chain does not reject a deregistration of a
  node that should merely be decommissioned.

These are exactly the pair Oxen shipped to blunt the paper's attack: an operator
with ~25% of stake waits for a favourable quorum, steers the testing quorum, and
*deregisters* honest nodes (rather than the recoverable decommission),
compounding their share over time. Separately, Beldex bundles libzmq 4.3.4
without the heartbeat-abort patch (upstream PR #4959, pulled into Oxen v11.7.4)
and runs a heartbeat-enabled public listener, so a peer that outpaces the reader
can abort the process. Reported privately via GitHub security advisory.

### Hardware wallets — clean, by architecture

**Ledger `app-monero`.** The recent history *is* an audit remediation (commits
tagged `V-xxx/CWE-xxx`). The torsion fix `V-005/CWE-682` is instructive: it
replaces an `[8]P == identity` test with a full prime-order (`×ℓ`) check before
multiplying an attacker-supplied point by a secret. The guarded surface is the
raw `INS_SECRET_SCAL_MUL_KEY` primitive, which returns `sec·pub` for a
host-chosen point and a handle-decrypted secret — under the old check a
mixed-order point leaks the secret modulo the torsion order. All such commits
are the vendor's own findings, already fixed.

**Trezor.** No matching surface. It exposes no raw secret×point primitive — the
whole signing protocol runs on-device — and its key-image path multiplies a
secret only by `hash_to_point` outputs, which are cofactor-cleared and
prime-order by construction, with incoming points validated (`ge25519_check`).
The invariant Ledger had to retrofit holds in Trezor by construction. The two
architectures do not admit a direct diff; reasoning from the invariant does.

## What this shows

The dependable output of a patch-gap sweep is not a trophy but a *map*:
function-level-verified, each gap tied to a public upstream fix and a concrete
impact, produced deterministically from one reference read and extended across a
whole family. Here it also stretched from mechanical diff (the matrix) to
design-level reasoning (paper → upstream remediation → unported child for
Beldex; invariant-preservation for the two wallets). That span — the same
question asked at the level of a grep, a consensus rule, and a curve subgroup —
is the point.

**Disclosures.** Beldex reported via GitHub security advisory. Salvium, Zephyr,
Scala, Haven and ArQmA: a report prepared for each project's own channel. No
fork runs a bug bounty, so these are contributions.

*Read-only source review; references pinned to each project's default branch at
2026-12-31 (line numbers drift — spot-check against your own checkout). No code
was executed against any live network and no exploit was constructed.*
