# zkSync Airbender — zkVM Soundness Review

**Target:** zkSync Airbender (zkOS) — a STARK/FRI RISC-V zero-knowledge virtual machine
**Focus:** proof-system *soundness* — can a prover convince the verifier of a false execution?
**Scope reviewed:** constraint system, opcode/lookup tables, delegation subsystem, memory consistency (per-circuit and cross-circuit), Fiat–Shamir transcript, FRI/grinding parameters, the STARK→SNARK wrapper binding, and the hash circuits.
**Outcome:** no exploitable soundness break found. This writeup documents the threat model, the nine systemic attack classes I drove to a conclusion, and — for each — the exact constraint or check that defends it, cited to source.

---

## Why publish a negative result

A soundness bug in a zkVM is a mint: forge one proof and the verifier accepts an execution that never happened. Because the payoff is total, the interesting question for a reviewer is not "is there a bug I can see," but "have I actually closed each *class* of forge, and can I name the mechanism that closes it." A review that ends in "clean" is only worth anything if every thread terminates at a specific line of code rather than at a shrug.

That is what this document is: nine concrete forge hypotheses against the core soundness surface, each pushed until it either broke or ran into a named defense. None broke. What follows is the map of where the defenses live, which is the useful artifact whether you are extending the system, re-auditing it, or deciding how much to trust it.

The field is Mersenne-31 (`p = 2³¹ − 1`) with a degree-4 extension (`≈124-bit`) for challenges; values are carried as 16-bit limbs (`value = low + 2¹⁶·high`). All line references are pinned to the commit I reviewed; spot-check them against your own checkout before relying on them, since line numbers drift.

---

## Threat model

I assume a malicious prover with full control of the witness and all prover-chosen randomness, who wins by producing a proof that verifies for a statement that is false under the intended semantics — a wrong final state, a minted balance, a skipped range check, a forged jump. I do *not* treat prover-side liveness, performance, or griefing as in scope; the question is strictly whether a false statement can be made to verify.

Within that model the soundness surface decomposes into: (1) per-opcode constraints, (2) the delegation subsystem that handles precompiles and host calls, (3) memory consistency, (4) the proof system itself (Fiat–Shamir + FRI), and (5) the recursion/wrapper that compresses the STARK to an on-chain SNARK. I took each in turn.

---

## 1 — Non-canonical program-counter / control-flow forge

**Hypothesis.** The program counter is advanced by a helper that writes the next PC with *no* range check (`cs/src/machine/utils.rs:131`, `bump_pc_no_range_checks_explicit`). The carry into the high limb only fires when `pc_low + 4` hits exactly `2¹⁶`, so the whole construction relies on an unstated invariant that `PC % 4 == 0`. If a jump could land the PC on a non-multiple-of-4, the limb arithmetic could be coerced into a state that misrepresents the control flow.

**What defends it.** The jump path cannot produce an unaligned target. The `JumpCleanupOffset` lookup table (`cs/src/tables/jump_opcode_related.rs:14-15`) computes `output = a & !0x3`, clearing *both* low bits of the jump target before it becomes the new PC. The `PC % 4 == 0` invariant the bump helper depends on is therefore an *output* of the jump machinery, not an assumption left to the prover. The forge dies at the table.

**Verdict:** clean. The missing range check is intentional and safe because its precondition is enforced upstream.

---

## 2 — Delegation phantom write

**Hypothesis.** Delegation requests (precompiles, host interaction) perform RAM accesses on behalf of the VM. If a delegation RAM write could be made to take effect while the request itself was not actually executed, a prover could inject a memory state out of thin air.

**What defends it.** Every delegation RAM access enters the memory argument with `multiplicity = execute` (`cs/src/cs/cs_reference.rs:172`, `process_delegation_request`, and the layout compiler at `one_row_compiler/compile_layout.rs:162` and `:776`). When `execute = 0`, the access contributes to the permutation/memory argument multiplied by zero, regardless of the address or value the prover supplies. There is no "write that didn't happen": an unexecuted delegation contributes nothing to the memory argument.

**Verdict:** clean. The multiplicity gate makes phantom writes identically zero in the argument.

---

## 3 — Delegation set-balance capstone

**Hypothesis.** Chaining the above: even if a single phantom write is neutralized, could the *aggregate* delegation accounting across a circuit be unbalanced — more "processed" than "requested," or a grand-product term that doesn't close — to smuggle in an effect?

**What defends it.** The unified statement verifier enforces three things that together pin the delegation accounting (`full_statement_verifier/src/unified_circuit_statement.rs`):

- `Σ requests − Σ processed == ZERO` (`:204`) — requests and fulfillments are conserved.
- `grand_product_accumulator == ONE` (`:272`) — the memory/permutation argument closes exactly.
- The program itself is pinned: the first circuit's `setup_caps == unified_circuit_setup` (`:197`), so the code being proven is the code that was committed.

**Verdict:** clean. The aggregate identities leave no slack for an unbalanced delegation effect.

---

## 4 — U256 big-integer output binding

**Hypothesis.** The `bigint_with_control` delegation is a 256-bit ALU (add/sub/negate/eq/memcopy/mul over U256). If the output selection or the limb relations were under-constrained, a prover could claim an arithmetic result inconsistent with the inputs.

**What defends it** (`cs/src/delegation/bigint_with_control/mod.rs`):

- The operation selector is a genuine one-hot: `(Σ bits)(Σ bits − 1) = 0` forces exactly one control bit set.
- A single unified per-limb relation `A + B = C + 2¹⁶·carry` covers ADD / SUB / SUB_NEGATE / EQ / MEMCOPY with the operands routed per operation; multiplication uses the schoolbook limb product with carries.
- The reported output is `Σ flag · result[idx]` over the one-hot selector, so the output is bound to the selected operation's result and no other.

**Verdict:** clean. One-hot selection plus the unified limb relation bind the output to the inputs.

---

## 5 — Per-circuit RAM lazy-initialization

**Hypothesis.** Memory is lazily initialized and sorted by address for the consistency argument. If the lazy-init address bookkeeping could be desynchronized — e.g. a padding row that doesn't actually zero the init address — a prover might read an uninitialized cell as a chosen value.

**What defends it.** The verifier generator emits a range-checked sort and a disciplined padding path (`verifier_generator/src/inlining_generator/everywhere_except_last_two.rs` for the ordering, `everywhere_except_last.rs:2043` for padding). The address ordering is enforced by a range-checked auxiliary subtraction (strictly increasing), and the padding loop zeroes six values whose first two are `lazy_init_address_start` and `lazy_init_address_start + 1` — so the init address *is* zeroed on padding rows rather than left dangling.

**Verdict:** clean. The init address is driven to zero on padding, and the sort is range-checked.

---

## 6 — Cross-circuit memory boundary

**Hypothesis.** A long execution is split across many circuit instances. The place to attack is the *seam*: the memory state handed from one circuit to the next. If continuity at the boundary were loose, a prover could edit memory between circuits.

**What defends it.** The unified statement verifier enforces cross-circuit continuity (`full_statement_verifier/src/unified_circuit_statement.rs:157-193`): the boundary is either a strictly-increasing address sort that chains across the split, or explicit zero-padding, with no third option that would let an address region float. Combined with the first-circuit program pin (§3), the execution is one continuous, committed memory history.

**Verdict:** clean. The seam is a continuation of the same range-checked ordering, not a fresh unconstrained state.

---

## 7 — Fiat–Shamir transcript and FRI grinding

**Hypothesis.** Two classic proof-system forges: (a) a transcript ordering flaw letting the prover choose a challenge after seeing what it must answer, and (b) a grinding/proof-of-work check that can be trivially satisfied (e.g. a shift overflow making the threshold `0` or `MAX`).

**What defends it.**

- *Transcript ordering* (`circuit_defs/blake2_with_compression/verifier/src/lib.rs`): the flow is textbook Fiat–Shamir — commit witness → draw lookup challenge; commit stage-2 → draw quotient challenges; commit quotient → draw the DEEP point; commit openings → draw combination challenges; and per FRI layer, commit → draw fold. Crucially the **query indices are drawn last**, and `:486` requires that the answered queries equal the drawn indices. The prover cannot answer queries it hasn't been challenged on.
- *Grinding* (`transcript/src/lib.rs:220-270`): `pow_threshold(pow_bits) = u32::MAX.checked_shr(pow_bits).unwrap_or(0)` — the `checked_shr` explicitly handles the `pow_bits == 32` shift-overflow case (which naive `>>` would leave as the original value), and `assert!(state[0] <= pow_threshold(pow_bits))` enforces the work. It is called 7× per circuit verifier.

The parameters I reviewed (`lde_factor = 2`, `num_queries = 53`, `POW_BITS = 28`, `SECURITY_BITS = 100`) rely on the conjectured list-decoding-to-capacity soundness of FRI plus the enforced grinding — standard, documented, and not a defect.

**Verdict:** clean. Ordering is correct, query binding is enforced, and the grinding check is overflow-safe.

---

## 8 — STARK→SNARK wrapper binding

**Hypothesis.** The on-chain artifact is a SNARK that attests to a STARK. The dangerous gap is the *binding*: if the wrapper's in-circuit verifier didn't actually re-check what the STARK claimed — program, final state, memory closure — the wrapper could certify a STARK it never really verified.

**What defends it** (`zkos-wrapper/wrapper/src/circuits/risc_wrapper.rs`): the binding is done *in-circuit*, not merely in witness generation.

- `end_params_output = result_hasher(end_pc, setup_caps)` is recomputed and `Num::enforce_equal`'d against the binary commitment's `end_params` for all 8 words (`:646-660`) — the program and end state are pinned inside the SNARK.
- The auxiliary params → registers 18-25 are `enforce_equal`'d.
- The memory `grand_product == ONE` and `delegation_set == ZERO` identities are **re-verified in-circuit**, not trusted from the STARK.
- The Fiat–Shamir challenges are re-drawn in-circuit and `enforce_equal`'d against the ones used.

**Verdict:** clean. The wrapper re-derives and equality-checks the STARK's load-bearing claims rather than assuming them.

---

## 9 — Hash-circuit bit operations

**Hypothesis.** The blake2 compression used throughout is a dense mix of modular addition, XOR, and rotation. Bit-operation circuits are a classic home for under-constraints (an XOR that admits non-boolean inputs, a rotation that drops a range check).

**What defends it** (`cs/src/delegation/blake2_single_round/mod.rs:385`, `g_function`): modular addition is done over 8-bit chunks with boolean carries and the linear constraint `a + b + x + carry_in − carry_out − chunk·2⁸ == 0`; XOR is via dedicated lookup tables (Xor / Xor3 / Xor4 / Xor7 / Xor9); rotations are implemented by re-chunking range-checked bytes (the 16-bit rotate as a half-swap, the 12-bit as `5 + 7 + 4`). Every operand that feeds a bit operation is range-checked into bytes first.

**Verdict:** clean. The bit operations are backed by range-checked chunking and table lookups, with no path that admits a non-canonical operand.

---

## Systemic observations (not vulnerabilities)

- The codebase carries a large number of debug-print statements on the constraint-building paths. These are guarded by an execution flag (`if exec_flag...`) and are no-ops in production proving; they are a cleanliness matter, not a soundness one.
- The project's `CONTRIBUTING.md` explicitly pre-rejects stylistic-only changes and asks for an issue before any significant change, which is worth knowing before opening a PR against findings like the above.

---

## Conclusion

Across the nine systemic forge classes — control flow, delegation (×3), memory consistency (×2), the proof system, the wrapper, and the hash circuits — every attack I constructed terminated at a specific, nameable defense rather than at an exploitable gap. The review is a clean negative.

The value of the exercise is the map: for each way a zkVM of this shape can be unsound, this document names the line that closes it. That is the artifact I would want if I were extending Airbender, re-reviewing it after a change, or calibrating how much to trust a proof it produced.

*All references pinned to the reviewed commit. Methodology: read-only source review against an explicit soundness threat model, one forge hypothesis per class, each driven to a named terminating defense.*
