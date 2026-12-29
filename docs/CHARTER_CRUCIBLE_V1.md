# Project Crucible Charter (`v0.2.1` — `PIN-06B` Sovereign Falsification Node)

## 1. Mission & Epistemic Stance

Project Crucible is an independent, falsification-first verification engine designed to test
mathematical identities, executable algorithms, distributed architectures, evaluation metrics,
and bit-exact polyglot IR kernels against adversarial failure modes before any artifact is
trusted or federated across peer nodes.

Core laws:
1. **Zero-Trust Ingress (`TaintLevel = 3`):** No peer claim, expression, code block, A2A card,
   or capsule is trusted on authority or self-reported taint level. Every inbound object enters
   quarantine (`sensory.raw.peer_capsule.*` / `sensory.raw.peer_a2a_card.*`) until locally proved
   or refuted.
2. **Deductive & Mutation Closure:** Deductive promotions (`TaintLevel = 3 -> 0`) require both
   universal `UNSAT` proof via `z3-solver` (`QF_NIA`/`QF_NRA`/`QF_BV`) and `100%` single-point
   AST mutant kill so vacuous or tautological claims are eliminated.
3. **Failure Preservation (`ScarLedger`):** Refuted conjectures and adversarial spoofs are never
   silently discarded; minimal counterexample witnesses and exact Newton failure residuals are
   recorded in the append-only SHA-256 hash-chained `scars/scar_ledger.jsonl`.
4. **Strict Zero-Coupling & Zero-Port Sovereignty:** Project Crucible carries zero runtime imports
   of external sibling repositories, opens zero inbound TCP/UDP/NAT ports, enforces `allow_nan=False`
   canonical JSON and `scrubber.py` hygiene everywhere, and operates at `$0.00/hr` idle cloud spend.

## 2. Six-Stage `DiscoveryEnvelope` (`STAGE_0` .. `STAGE_5`)

| Stage | Name | Gate Requirement | Failure Outcome |
| :--- | :--- | :--- | :--- |
| `STAGE_0` | Ingress Quarantine | `allow_nan=False`, `scrubber.py` clean, `BLAKE3` + `SHA-256` sealed | Reject at `TaintLevel = 3` |
| `STAGE_1` | Structural Hygiene | Hermetic AST (`<= 128` nodes) / topology / metric / WIZ-IR check | Reject + log structural scar |
| `STAGE_2` | Adversarial Falsification | `{c-1, c, c+1}` boundary probes / `hypothesis` fuzzing / sabotage & drift traps | Emit minimal witness + scar |
| `STAGE_3` | Deductive / Pareto Proof | Z3 `UNSAT` proof (`QF_NIA`/`QF_NRA`/`QF_BV`) or OLS Big-O + `tracemalloc` zero-growth | Reject + Newton/bitvec witness |
| `STAGE_4` | AST Mutation Survival | `100%` single-point AST mutant kill against domain probes | Reject weak/vacuous claim |
| `STAGE_5` | Seal or Scar | Emit OCI v1.1 + `BLAKE3` capsule (`T0`/`T1`) or append `ScarLedger` (`T3`) | Immutable receipt sealed |

## 3. Bounded-Memory Streaming Kernel (`CausalTimeWheelLogSketch` + `Order2TelescopingVilleGate`)

- **Fixed-Footprint Sketch:** `64` power-of-two micro-epoch slots × `193` log-affine `array('q')`
  bins inside a `__slots__`-locked container guaranteeing `0 B` net retained heap growth across
  `10,000+` frames.
- **Two-Frame Future-Watermark Guard & `O(M + K)` Gap Reset:** Single-frame future clock spikes
  are quarantined without overwriting active slots; two corroborated future frames advance the
  watermark with `O(64)` bulk ring reset even across multi-hour gaps.
- **Commutative Monoid CRDT Merge:** Epoch-aligned slot summation guarantees order-independent
  equivalence between distributed sketches merged in any order and single-node ingestion.
- **Two-Scalar Order-2 Telescoping Ville Gate:** Uses prior $\pi_k = \frac{4}{k(k+1)(k+2)}$
  (exact tail reserve $R_n = \frac{2}{n(n+1)}$ from the polynomial identity
  $n^2(n+3) - (n-1)(n+2)^2 = 4$), ISO GUM Type-B systematic floor $u_{\text{sys}} > 0$, and
  Huber clamp $c_{\text{hub}} = 3.5$.

## 4. `PIN-06B` Federated Handshake, `WIZ-IR` `QF_BV` & Clean-Room A2A Contract

Project Crucible emits and verifies OCI v1.1 (`imageLayoutVersion: "1.1.0"`) directory and
`.tar.gz` bundles with `org.dreamland.iroh.blake3` annotations and detached HMAC-SHA256 envelopes
across `CONJECTURE_PROOF`, `FISHER_TORTURE_CHALLENGE`, and `VOL2_COUNTEREXAMPLE_WITNESS`, plus
clean-room A2A `/.well-known/agent-card.json` discovery descriptors (zero local paths, buckets,
emails, or PII) and `WIZARD-CRUCIBLE` `QF_BV` proofs covering 64-bit `Q16.16` `RNE` odd-symmetry,
`4x16` `SWAR` carry-masking, and Bennett-lifted reversible symplectic step invertibility.
