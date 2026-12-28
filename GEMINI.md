# Project Crucible v0.1.0 — Sovereign Falsification Constitution (`project-crucible`)

Project Crucible is a standalone, MIT-licensed Four-Domain Adversarial Falsification Engine,
bounded-memory streaming telemetry kernel, and Zero-Trust Tile 5.2 (`PIN-06`) Epistemic Capsule
Federation Node (`project-crucible==0.1.0`). It operates independently with **zero** runtime
imports of sibling cognitive or cloud control-plane packages, zero inbound network ports, and
`$0.00/hr` idle cloud spend.

- **Server Identity:** `serverInfo.name = "Crucible"`, `version = "0.1.0"`
- **MCP Transport:** Zero-port JSON-RPC 2.0 (`2025-11-25`) over `stdio` (`crucible-mcp`)
- **CLI Entrypoint:** `crucible` (`audit-metric`, `verify-math`, `verify-code`, `verify-arch`, `find-isomorphism`, `pack-capsule`, `verify-capsule`, `self-test`)
- **Wire Protocol:** Content-Addressed OCI v1.1 (`oci-layout`, `index.json`, `blobs/sha256/*`) + spec-exact pure-Python Iroh `BLAKE3` (`b"" -> af1349b9...`) + detached HMAC-SHA256 envelopes

---

## 1. Six-Stage `DiscoveryEnvelope` & Biba Taint Discipline

Every external claim, peer capsule, code candidate, or topology graph enters strictly at
`TaintLevel = 3` (`UNTRUSTED_INGRESS`) and progresses deterministically through six stages:

1. **`STAGE_0` — Ingress Quarantine:** Enforce strict JSON (`allow_nan=False`), `scrubber.py`
   hygiene, and content-addressed `BLAKE3` + `SHA-256` sealing under `sensory.raw.peer_capsule.*`.
2. **`STAGE_1` — Structural Hygiene:** Hermetic AST whitelist, zero-marker-filtered symmetric
   MDL complexity metering, metric non-degeneracy check, or directed topology validation.
3. **`STAGE_2` — Adversarial Falsification:** Comparison-literal boundary probing (`{c-1, c, c+1}`),
   `hypothesis` randomized equivalence fuzzing against baseline `C_A`, or 5-trap architecture sabotage.
4. **`STAGE_3` — Deductive or Pareto Proof:** `z3-solver` (`QF_NIA`/`QF_NRA`) negation unsatisfiability
   proof with deterministic fallback, or OLS log-log Big-O scaling + `tracemalloc` zero-growth gate.
5. **`STAGE_4` — Single-Point AST Mutation Survival:** Mutate candidate expressions/functions at
   single AST nodes and require `100%` mutant kill against valid domain probes before promotion.
6. **`STAGE_5` — Seal or Scar:** Promote verified deductive claims to `TaintLevel = 0` (`CONJECTURE_PROOF`)
   or empirical/counterexample artifacts to `TaintLevel = 1` (`VOL2_COUNTEREXAMPLE_WITNESS`,
   `FISHER_TORTURE_CHALLENGE`), or append any refutation to the SHA-256 hash-chained
   append-only `ScarLedger` (`scars/scar_ledger.jsonl`).

---

## 2. Four Adversarial Oracles

| Oracle | Module | Core Verification Guarantees |
| :--- | :--- | :--- |
| **`MATH-CRUCIBLE`** | `src/crucible/oracles/math_oracle.py` | Hermetic AST parser, `z3-solver` (`QF_NIA`/`QF_NRA`) `UNSAT` negation prover, symmetric zero-marker-filtered AST MDL bits, `{c-1, c, c+1}` boundary injector, `100%` AST mutant kill, exact Newton failure-residual extractor |
| **`CODE-CRUCIBLE`** | `src/crucible/oracles/code_oracle.py` | Hermetic function compiler, `hypothesis` randomized equivalence fuzzer vs. reference `C_A`, single-point candidate AST mutation kill, OLS log-log Big-O scaling over `N in (64, 256, 1024, 4096)`, `tracemalloc` zero-retained-container-growth Pareto gate |
| **`ARCH-CRUCIBLE`** | `src/crucible/oracles/arch_oracle.py` | Z3 SMT + pure-Python parity directed `ArchNode`/`ArchEdge` verifier enforcing Biba taint monotonicity (`T3 -> T0` requires deterministic oracle gate), Kleppmann fencing + CAS idempotency, offline SPOF fallback, `0` inbound NAT ports, `$0.00/hr` idle / capped burst FinOps |
| **`META-CRUCIBLE`** | `src/crucible/oracles/meta_oracle.py` | `META-01` fixed-point/LSB jitter degeneracy auditor, `META-02` minimum-cost causal tie-breaker optimizer `J(u*)` (`lookahead_ns == 0`), `META-03` typed operator-graph isomorphism matcher |

---

## 3. Bounded-Memory Streaming Kernel (`src/crucible/catalog/timewheel_ville_sketch.py`)

- **`CausalTimeWheelLogSketch`:** Fixed `64` power-of-two micro-epoch slots × `193` log-affine
  `array('q')` bins (`__slots__`, zero per-frame heap allocations -> `0 B` net retained heap growth
  across `10,000` frames under `tracemalloc`), two-frame future-watermark corroboration guard,
  `O(M + K)` multi-hour gap reset without linear slot stepping, and commutative monoid CRDT merge.
- **`Order2TelescopingVilleGate`:** Two-scalar supermartingale wake gate implementing order-2
  telescoping prior `pi_k = 4 / (k(k+1)(k+2))` (tail reserve `R_n = 2 / (n(n+1))`, waking fraction
  `gamma_n = 2 / (n+2)`), ISO GUM Type-B systematic floor `u_sys > 0`, and Huber clamp `c_hub = 3.5`.

---

## 4. Tile 5.2 (`PIN-06`) Zero-Trust Epistemic Capsule Wire Format

`src/crucible/protocol.py` implements OCI v1.1 artifact layouts (`oci-layout` `1.1.0`, `index.json`,
`blobs/sha256/<digest>`) with `org.dreamland.iroh.blake3` annotations and detached HMAC-SHA256
envelopes matching peer federation specs byte-for-byte across:

- `CONJECTURE_PROOF` (`application/vnd.dreamland.conjecture.proof.v1+json`) -> `TaintLevel = 3 -> 0`
- `FISHER_TORTURE_CHALLENGE` (`application/vnd.dreamland.fisher.challenge.v1+json`) -> `TaintLevel = 3 -> 1`
- `VOL2_COUNTEREXAMPLE_WITNESS` (`application/vnd.dreamland.vol2.counterexample.v1+json`) -> `TaintLevel = 3 -> 1`

Any inbound peer capsule claiming `claimed_taint_level == 0` that fails independent local Z3 proof
or `100%` AST mutant kill is quarantined at `TaintLevel = 3` and rejected with
`ZERO_TRUST_PEER_TAINT0_SPOOF_BLOCKED`.

---

## 5. Six Sorted `crucible-mcp` Tools (Zero-Port `stdio`, `2025-11-25`)

1. `crucible_audit_meta` — `META-01` metric degeneracy, `META-02` causal tie-breaker, `META-03` graph isomorphism.
2. `crucible_pack_oci_capsule` — Pack & verify content-addressed OCI v1.1 + Iroh `BLAKE3` capsules.
3. `crucible_run_envelope` — Execute the full 6-stage `DiscoveryEnvelope` (`STAGE_0`..`STAGE_5`) with optional `ScarLedger` logging.
4. `crucible_verify_arch` — Z3/Python parity directed topology verification and 5-trap sabotage audit.
5. `crucible_verify_code` — `hypothesis` equivalence fuzzing, AST mutation kill, OLS Big-O scaling, and `tracemalloc` gate.
6. `crucible_verify_math` — `z3-solver` (`QF_NIA`/`QF_NRA`) proof, boundary probing, symmetric MDL, mutant kill, and Newton residual.

---

## 6. Hygiene, Zero-Coupling & Verification Gates

- **Zero Coupling:** AST audit enforces `0` imports of external sibling cognitive or private control-plane packages across `src/` and `tests/`.
- **Strict JSON & Scrubber:** Every CLI output, MCP message, scar record, and OCI blob enforces `allow_nan=False` and `scrubber.py` checks (`0` secrets, webhooks, PII, or private-project tokens).
- **Local Verification:**

```bash
.venv/bin/pytest -v                         # Full suite passes in <= 5.0s, 0 failed
.venv/bin/crucible self-test --json         # 4-domain oracles + sketch + capsule self-test
.venv/bin/crucible-mcp --smoke              # Zero-port JSON-RPC 2.0 stdio smoke check (6 sorted tools)
```

---

## 7. Source Layout

```text
project-crucible/
  LICENSE / README.md / GEMINI.md            # MIT License, public overview, constitution (100..160 lines)
  pyproject.toml                             # project-crucible==0.1.0, crucible & crucible-mcp entrypoints
  docs/CHARTER_CRUCIBLE_V1.md                # Falsification charter and 6-stage envelope specification
  docs/TILE52_MAIDEN_HANDSHAKE_RECEIPT.json  # Sanitized Maiden Tile 5.2 (PIN-06) cross-repo handshake receipt
  scars/scar_ledger.jsonl                    # Append-only SHA-256 hash-chained failure scar ledger
  src/crucible/
    scrubber.py / protocol.py                # Strict JSON, PII/secret firewall, BLAKE3, OCI v1.1, DiscoveryEnvelope
    oracles/{math,code,arch,meta}_oracle.py  # Four-domain Z3/Hypothesis/AST/tracemalloc falsification oracles
    catalog/timewheel_ville_sketch.py        # 64x193 CausalTimeWheelLogSketch + 2-scalar Order2TelescopingVilleGate
    cli.py / mcp_stdio.py                    # 8-command CLI and zero-port stdio MCP 2025-11-25 server (6 tools)
  tests/test_crucible_v010.py                # Fast zero-coupling, zero-heap-growth, 4-oracle & MCP test suite
```

- **License:** MIT (`LICENSE`).
