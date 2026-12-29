# Project Crucible v0.2.0 — Sovereign Falsification Constitution (`project-crucible`)

Project Crucible is a standalone, MIT-licensed Five-Domain Adversarial Falsification Engine,
bounded-memory streaming telemetry kernel, clean-room A2A discovery node, Atheris/Hypothesis
fuzz harness, and Zero-Trust `PIN-06B` Epistemic Capsule Federation Node
(`project-crucible==0.2.0`). It operates independently with **zero** runtime imports of
sibling cognitive or cloud control-plane packages, zero inbound network ports, and `$0.00/hr`
idle cloud spend.

- **Server Identity:** `serverInfo.name = "Crucible"`, `version = "0.2.0"`
- **MCP Transport:** Zero-port JSON-RPC 2.0 (`2025-11-25`) over `stdio` (`crucible-mcp`)
- **CLI Entrypoint:** `crucible` (`audit-metric`, `verify-math`, `verify-code`, `verify-arch`, `find-isomorphism`, `pack-capsule`, `verify-capsule`, `verify-polyglot`, `a2a-card`, `fuzz-smoke`, `self-test`)
- **Wire Protocol:** Content-Addressed OCI v1.1 (`oci-layout`, `index.json`, `blobs/sha256/*`) + spec-exact pure-Python Iroh `BLAKE3` (`b"" -> af1349b9...`) + detached HMAC-SHA256 envelopes + A2A `/.well-known/agent-card.json`

---

## 1. Six-Stage `DiscoveryEnvelope` & Biba Taint Discipline

Every external claim, peer capsule, code candidate, topology graph, or WIZ-IR bundle enters
strictly at `TaintLevel = 3` (`UNTRUSTED_INGRESS`) and progresses deterministically through:

1. **`STAGE_0` — Ingress Quarantine:** Strict JSON (`allow_nan=False`), `scrubber.py` hygiene, and `BLAKE3` + `SHA-256` sealing under `sensory.raw.peer_capsule.*`.
2. **`STAGE_1` — Structural Hygiene:** Hermetic AST whitelist (`MAX_AST_NODES = 128`), symmetric MDL complexity metering, metric check, or topology/WIZ-IR validation.
3. **`STAGE_2` — Adversarial Falsification:** Boundary probing (`{c-1, c, c+1}`), `hypothesis` fuzzing vs. `C_A`, 5-trap architecture sabotage, or RNE/SWAR/Euler drift traps.
4. **`STAGE_3` — Deductive or Pareto Proof:** `z3-solver` (`QF_NIA`/`QF_NRA`/`QF_BV`) negation unsatisfiability proof with Python parity fallback, or OLS Big-O + `tracemalloc` zero-growth gate.
5. **`STAGE_4` — Single-Point AST Mutation Survival:** Mutate candidates/kernels at single AST nodes and require `100%` mutant kill before promotion.
6. **`STAGE_5` — Seal or Scar:** Promote verified deductive claims to `TaintLevel = 0` (`CONJECTURE_PROOF`) or empirical/witness artifacts to `TaintLevel = 1`, or append refutations to `scars/scar_ledger.jsonl`.

---

## 2. Five Adversarial Oracles

| Oracle | Module | Core Verification Guarantees |
| :--- | :--- | :--- |
| **`MATH-CRUCIBLE`** | `src/crucible/oracles/math_oracle.py` | Hermetic AST parser (`MAX_AST_NODES = 128`), `z3-solver` (`QF_NIA`/`QF_NRA`) `UNSAT` prover, symmetric zero-marker-filtered MDL bits, `{c-1, c, c+1}` boundary probes, `100%` AST mutant kill, exact Newton residual |
| **`CODE-CRUCIBLE`** | `src/crucible/oracles/code_oracle.py` | Hermetic function compiler, `hypothesis` equivalence fuzzer vs. `C_A`, single-point AST mutation kill, OLS log-log Big-O scaling over `N in (64, 256, 1024, 4096)`, `tracemalloc` zero-retained-growth gate |
| **`ARCH-CRUCIBLE`** | `src/crucible/oracles/arch_oracle.py` | Z3 SMT + pure-Python parity directed `ArchNode`/`ArchEdge` verifier enforcing Biba taint monotonicity, Kleppmann fencing + CAS idempotency, offline SPOF fallback, `0` NAT ports, `$0.00/hr` idle FinOps |
| **`META-CRUCIBLE`** | `src/crucible/oracles/meta_oracle.py` | `META-01` fixed-point/LSB jitter degeneracy auditor, `META-02` causal tie-breaker optimizer `J(u*)` (`lookahead_ns == 0`), `META-03` typed operator-graph isomorphism matcher |
| **`WIZARD-CRUCIBLE`** | `src/crucible/oracles/polyglot_wizard_oracle.py` | Z3 `QF_BV` (`BitVec(32)`/`BitVec(64)`) + Python parity: 64-bit `Q16.16` `RNE` odd-symmetry (refuting naive `>> 16` DC drift & `int32_t` overflow), `4x16` `SWAR` carry-masking (`0x7FFF...`) vs `0x8000` bleed, Bennett symplectic invertibility (`0 B` history), `10/10` mutant kill |

---

## 3. Bounded-Memory Streaming Kernel (`src/crucible/catalog/timewheel_ville_sketch.py`)

- **`CausalTimeWheelLogSketch`:** Fixed `64` power-of-two micro-epoch slots × `193` log-affine `array('q')` bins (`__slots__`, `0 B` net retained heap growth across `10,000` frames), two-frame future-watermark corroboration guard, `O(M + K)` gap reset, and commutative CRDT merge.
- **`Order2TelescopingVilleGate`:** Two-scalar supermartingale wake gate (`pi_k = 4 / (k(k+1)(k+2))`, ISO GUM Type-B systematic floor `u_sys > 0`, Huber clamp `c_hub = 3.5`).

---

## 4. `PIN-06B` Epistemic Capsules, Clean-Room A2A Card & Fuzz Harness

- **OCI v1.1 + Iroh `BLAKE3` (`src/crucible/protocol.py`):** Hardened tarball extraction blocking `../`, absolute paths, symlinks, NUL bytes, and oversized members; strict `allow_nan=False` verification across `CONJECTURE_PROOF`, `FISHER_TORTURE_CHALLENGE`, and `VOL2_COUNTEREXAMPLE_WITNESS`.
- **Clean-Room A2A Card (`src/crucible/a2a_card.py`):** Emits `/.well-known/agent-card.json` and quarantines peer cards at `TaintLevel = 3`, rejecting local paths, cloud bucket URIs, emails/PII/secrets, NAT ports, and taint-bypass flags (`4/4` traps).
- **Atheris/Hypothesis Harness (`src/crucible/fuzz_atheris.py`):** Coverage-guided `atheris` (when installed) + deterministic `hypothesis` byte/AST fuzzer (`>= 256` adversarial inputs) covering tar traversal, `NaN`/`Inf`, digest/HMAC tampering, `> 128`-node AST bombs, and `scrubber.py`.

---

## 5. Seven Sorted `crucible-mcp` Tools (Zero-Port `stdio`, `2025-11-25`)

1. `crucible_audit_meta` — `META-01` degeneracy, `META-02` causal tie-breaker, `META-03` isomorphism.
2. `crucible_pack_oci_capsule` — Pack & verify content-addressed OCI v1.1 + Iroh `BLAKE3` capsules.
3. `crucible_run_envelope` — Execute 6-stage `DiscoveryEnvelope` (`MATH`, `CODE`, `ARCH`, `META`, `WIZARD`).
4. `crucible_verify_arch` — Z3/Python parity topology verification and 5-trap sabotage audit.
5. `crucible_verify_code` — `hypothesis` equivalence, AST mutation kill, OLS Big-O, and `tracemalloc` gate.
6. `crucible_verify_math` — `z3-solver` (`QF_NIA`/`QF_NRA`) proof, boundary probes, MDL, mutant kill, Newton residual.
7. `crucible_verify_polyglot_ir` — `WIZARD-CRUCIBLE` Z3 `QF_BV` `RNE`, `4x16` `SWAR`, and Bennett symplectic oracle.

---

## 6. Hygiene, Zero-Coupling, CI & Verification Gates

- **Zero Coupling & Hygiene:** AST audit enforces `0` imports of external sibling or private control-plane packages across tracked files; `scrubber.py` enforces `allow_nan=False` and zero secrets/PII/private tokens.
- **GitHub Actions CI (`.github/workflows/crucible_ci.yml`):** Runs `scrubber.py` hygiene, `pytest -q`, `crucible-mcp --smoke`, `crucible fuzz-smoke`, `crucible a2a-card --action audit-traps`, and Google `osv-scanner` on pushes/PRs.

```bash
.venv/bin/pytest -v                              # Full suite passes in <= 5.0s, 0 failed
.venv/bin/crucible self-test --json              # 5-domain oracles + A2A + sketch + capsule self-test
.venv/bin/crucible verify-polyglot --json        # WIZARD-CRUCIBLE QF_BV oracle + 10/10 mutants
.venv/bin/crucible a2a-card --action audit-traps --json
.venv/bin/crucible fuzz-smoke --json             # >= 256 adversarial/hypothesis fuzz inputs
.venv/bin/crucible-mcp --smoke                   # Zero-port stdio MCP smoke check (7 sorted tools)
```

---

## 7. Source Layout

```text
project-crucible/
  .github/workflows/crucible_ci.yml                 # pytest, MCP smoke, fuzz-smoke, scrubber & OSV-Scanner CI
  LICENSE / README.md / GEMINI.md                   # MIT License, overview, constitution (100..160 lines)
  pyproject.toml                                    # project-crucible==0.2.0, optional [fuzz] atheris
  docs/CHARTER_CRUCIBLE_V1.md                       # Falsification charter & 6-stage envelope spec
  docs/TILE52_MAIDEN_HANDSHAKE_RECEIPT.json         # Sanitized v0.1.0 Maiden Tile 5.2 (PIN-06) receipt
  docs/PIN06B_WIZARD_A2A_HANDSHAKE_RECEIPT.json     # Sanitized v0.2.0 PIN-06B WIZ-IR & A2A receipt
  scars/scar_ledger.jsonl                           # Append-only SHA-256 hash-chained scar ledger
  src/crucible/
    scrubber.py / protocol.py                       # Strict JSON, hygiene firewall, BLAKE3, OCI v1.1, envelope
    a2a_card.py / fuzz_atheris.py                   # Clean-room A2A card & Atheris/Hypothesis fuzz harness
    oracles/{math,code,arch,meta,polyglot_wizard}_oracle.py
    catalog/timewheel_ville_sketch.py               # 64x193 TimeWheel + 2-scalar Order2TelescopingVilleGate
    cli.py / mcp_stdio.py                           # 11-command CLI & zero-port stdio MCP (7 sorted tools)
  tests/test_crucible_v010.py / test_crucible_v020.py
```

- **License:** MIT (`LICENSE`).
