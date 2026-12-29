# Project Crucible (`v0.2.1`)

**Standalone MIT-Licensed Five-Domain Adversarial Falsification Engine (incl. Polyglot `WIZ-IR` Z3 `QF_BV` Oracle), O(1) Causal Time-Wheel Ville Sketch, Clean-Room A2A Agent Card, Atheris/Hypothesis Fuzz Harness, and Zero-Trust `PIN-06B` OCI v1.1 + Iroh `BLAKE3` Epistemic Capsule Federation Node.**

Project Crucible independently proves, fuzzes, mutates, benchmarks, and falsifies mathematical conjectures, Python algorithms, distributed system architectures, evaluation metrics, and fixed-point/reversible IR kernels with **zero** runtime coupling to external cognitive engines, **zero** inbound network ports, and **`$0.00/hr`** idle cloud spend.

---

## Architecture Overview

- **6-Stage `DiscoveryEnvelope` & `ScarLedger` (`src/crucible/protocol.py`):**
  Every artifact enters at `TaintLevel = 3` (`STAGE_0` ingress quarantine -> `STAGE_1` structural hygiene with `MAX_AST_NODES = 128` -> `STAGE_2` adversarial falsification -> `STAGE_3` deductive/Pareto proof -> `STAGE_4` `100%` single-point AST mutant kill -> `STAGE_5` OCI v1.1 seal or SHA-256 hash-chained `scars/scar_ledger.jsonl` entry).
- **Five Adversarial Oracles (`src/crucible/oracles/`):**
  - `MATH-CRUCIBLE` (`math_oracle.py`): Hermetic AST whitelist (`MAX_AST_NODES = 128`), `z3-solver` (`QF_NIA`/`QF_NRA`) negation prover with deterministic probe fallback, symmetric zero-marker-filtered AST MDL bit meter, `{c-1, c, c+1}` boundary injector, single-point AST mutant kill, and exact Newton failure-residual extractor.
  - `CODE-CRUCIBLE` (`code_oracle.py`): `hypothesis` randomized equivalence fuzzer vs. baseline `C_A`, single-point AST mutation kill, OLS log-log Big-O scaling fitter over `N in (64, 256, 1024, 4096)`, and `tracemalloc` zero-retained-container-growth Pareto gate.
  - `ARCH-CRUCIBLE` (`arch_oracle.py`): `z3-solver` + pure-Python parity directed `ArchNode`/`ArchEdge` topology verifier enforcing Biba taint monotonicity, Kleppmann fencing + CAS idempotency, offline SPOF fallback, `0` inbound NAT ports, and `$0.00/hr` idle / capped burst FinOps.
  - `META-CRUCIBLE` (`meta_oracle.py`): `META-01` fixed-point/LSB jitter metric degeneracy auditor, `META-02` minimum-cost causal tie-breaker optimizer `J(u*)`, and `META-03` typed operator-graph isomorphism matcher.
  - `WIZARD-CRUCIBLE` (`polyglot_wizard_oracle.py`): `z3-solver` `QF_BV` (`BitVec(32)`/`BitVec(64)`) + pure-Python parity oracle proving 64-bit `Q16.16` `RNE` odd-symmetry (`0-LSB` AC drift vs. naive C99 `>> 16` negative DC drift and `int32_t` overflow), `4x16` `SWAR` carry-masking (`0x7FFF7FFF7FFF7FFF`) vs. `0x8000` lane bleed, Bennett-lifted reversible symplectic step invertibility (`0 B` state history & heap growth), and `10/10` single-point mutant kill.
- **Bounded-Memory Streaming Telemetry (`src/crucible/catalog/timewheel_ville_sketch.py`):**
  `CausalTimeWheelLogSketch` (`64 x 193` log-affine `array('q')` bins, `0 B` net retained heap growth across `10,000` frames, two-frame future-watermark guard, `O(M + K)` gap reset, CRDT merge) and `Order2TelescopingVilleGate` (`pi_k = 4 / (k(k+1)(k+2))`, ISO GUM Type-B floor `u_sys`, Huber clamp `c_hub = 3.5`).
- **Clean-Room A2A Agent Card (`src/crucible/a2a_card.py`) & Atheris/Hypothesis Fuzz Harness (`src/crucible/fuzz_atheris.py`):**
  Emits `/.well-known/agent-card.json` with zero local paths, buckets, emails, or PII; quarantines peer cards at `TaintLevel = 3`; runs `>= 256` adversarial byte/AST fuzz inputs blocking `../` tar traversal, symlinks, `NaN`/`Inf`, digest/HMAC tampering, `> 128`-node AST bombs, and `scrubber.py` violations.
- **GitHub Actions CI & Google OSV-Scanner (`.github/workflows/crucible_ci.yml`):**
  Runs `scrubber.py` hygiene, `pytest -q`, `crucible-mcp --smoke`, `crucible fuzz-smoke`, `crucible a2a-card --action audit-traps`, and `osv-scanner` on every push and pull request.
- **Zero-Port `stdio` MCP Server (`crucible-mcp`, `2025-11-25`) & `crucible` CLI:**
  Exposes 7 alphabetically sorted MCP tools (`crucible_audit_meta`, `crucible_pack_oci_capsule`, `crucible_run_envelope`, `crucible_verify_arch`, `crucible_verify_code`, `crucible_verify_math`, `crucible_verify_polyglot_ir`) and 11 CLI subcommands.

---

## Quickstart

```bash
python3 -m venv .venv
.venv/bin/pip install -e .

# Optional coverage-guided libFuzzer support
.venv/bin/pip install -e ".[fuzz]"

# Run full fast verification suite (<= 5.0s)
.venv/bin/pytest -v

# Run CLI self-test, polyglot QF_BV oracle, A2A traps, fuzz smoke & stdio MCP smoke gate
.venv/bin/crucible self-test --json
.venv/bin/crucible verify-polyglot --json
.venv/bin/crucible a2a-card --action audit-traps --json
.venv/bin/crucible fuzz-smoke --json
.venv/bin/crucible-mcp --smoke
```

## Documentation & Receipts

- Constitution: [`GEMINI.md`](GEMINI.md)
- Charter: [`docs/CHARTER_CRUCIBLE_V1.md`](docs/CHARTER_CRUCIBLE_V1.md)
- Maiden Tile 5.2 (`PIN-06`) Handshake Receipt: [`docs/TILE52_MAIDEN_HANDSHAKE_RECEIPT.json`](docs/TILE52_MAIDEN_HANDSHAKE_RECEIPT.json)
- `PIN-06B` `WIZ-IR` & A2A Handshake Receipt: [`docs/PIN06B_WIZARD_A2A_HANDSHAKE_RECEIPT.json`](docs/PIN06B_WIZARD_A2A_HANDSHAKE_RECEIPT.json)
- Append-Only Scar Ledger: [`scars/scar_ledger.jsonl`](scars/scar_ledger.jsonl)

## License

Released under the [MIT License](LICENSE).
