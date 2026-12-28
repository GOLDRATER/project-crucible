# Project Crucible (`v0.1.0`)

**Standalone MIT-Licensed Four-Domain Adversarial Falsification Engine, O(1) Causal Time-Wheel Ville Sketch, and Zero-Trust Tile 5.2 (`PIN-06`) OCI v1.1 + Iroh `BLAKE3` Epistemic Capsule Federation Node.**

Project Crucible independently proves, fuzzes, mutates, benchmarks, and falsifies mathematical conjectures, Python algorithms, distributed system architectures, and evaluation metrics with **zero** runtime coupling to external cognitive engines, **zero** inbound network ports, and **`$0.00/hr`** idle cloud spend.

---

## Architecture Overview

- **6-Stage `DiscoveryEnvelope` & `ScarLedger` (`src/crucible/protocol.py`):**
  Every artifact enters at `TaintLevel = 3` (`STAGE_0` ingress quarantine -> `STAGE_1` structural hygiene -> `STAGE_2` adversarial falsification -> `STAGE_3` deductive/Pareto proof -> `STAGE_4` `100%` single-point AST mutant kill -> `STAGE_5` OCI v1.1 seal or SHA-256 hash-chained `scars/scar_ledger.jsonl` entry).
- **Four Adversarial Oracles (`src/crucible/oracles/`):**
  - `MATH-CRUCIBLE` (`math_oracle.py`): Hermetic AST whitelist, `z3-solver` (`QF_NIA`/`QF_NRA`) negation prover with deterministic probe fallback, symmetric zero-marker-filtered AST MDL bit meter, `{c-1, c, c+1}` comparison-literal boundary injector, single-point AST mutant kill, and exact Newton failure-residual extractor.
  - `CODE-CRUCIBLE` (`code_oracle.py`): `hypothesis` randomized property equivalence fuzzer vs. reference baseline `C_A`, single-point AST mutation kill, OLS log-log Big-O scaling exponent fitter over `N in (64, 256, 1024, 4096)`, and `tracemalloc` zero-retained-container-growth Pareto gate.
  - `ARCH-CRUCIBLE` (`arch_oracle.py`): `z3-solver` + pure-Python parity directed `ArchNode`/`ArchEdge` topology verifier enforcing Biba taint monotonicity, Kleppmann fencing + CAS idempotency, offline SPOF fallback coverage, `0` inbound NAT ports, and `$0.00/hr` idle / capped burst FinOps invariants.
  - `META-CRUCIBLE` (`meta_oracle.py`): `META-01` fixed-point/LSB jitter metric degeneracy auditor, `META-02` minimum-cost causal tie-breaker optimizer `J(u*)`, and `META-03` typed operator-graph isomorphism matcher.
- **Bounded-Memory Streaming Telemetry (`src/crucible/catalog/timewheel_ville_sketch.py`):**
  - `CausalTimeWheelLogSketch`: `64` power-of-two micro-epoch slots × `193` log-affine `array('q')` bins (`0 B` net retained heap growth across `10,000` frames), two-frame future-watermark corroboration guard, `O(M + K)` multi-hour gap reset, and commutative monoid CRDT epoch merge.
  - `Order2TelescopingVilleGate`: Two-scalar supermartingale gate (`pi_k = 4 / (k(k+1)(k+2))`, ISO GUM Type-B floor `u_sys`, Huber clamp `c_hub = 3.5`).
- **Tile 5.2 (`PIN-06`) OCI v1.1 + Iroh `BLAKE3` Epistemic Capsules (`src/crucible/protocol.py`):**
  Byte-for-byte wire-compatible OCI v1.1 layouts (`oci-layout`, `index.json`, `blobs/sha256/<digest>`) with pure-Python `BLAKE3` (`b"" -> af1349b9...`) and detached HMAC-SHA256 envelopes across `CONJECTURE_PROOF`, `FISHER_TORTURE_CHALLENGE`, and `VOL2_COUNTEREXAMPLE_WITNESS`.
- **Zero-Port `stdio` MCP Server (`crucible-mcp`, `2025-11-25`) & `crucible` CLI:**
  Exposes 6 alphabetically sorted MCP tools (`crucible_audit_meta`, `crucible_pack_oci_capsule`, `crucible_run_envelope`, `crucible_verify_arch`, `crucible_verify_code`, `crucible_verify_math`) and 8 CLI subcommands (`audit-metric`, `verify-math`, `verify-code`, `verify-arch`, `find-isomorphism`, `pack-capsule`, `verify-capsule`, `self-test`).

---

## Quickstart

```bash
python3 -m venv .venv
.venv/bin/pip install -e .

# Run full fast verification suite (<= 5.0s)
.venv/bin/pytest -v

# Run CLI self-test and zero-port stdio MCP smoke gate
.venv/bin/crucible self-test --json
.venv/bin/crucible-mcp --smoke
```

## Documentation & Receipts

- Constitution: [`GEMINI.md`](GEMINI.md)
- Charter: [`docs/CHARTER_CRUCIBLE_V1.md`](docs/CHARTER_CRUCIBLE_V1.md)
- Maiden Tile 5.2 (`PIN-06`) Handshake Receipt: [`docs/TILE52_MAIDEN_HANDSHAKE_RECEIPT.json`](docs/TILE52_MAIDEN_HANDSHAKE_RECEIPT.json)
- Append-Only Scar Ledger: [`scars/scar_ledger.jsonl`](scars/scar_ledger.jsonl)

## License

Released under the [MIT License](LICENSE).
