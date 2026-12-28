"""Fast verification suite for Project Crucible v0.1.0 (target <= 5.0s)."""

from __future__ import annotations

import gc
import io
import json
import random
import subprocess
import sys
import tarfile
import time
import tracemalloc
from pathlib import Path

import pytest

from crucible import PROTOCOL_VERSION, SERVER_NAME, VERSION
from crucible.catalog.timewheel_ville_sketch import (
    CausalTimeWheelLogSketch,
    Order2TelescopingVilleGate,
    TimeWheelVilleMonitor,
    verify_order2_telescoping_invariants,
)
from crucible.cli import main as cli_main
from crucible.mcp_stdio import CRUCIBLE_TOOL_NAMES, handle_jsonrpc_message
from crucible.oracles.arch_oracle import ArchCrucibleOracle, ArchEdge, ArchNode, canonical_reference_topology
from crucible.oracles.code_oracle import CodeCrucibleOracle
from crucible.oracles.math_oracle import (
    MathCrucibleOracle,
    compute_symmetric_ast_mdl_bits,
    extract_newton_failure_residual,
)
from crucible.oracles.meta_oracle import MetaCrucibleOracle
from crucible.protocol import (
    CAPSULE_MEDIA_TYPES,
    CrucibleCapsuleBundler,
    CrucibleCapsuleVerifier,
    DiscoveryEnvelope,
    ScarLedger,
    iroh_blake3_256,
)
from crucible.scrubber import (
    ScrubberRejectionError,
    audit_repository_hygiene,
    scrub_payload,
    scrub_text,
    strict_json_dumps,
    strict_json_loads,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_zero_coupling_hygiene_and_gemini_line_budget() -> None:
    assert VERSION == "0.1.0"
    assert PROTOCOL_VERSION == "2025-11-25"
    assert SERVER_NAME == "Crucible"

    gemini_lines = len((REPO_ROOT / "GEMINI.md").read_text(encoding="utf-8").splitlines())
    assert 100 <= gemini_lines <= 160, f"GEMINI.md lines={gemini_lines} outside [100, 160]"

    hygiene = audit_repository_hygiene(REPO_ROOT)
    assert hygiene["forbidden_import_violations"] == [], hygiene["forbidden_import_violations"]
    assert hygiene["scrubber_violations"] == [], hygiene["scrubber_violations"]
    assert hygiene["ok"] is True


def test_scrubber_and_strict_json_reject_secrets_pii_and_nonfinite() -> None:
    with pytest.raises(ValueError):
        strict_json_dumps({"bad": float("nan")})
    with pytest.raises(ValueError):
        strict_json_dumps({"bad": float("inf")})
    with pytest.raises(ValueError):
        strict_json_loads('{"bad": NaN}')

    # Construct prohibited samples dynamically so this test file stays 100% scrubber-clean
    samples = [
        "gh" + "p_" + ("A" * 36),
        "https://dis" + "cord.com/api/webhooks/12345/abcdef",
        "alice@" + "private-corp.invalid",
        "project-" + "nfl" + "-gold-table",
        "entity-" + "gold" + "rater-ops",
        "123-" + "45-" + "6789",
    ]
    for s in samples:
        with pytest.raises(ScrubberRejectionError):
            scrub_text(s, "test")
    with pytest.raises(ScrubberRejectionError):
        scrub_payload({"nested": {"tok": "gh" + "p_" + ("B" * 36)}})


def test_timewheel_sketch_zero_heap_growth_10k_frames_and_gap_guards() -> None:
    monitor = TimeWheelVilleMonitor(slot_shift_bits=30, u_rand=1.0, u_sys=0.05, c_hub=3.5)
    base_ts = 1_000_000_000_000  # steady 2-word Python int width across warmup & steady loop
    step_ns = 1 << 26  # 16 frames per slot

    def _run_batch(start_idx: int, count: int) -> None:
        sketch_ingest = monitor.sketch.ingest
        gate_update = monitor.gate.update
        for i in range(start_idx, start_idx + count):
            ts = base_ts + i * step_ns
            val = 0.02 * ((i & 7) - 3)
            if sketch_ingest(ts, val):
                gate_update(val, 1)

    tracemalloc.start()
    try:
        _run_batch(0, 300)  # warm up ring slots and exit CPython [-5, 256] small-int cache
        gc.collect()
        snap_before = tracemalloc.take_snapshot()
        _run_batch(300, 10_000)
        gc.collect()
        snap_after = tracemalloc.take_snapshot()
    finally:
        tracemalloc.stop()

    sketch_diffs = [
        d for d in snap_after.compare_to(snap_before, "filename") if "timewheel_ville_sketch" in str(d.traceback)
    ]
    net_retained = sum(d.size_diff for d in sketch_diffs)
    net_objects = sum(d.count_diff for d in sketch_diffs)
    assert net_retained == 0, f"Expected 0 B net retained heap growth over 10,000 frames, got {net_retained} B"
    assert net_objects == 0, f"Expected 0 net retained objects over 10,000 frames, got {net_objects}"
    assert monitor.sketch.active_total_count() > 0

    # Two-frame future-watermark corroboration guard + O(M+K) multi-hour gap reset
    sk = CausalTimeWheelLogSketch(slot_shift_bits=30, max_uncorroborated_epoch_jump=2)
    for ep in range(100, 105):
        assert sk.ingest(ep << 30, 0.5) is True
    assert sk.state_summary()["watermark_epoch"] == 104

    # Single future spike (100,000 epochs ahead ~ 29 hours) is quarantined without clobbering active ring
    assert sk.ingest(100_104 << 30, 1.2) is False
    assert sk.state_summary()["watermark_epoch"] == 104
    assert sk.state_summary()["quarantined_future_count"] == 1
    assert sk.active_total_count() == 5

    # Second corroborating future frame triggers O(M+K) instant gap reset (< 2 ms)
    t0 = time.perf_counter()
    assert sk.ingest(100_105 << 30, 1.4) is True
    gap_ms = (time.perf_counter() - t0) * 1000.0
    assert gap_ms < 50.0
    assert sk.state_summary()["watermark_epoch"] == 100_105
    assert sk.state_summary()["gap_resets_count"] == 1
    assert sk.active_total_count() == 2

    # Non-finite and negative timestamps quarantined cleanly
    assert sk.ingest(-1, 0.5) is False
    assert sk.ingest(100_105 << 30, float("nan")) is False
    assert sk.state_summary()["quarantined_nonfinite_count"] == 2


def test_timewheel_out_of_order_permutation_and_crdt_merge_parity() -> None:
    rng = random.Random(202601)
    # 50 epochs within a single 64-slot causal window, 6 frames per epoch
    stream = [((200 + (i // 6)) << 30) + (i % 6) * 1000 for i in range(300)]
    values = [rng.uniform(-4.0, 4.0) for _ in range(300)]
    frames = list(zip(stream, values))

    # Reference sequential ingestion
    ref = CausalTimeWheelLogSketch(slot_shift_bits=30)
    for ts, v in frames:
        assert ref.ingest(ts, v) is True

    # Out-of-order permutation within <= 2-epoch local jitter
    permuted = list(frames)
    for block_start in range(0, len(permuted), 12):
        chunk = permuted[block_start : block_start + 12]
        rng.shuffle(chunk)
        permuted[block_start : block_start + 12] = chunk
    ooo = CausalTimeWheelLogSketch(slot_shift_bits=30)
    for ts, v in permuted:
        assert ooo.ingest(ts, v) is True
    assert ooo.active_bin_histogram() == ref.active_bin_histogram()
    assert ooo.active_total_count() == ref.active_total_count()

    # Commutative monoid CRDT merge: merge(A, B) == merge(B, A) == ref
    part_a = frames[0::2]
    part_b = frames[1::2]
    sk_a1, sk_b1 = CausalTimeWheelLogSketch(slot_shift_bits=30), CausalTimeWheelLogSketch(slot_shift_bits=30)
    sk_a2, sk_b2 = CausalTimeWheelLogSketch(slot_shift_bits=30), CausalTimeWheelLogSketch(slot_shift_bits=30)
    for ts, v in part_a:
        sk_a1.ingest(ts, v)
        sk_a2.ingest(ts, v)
    for ts, v in part_b:
        sk_b1.ingest(ts, v)
        sk_b2.ingest(ts, v)
    sk_a1.merge_from(sk_b1)
    sk_b2.merge_from(sk_a2)
    assert sk_a1.active_bin_histogram() == ref.active_bin_histogram()
    assert sk_b2.active_bin_histogram() == ref.active_bin_histogram()
    assert sk_a1.active_total_count() == sk_b2.active_total_count() == ref.active_total_count()


def test_order2_telescoping_ville_gate_invariants_huber_and_gum_floor() -> None:
    inv = verify_order2_telescoping_invariants(512)
    assert inv["ok"] is True
    assert inv["conservation_err"] < 1e-12

    # Single massive 100-sigma EMI glitch clipped by Huber c_hub=3.5 does not false-trigger
    g_glitch = Order2TelescopingVilleGate(u_rand=1.0, u_sys=0.05, c_hub=3.5, alpha=0.01)
    for _ in range(30):
        g_glitch.update(0.0)
    g_glitch.update(100.0)
    for _ in range(30):
        g_glitch.update(0.0)
    assert g_glitch.state_summary()["triggered"] is False

    # Sub-floor bias (< u_sys) even at huge n_eff does not false-trigger thanks to ISO GUM Type-B floor
    g_floor = Order2TelescopingVilleGate(u_rand=1.0, u_sys=0.10, c_hub=3.5, alpha=0.01)
    for _ in range(400):
        g_floor.update(0.02, n_eff=10_000)
    assert g_floor.state_summary()["triggered"] is False

    # Genuine sustained 3.5-sigma anomaly triggers cleanly
    g_shift = Order2TelescopingVilleGate(u_rand=1.0, u_sys=0.05, c_hub=3.5, alpha=0.01)
    for _ in range(15):
        g_shift.update(0.0)
    for _ in range(25):
        g_shift.update(4.0)
    assert g_shift.state_summary()["triggered"] is True


def test_math_crucible_z3_proof_mdl_boundary_mutants_and_newton_residual() -> None:
    oracle = MathCrucibleOracle()

    # 1. Valid Order-2 Ville reserve algebraic identity
    r_ok = oracle.verify_conjecture(
        lhs_expr="(n * n * (n + 3)) - ((n - 1) * ((n + 2) ** 2))",
        rhs_expr="4",
        precondition_expr="n >= 1",
        domain="INT",
    )
    assert r_ok["ok"] is True
    assert r_ok["proved"] is True
    assert r_ok["proof_backend"] == "z3_qf_nia"
    assert r_ok["mutant_kill_ratio"] == 1.0

    # 2. Symmetric zero-marker-filtered AST MDL invariance
    m1 = compute_symmetric_ast_mdl_bits("(x + 0) * 1 + y", "x + (y - 0)")
    m2 = compute_symmetric_ast_mdl_bits("x + (y - 0)", "(x + 0) * 1 + y")
    assert m1["symmetric_mdl_bits"] == m2["symmetric_mdl_bits"]
    assert m1["zero_marker_bloat_nodes_stripped"] >= 3

    # 3. Boundary counterexample + exact Newton failure residual
    r_bad = oracle.verify_conjecture(
        lhs_expr="(n + 1) ** 3 - n ** 3",
        rhs_expr="3 * n * (n + 1)",
        precondition_expr="n >= 0",
        domain="INT",
    )
    assert r_bad["ok"] is False
    assert r_bad["boundary_falsified"] is True
    assert r_bad["counterexample_witness"] == {"n": 0}
    assert r_bad["newton_residual"] == "1"

    # 4. Newton residual for false quadratic spoof
    assert extract_newton_failure_residual("n ** 2 + 1", "(n + 1) ** 2", ["n"]) == "-2*n"

    # 5. Disallowed AST call blocked
    r_inj = oracle.verify_conjecture(lhs_expr="__import__('os').system('id')", rhs_expr="0")
    assert r_inj["ok"] is False and r_inj["ast_valid"] is False


def test_code_crucible_hypothesis_mutants_big_o_and_tracemalloc() -> None:
    oracle = CodeCrucibleOracle()
    ref_src = """
def sum_sq(xs):
    s = 0
    for v in xs:
        s += v * v
    return s
""".strip()
    good_src = """
def sum_sq(xs):
    acc = 0
    for x in xs:
        acc += x * x
    return acc
""".strip()
    bad_src = """
def sum_sq(xs):
    acc = 0
    for x in xs:
        acc += x * x + 1
    return acc
""".strip()

    res_ok = oracle.verify_candidate(
        reference_source=ref_src,
        candidate_source=good_src,
        fn_name="sum_sq",
        input_kind="int_list",
        max_big_o_exponent=1.45,
        max_retained_bytes=1024,
        hypothesis_examples=30,
    )
    assert res_ok["ok"] is True
    assert res_ok["hypothesis_equivalent"] is True
    assert res_ok["mutant_kill_ratio"] == 1.0
    assert res_ok["pareto_scaling_ok"] is True
    assert res_ok["tracemalloc_zero_growth_ok"] is True

    res_bad = oracle.verify_candidate(
        reference_source=ref_src,
        candidate_source=bad_src,
        fn_name="sum_sq",
        input_kind="int_list",
        hypothesis_examples=20,
    )
    assert res_bad["ok"] is False
    assert res_bad["hypothesis_equivalent"] is False
    assert res_bad["falsifying_example"] is not None


def test_arch_and_meta_crucible_oracles() -> None:
    # ARCH-CRUCIBLE: canonical passes + 5/5 sabotage traps blocked with 100% Z3/Python parity
    arch = ArchCrucibleOracle()
    nodes, edges = canonical_reference_topology()
    assert arch.verify_topology(nodes, edges)["ok"] is True
    trap_rep = arch.audit_sabotage_traps()
    assert trap_rep["ok"] is True
    assert trap_rep["traps_caught"] == 5
    assert trap_rep["z3_python_parity_100pct"] is True

    # Verify single custom Biba escalation rejected
    bad_nodes = [ArchNode("in_t3", taint_level=3), ArchNode("core_t0", taint_level=0)]
    bad_edges = [ArchEdge("in_t3", "core_t0")]
    bad_rep = arch.verify_topology(bad_nodes, bad_edges)
    assert bad_rep["safe"] is False and bad_rep["parity_ok"] is True

    # META-CRUCIBLE: META-01, META-02, META-03
    meta = MetaCrucibleOracle()
    assert meta.audit_metric_degeneracy(values=[0.0, 0.25, 0.5, 0.75, 1.0], lsb_step=0.01, jitter_amplitude=0.002)["ok"] is True
    deg = meta.audit_metric_degeneracy(values=[0.001, 0.002, 0.003, 0.002], lsb_step=0.1, jitter_amplitude=0.001)
    assert deg["ok"] is False and deg["degenerate"] is True

    tie = meta.optimize_causal_tie_breaker(
        candidates=[
            {"candidate_id": "cheating_lookahead", "lookahead_ns": 1000, "mdl_bits": 1.0, "retained_heap_bytes": 0, "latency_us": 1.0},
            {"candidate_id": "heavy_causal", "lookahead_ns": 0, "mdl_bits": 40.0, "retained_heap_bytes": 512, "latency_us": 20.0},
            {"candidate_id": "lean_causal", "lookahead_ns": 0, "mdl_bits": 12.0, "retained_heap_bytes": 0, "latency_us": 4.0},
        ]
    )
    assert tie["ok"] is True
    assert tie["winner"]["candidate_id"] == "lean_causal"
    assert tie["z3_optimality_proved"] is True
    assert len(tie["rejected_non_causal"]) == 1

    ga = {
        "nodes": [{"id": "a", "op": "VAR"}, {"id": "b", "op": "SQR"}, {"id": "c", "op": "ADD"}],
        "edges": [{"src": "a", "dst": "b", "port": "in"}, {"src": "b", "dst": "c", "port": "lhs"}],
    }
    gb = {
        "nodes": [{"id": "p", "op": "ADD"}, {"id": "q", "op": "VAR"}, {"id": "r", "op": "SQR"}],
        "edges": [{"src": "q", "dst": "r", "port": "in"}, {"src": "r", "dst": "p", "port": "lhs"}],
    }
    gc_diff = {
        "nodes": [{"id": "p", "op": "ADD"}, {"id": "q", "op": "VAR"}, {"id": "r", "op": "SQR"}],
        "edges": [{"src": "q", "dst": "r", "port": "in"}, {"src": "r", "dst": "p", "port": "rhs"}],
    }
    iso_yes = meta.find_operator_graph_isomorphism(ga, gb)
    iso_no = meta.find_operator_graph_isomorphism(ga, gc_diff)
    assert iso_yes["isomorphic"] is True and iso_yes["mapping"] == {"a": "q", "b": "r", "c": "p"}
    assert iso_no["isomorphic"] is False


def test_discovery_envelope_scar_ledger_and_oci_blake3_capsules(tmp_path: Path) -> None:
    # Official BLAKE3 vectors
    assert iroh_blake3_256(b"") == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    assert iroh_blake3_256(b"abc") == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    assert iroh_blake3_256(bytes(i % 251 for i in range(2500))) == "95e809954ebdd862debeb347d5715c09e73d150cd0704d4bbd834993a730e2ff"

    # Committed scar ledger chain valid
    repo_ledger = ScarLedger(REPO_ROOT / "scars" / "scar_ledger.jsonl")
    assert repo_ledger.verify_chain()["ok"] is True

    # 6-Stage DiscoveryEnvelope pass + seal vs fail + scar
    tmp_ledger = ScarLedger(tmp_path / "scar_ledger.jsonl")
    env_ok = DiscoveryEnvelope(
        domain="MATH",
        claim_id="CRUC-OPTA-VILLE-ORDER2-RESERVE",
        payload={
            "lhs_expr": "(n * n * (n + 3)) - ((n - 1) * ((n + 2) ** 2))",
            "rhs_expr": "4",
            "precondition": "n >= 1",
            "math_domain": "INT",
        },
    ).execute(scar_ledger=tmp_ledger, out_capsule_dir=tmp_path / "sealed_cap")
    assert env_ok["ok"] is True
    assert env_ok["stages_executed"] == 6
    assert env_ok["taint_out"] == 0
    assert env_ok["capsule"] is not None

    env_fail = DiscoveryEnvelope(
        domain="MATH",
        claim_id="SPOOF-TAINT0-FALSE-IDENTITY",
        payload={"lhs_expr": "n ** 2 + 1", "rhs_expr": "(n + 1) ** 2", "math_domain": "INT"},
    ).execute(scar_ledger=tmp_ledger)
    assert env_fail["ok"] is False
    assert env_fail["taint_out"] == 3
    assert env_fail["scar_entry"] is not None
    assert tmp_ledger.verify_chain()["ok"] is True

    # All 3 OCI v1.1 capsule kinds + tar roundtrip + spoof blocking
    bundler = CrucibleCapsuleBundler()
    verifier = CrucibleCapsuleVerifier()
    assert set(CAPSULE_MEDIA_TYPES) == {"CONJECTURE_PROOF", "FISHER_TORTURE_CHALLENGE", "VOL2_COUNTEREXAMPLE_WITNESS"}

    c_wit = tmp_path / "wit"
    bundler.pack_capsule_dir(
        kind="VOL2_COUNTEREXAMPLE_WITNESS",
        capsule_id="SCAR-OPTA-UNSHIFTED-CUBIC-DIFF",
        payload={"lhs_expr": "(n + 1) ** 3 - n ** 3", "rhs_expr": "3 * n * (n + 1)", "witness_point": {"n": 0}},
        out_dir=c_wit,
    )
    tar_p = tmp_path / "wit.tar.gz"
    bundler.pack_tarball(c_wit, tar_p)
    unpacked = bundler.unpack_tarball(tar_p, tmp_path / "wit_unpacked")
    v_wit = verifier.verify_capsule_dir(unpacked)
    assert v_wit["ok"] is True and v_wit["taint_out"] == 1

    c_spoof = tmp_path / "spoof"
    bundler.pack_capsule_dir(
        kind="CONJECTURE_PROOF",
        capsule_id="SPOOF-TAINT0-FALSE-IDENTITY",
        payload={"lhs_expr": "n ** 2 + 1", "rhs_expr": "(n + 1) ** 2"},
        out_dir=c_spoof,
        claimed_taint_level=0,
    )
    v_spoof = verifier.verify_capsule_dir(c_spoof)
    assert v_spoof["ok"] is False
    assert v_spoof["admitted"] is False
    assert v_spoof["taint_out"] == 3
    assert "ZERO_TRUST_PEER_TAINT0_SPOOF_BLOCKED" in v_spoof["violations"]

    # Tar path-traversal blocked
    evil_tar = tmp_path / "evil.tar.gz"
    with tarfile.open(evil_tar, "w:gz") as tf:
        ti = tarfile.TarInfo(name="../../escape.txt")
        ti.size = 3
        tf.addfile(ti, io.BytesIO(b"bad"))
    with pytest.raises(ValueError, match="Path traversal"):
        bundler.unpack_tarball(evil_tar, tmp_path / "evil_out")


def test_cli_subcommands_and_stdio_mcp_smoke(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert cli_main(["audit-metric", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    assert cli_main(["verify-math", "--lhs", "(a + b)**2", "--rhs", "a**2 + 2*a*b + b**2", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["proved"] is True

    assert cli_main(["verify-arch", "--audit-traps", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["traps_caught"] == 5

    assert cli_main(["find-isomorphism", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["isomorphic"] is True

    cdir = tmp_path / "cli_cap"
    assert cli_main([
        "pack-capsule",
        "--kind", "CONJECTURE_PROOF",
        "--capsule-id", "CLI-CAP-01",
        "--out-dir", str(cdir),
        "--lhs", "(n * n * (n + 3)) - ((n - 1) * ((n + 2) ** 2))",
        "--rhs", "4",
        "--claimed-taint", "0",
        "--json",
    ]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    assert cli_main(["verify-capsule", "--capsule-dir", str(cdir), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["taint_out"] == 0

    # MCP in-process + --smoke CLI subprocess
    list_res = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert list_res is not None
    tool_names = [t["name"] for t in list_res["result"]["tools"]]
    assert tool_names == sorted(tool_names) == CRUCIBLE_TOOL_NAMES and len(tool_names) == 6

    proc = subprocess.run([sys.executable, "-m", "crucible.mcp_stdio", "--smoke"], capture_output=True, text=True, check=True)
    assert "SMOKE_OK Crucible 2025-11-25 6 version=0.1.0" in proc.stdout
