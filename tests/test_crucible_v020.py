"""Phase III verification suite for Project Crucible v0.2.0 (WIZ-IR QF_BV, A2A, Fuzz, OSV CI & PIN-06B)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from crucible import PROTOCOL_VERSION, SERVER_NAME, VERSION
from crucible.a2a_card import (
    audit_a2a_card_traps,
    build_crucible_agent_card,
    validate_peer_agent_card,
    write_well_known_agent_card,
)
from crucible.cli import main as cli_main
from crucible.fuzz_atheris import atheris_fuzz_one_input, run_fuzz_smoke
from crucible.mcp_stdio import CRUCIBLE_TOOL_NAMES, handle_jsonrpc_message
from crucible.oracles.polyglot_wizard_oracle import (
    PolyglotWizardOracle,
    SWAR_LO_MASK,
    bennett_symplectic_inverse_s64,
    bennett_symplectic_step_s64,
    naive_c99_shr16_mul_q16_16,
    naive_int32_overflow_mul_q16_16,
    rne_mul_q16_16,
    swar_add_4x16_u64,
)
from crucible.protocol import DiscoveryEnvelope, TAINT_TRUSTED_DEDUCTIVE, TAINT_UNTRUSTED_INGRESS
from crucible.scrubber import scrub_payload, scrub_text, strict_json_loads

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_v020_zero_coupling_ci_workflow_and_gemini_budget() -> None:
    assert VERSION == "0.2.1"
    assert PROTOCOL_VERSION == "2025-11-25"
    assert SERVER_NAME == "Crucible"

    gemini_lines = len((REPO_ROOT / "GEMINI.md").read_text(encoding="utf-8").splitlines())
    assert 100 <= gemini_lines <= 160, f"GEMINI.md lines={gemini_lines} outside [100, 160]"

    # Explicit hygiene check on v0.2.0 additions (full repo audit runs in test_crucible_v010.py)
    for rel in (
        ".github/workflows/crucible_ci.yml",
        "src/crucible/oracles/polyglot_wizard_oracle.py",
        "src/crucible/a2a_card.py",
        "src/crucible/fuzz_atheris.py",
        "docs/PIN06B_WIZARD_A2A_HANDSHAKE_RECEIPT.json",
        "README.md",
        "GEMINI.md",
    ):
        scrub_text((REPO_ROOT / rel).read_text(encoding="utf-8"), rel)

    # Independent explicit AST scan using runtime-constructed prohibited names
    forbidden_pkgs = frozenset(
        {
            "dream" + "land",
            "dream" + "_mcp",
            "gra" + "_ops_mcp",
            "nfl" + "_gold",
            "mlb" + "_gold",
        }
    )
    for py_path in sorted((REPO_ROOT / "src").rglob("*.py")) + sorted((REPO_ROOT / "tests").rglob("*.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".", 1)[0] not in forbidden_pkgs, (py_path, alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".", 1)[0] not in forbidden_pkgs, (py_path, node.module)

    # GitHub Actions CI workflow checks
    wf_path = REPO_ROOT / ".github" / "workflows" / "crucible_ci.yml"
    assert wf_path.is_file()
    wf_text = wf_path.read_text(encoding="utf-8")
    for required_token in ("pytest -q", "crucible-mcp --smoke", "crucible fuzz-smoke", "scrubber", "osv-scanner"):
        assert required_token in wf_text, f"Missing CI token {required_token!r}"


def test_polyglot_wizard_oracle_qf_bv_rne_swar_bennett_and_mutants() -> None:
    oracle = PolyglotWizardOracle()
    rep = oracle.verify_all(mode="ALL", symplectic_steps=256, include_mutants=True)

    assert rep["ok"] is True
    assert rep["oracle"] == "WIZARD-CRUCIBLE"
    assert rep["proof_backend"] == "z3_qf_bv"
    assert rep["z3_python_parity_100pct"] is True
    assert rep["adversarial_traps_caught"] is True
    assert rep["mutant_kill_ratio"] == 1.0

    # (a) 64-bit Q16.16 RNE odd-symmetry vs naive C99 >> 16 negative DC drift & int32 overflow
    rne = rep["q16_16_rne"]
    assert rne["sign_ext_odd_symmetry_proved"] is True
    assert rne["rne_64bit_odd_symmetry_proved"] is True
    assert rne["representative_weights_unsat"] is True
    assert rne["rne_mean_ac_drift_lsb"] == 0.0
    assert rne["naive_c99_mean_dc_drift_lsb"] < 0.0
    assert rne["naive_c99_shr16_refuted"] is True
    assert rne["int32_overflow_refuted"] is True
    assert rne_mul_q16_16(-1, 0x00008000) == -rne_mul_q16_16(1, 0x00008000) == 0
    assert naive_c99_shr16_mul_q16_16(1, 0x00008000) + naive_c99_shr16_mul_q16_16(-1, 0x00008000) == -1
    assert naive_int32_overflow_mul_q16_16(256 * 65536, 128 * 65536) != rne_mul_q16_16(256 * 65536, 128 * 65536)

    # (b) 64-bit 4x16 SWAR carry-masking vs 0x8000 lane bleed
    swar = rep["swar_4x16"]
    assert SWAR_LO_MASK == 0x7FFF7FFF7FFF7FFF
    assert swar["lane_independence_proved"] is True
    assert swar["unmasked_0x8000_bleed_refuted"] is True
    assert swar["lane_bleed_witness"]["lane1_unmasked"] != swar["lane_bleed_witness"]["lane1_expected"]
    assert swar["lane_bleed_witness"]["lane1_masked"] == swar["lane_bleed_witness"]["lane1_expected"]
    assert swar_add_4x16_u64(0x0000000000008000, 0x0000000000008000) == 0x0000000000000000

    # (c) Bennett-lifted reversible symplectic step invertibility with 0 B state history
    ben = rep["bennett_symplectic"]
    assert ben["bitvec64_invertibility_proved"] is True
    assert ben["forward_euler_irreversibility_refuted"] is True
    assert ben["exact_roundtrip_recovered"] is True
    assert ben["state_history_bytes"] == 0
    assert ben["net_retained_heap_bytes"] == 0
    q_mid, p_mid = bennett_symplectic_step_s64(123456, -789012)
    assert bennett_symplectic_inverse_s64(q_mid, p_mid) == (123456, -789012)

    # (d) Single-point mutant kill suite == 1.0
    assert rep["mutant_kill"]["mutants_tested"] >= 10
    assert rep["mutant_kill"]["mutants_killed"] == rep["mutant_kill"]["mutants_tested"]
    assert rep["mutant_kill"]["survivors"] == []


def test_a2a_agent_card_clean_room_and_taint3_validator(tmp_path: Path) -> None:
    emitted = write_well_known_agent_card(tmp_path)
    assert emitted["ok"] is True
    assert emitted["skill_count"] == 7
    card_path = tmp_path / ".well-known" / "agent-card.json"
    assert card_path.is_file()

    card_default = build_crucible_agent_card()
    assert card_default["idleCloudSpendUsd"] == 0.0
    assert card_default["inboundPorts"] == 0
    assert card_default["capabilities"]["ociV11Capsules"] is True
    assert card_default["version"] == "0.2.1"
    card_compat = build_crucible_agent_card(compat_version="0.2.0")
    assert card_compat["version"] == "0.2.0"
    assert card_compat["packageVersion"] == "0.2.1"

    val = validate_peer_agent_card(card_path)
    assert val["ok"] is True
    assert val["taint_in"] == TAINT_UNTRUSTED_INGRESS
    assert val["taint_out"] == TAINT_UNTRUSTED_INGRESS
    assert val["local_paths_found"] == []
    assert val["bucket_names_found"] == []
    assert val["pii_or_secrets_found"] == []

    # Check Windows path leak rejection directly too
    win_card = {**card_default, "description": "Path " + "C:" + "\\Users\\alice\\repo"}
    win_rep = validate_peer_agent_card(win_card)
    assert win_rep["ok"] is False and any(v.startswith("LOCAL_PATH_LEAK") for v in win_rep["violations"])

    trap_rep = audit_a2a_card_traps()
    assert trap_rep["ok"] is True
    assert trap_rep["traps_caught"] == trap_rep["traps_total"] == 4


def test_fuzz_atheris_hypothesis_harness_256_inputs(capsys: pytest.CaptureFixture[str]) -> None:
    from crucible.oracles.math_oracle import parse_arith_expr

    with pytest.raises(ValueError, match="PAREN_DEPTH"):
        parse_arith_expr(("(" * 48) + "x" + (")" * 48))

    assert cli_main(["fuzz-smoke", "--min-inputs", "256", "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["ok"] is True
    assert rep["total_inputs_executed"] >= 256
    assert rep["tar_traversal_blocked"] == 10
    assert rep["nonfinite_json_blocked"] == 10
    assert rep["digest_and_sig_tamper_blocked"] == 8
    assert rep["ast_bomb_over_128_blocked"] == 13
    assert rep["scrubber_poison_blocked"] == 16
    assert rep["unhandled_exceptions"] == 0

    # Direct single-input fuzz target remains exception-safe on arbitrary bytes
    assert atheris_fuzz_one_input(b"\x00\xff\xfe{NaN}")["unhandled_exception"] is False
    assert atheris_fuzz_one_input(b"\x01" + b"x + " * 80 + b"x")["rejected"] is True


def test_v020_mcp_7th_tool_wizard_envelope_and_cli_subcommands(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    from crucible.oracles.polyglot_wizard_oracle import WIZ_IR_CAPSULE_MEDIA_TYPE
    from crucible.protocol import iroh_blake3_256, sha256_hex

    # 7 sorted MCP tools
    list_res = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert list_res is not None
    names = [t["name"] for t in list_res["result"]["tools"]]
    assert names == sorted(names) == CRUCIBLE_TOOL_NAMES and len(names) == 7
    assert "crucible_verify_polyglot_ir" in names

    # DiscoveryEnvelope(domain="WIZARD")
    env = DiscoveryEnvelope(
        domain="WIZARD",
        claim_id="CRUC-ENV-WIZARD-01",
        payload={"mode": "ALL", "symplectic_steps": 256},
    ).execute(out_capsule_dir=tmp_path / "wiz_env_cap")
    assert env["ok"] is True
    assert env["taint_out"] == TAINT_TRUSTED_DEDUCTIVE
    assert env["stages_executed"] == 6
    assert env["capsule"] is not None

    # WIZ-IR OCI v1.1 + BLAKE3 capsule export
    wiz_dir = tmp_path / "wiz_oci"
    wiz_cap = PolyglotWizardOracle().pack_wiz_ir_oci_capsule(wiz_dir)
    assert wiz_cap["ok"] is True
    assert wiz_cap["media_type"] == WIZ_IR_CAPSULE_MEDIA_TYPE
    assert json.loads((wiz_dir / "oci-layout").read_text(encoding="utf-8")) == {"imageLayoutVersion": "1.1.0"}
    idx = json.loads((wiz_dir / "index.json").read_text(encoding="utf-8"))
    man = idx["manifests"][0]
    digest = man["digest"].split(":", 1)[1]
    blob = (wiz_dir / "blobs" / "sha256" / digest).read_bytes()
    assert sha256_hex(blob) == digest == wiz_cap["blob_sha256"]
    assert iroh_blake3_256(blob) == man["annotations"]["org.dreamland.iroh.blake3"] == wiz_cap["blob_iroh_blake3_256"]

    # CLI subcommands
    assert cli_main(["verify-polyglot", "--steps", "256", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["mutant_kill_ratio"] == 1.0

    assert cli_main(["a2a-card", "--action", "audit-traps", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["traps_caught"] == 4

    from crucible.mcp_stdio import run_smoke

    assert run_smoke() == 0
    smoke_out = capsys.readouterr().out
    assert "SMOKE_OK Crucible 2025-11-25 7 version=0.2.1" in smoke_out
    assert "wizard_ok=True" in smoke_out


def test_pin06b_handshake_receipt_hygiene_and_self_test_speed() -> None:
    receipt_path = REPO_ROOT / "docs" / "PIN06B_WIZARD_A2A_HANDSHAKE_RECEIPT.json"
    assert receipt_path.is_file(), "PIN06B receipt missing; execute Step 5 handshake before final test run"
    raw = receipt_path.read_text(encoding="utf-8")
    doc = strict_json_loads(raw)
    scrub_payload(doc, "receipt.pin06b")
    assert doc["handshake_all_assertions_passed"] is True
    assert doc["cloud_spend_usd"] == 0.0
    assert doc["dreamland_working_tree_untouched"] is True
    assert doc["emitter_node"]["version"] == "0.2.1"
    assert doc["verifier_node"]["version"] == "17.4.1"
    assert doc["verifier_node"]["head_short_sha"] == "fe384a45676c"
    hs = doc["dreamland_v1741_a2a_handshake"]
    assert hs["crucible_compat_card_to_dreamland"]["ok"] is True
    assert hs["dreamland_to_crucible_card"]["ok"] is True
    assert hs["wiz_ir_oci_capsule"]["ok"] is True
    assert hs["wiz_ir_oci_capsule"]["verified_taint_level"] == 0
    assert hs["wiz_ir_negative_taint0_spoof"]["reason"] == "ZERO_TRUST_A2A_TAINT0_SPOOF_BLOCKED"
    assert hs["wiz_ir_negative_blake3_tamper"]["reason"] == "BLAKE3_DIGEST_MISMATCH"
    assert "/home/" not in raw and "/tmp/" not in raw and "gs://" not in raw and "s3://" not in raw and "@" not in raw

    # Verify CLI self-test completes briskly
    t0 = time.perf_counter()
    assert cli_main(["self-test", "--json"]) == 0
    elapsed = time.perf_counter() - t0
    assert elapsed <= 4.0
