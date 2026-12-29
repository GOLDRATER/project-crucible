"""CLI entrypoint for Project Crucible (`crucible`)."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

from crucible import VERSION
from crucible.a2a_card import (
    audit_a2a_card_traps,
    build_crucible_agent_card,
    validate_peer_agent_card,
    write_well_known_agent_card,
)
from crucible.catalog.timewheel_ville_sketch import (
    CausalTimeWheelLogSketch,
    Order2TelescopingVilleGate,
    verify_order2_telescoping_invariants,
)
from crucible.oracles.arch_oracle import ArchCrucibleOracle
from crucible.oracles.code_oracle import CodeCrucibleOracle
from crucible.oracles.math_oracle import MathCrucibleOracle
from crucible.oracles.meta_oracle import MetaCrucibleOracle
from crucible.oracles.polyglot_wizard_oracle import PolyglotWizardOracle
from crucible.protocol import (
    CAPSULE_MEDIA_TYPES,
    CrucibleCapsuleBundler,
    CrucibleCapsuleVerifier,
    DiscoveryEnvelope,
    ScarLedger,
    iroh_blake3_256,
)
from crucible.scrubber import strict_json_dumps, strict_json_loads

_DEFAULT_REF_CODE = """
def sum_squares(xs):
    total = 0
    for v in xs:
        total += v * v
    return total
""".strip()

_DEFAULT_CAND_CODE = """
def sum_squares(xs):
    acc = 0
    for x in xs:
        acc += x * x
    return acc
""".strip()


def _emit(payload: dict[str, Any], *, as_json: bool, out_path: str | None = None) -> None:
    rendered = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
    if out_path:
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(rendered, encoding="utf-8")
    if as_json:
        sys.stdout.write(rendered)
    else:
        sys.stdout.write(strict_json_dumps(payload) + "\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="crucible", description=f"Project Crucible v{VERSION} Falsification CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. audit-metric
    p_am = sub.add_parser("audit-metric", help="Run META-01 fixed-point/LSB jitter degeneracy audit")
    p_am.add_argument("--values-json", type=str, default="[0.0, 0.25, 0.5, 0.75, 1.0, 1.25]")
    p_am.add_argument("--lsb-step", type=float, default=0.01)
    p_am.add_argument("--jitter-amplitude", type=float, default=0.002)
    p_am.add_argument("--out", type=str, default=None)
    p_am.add_argument("--json", action="store_true")

    # 2. verify-math
    p_vm = sub.add_parser("verify-math", help="Run MATH-CRUCIBLE Z3 negation proof, boundary probe & mutant kill")
    p_vm.add_argument("--lhs", type=str, required=True)
    p_vm.add_argument("--rhs", type=str, required=True)
    p_vm.add_argument("--precondition", type=str, default="True")
    p_vm.add_argument("--domain", choices=["INT", "REAL"], default="INT")
    p_vm.add_argument("--out", type=str, default=None)
    p_vm.add_argument("--json", action="store_true")

    # 3. verify-code
    p_vc = sub.add_parser("verify-code", help="Run CODE-CRUCIBLE Hypothesis equivalence, AST mutants, Big-O & tracemalloc")
    p_vc.add_argument("--reference-file", type=str, default=None)
    p_vc.add_argument("--candidate-file", type=str, default=None)
    p_vc.add_argument("--fn-name", type=str, default="sum_squares")
    p_vc.add_argument("--input-kind", choices=["int", "int_pair", "int_list", "float_list"], default="int_list")
    p_vc.add_argument("--max-big-o", type=float, default=1.45)
    p_vc.add_argument("--max-retained-bytes", type=int, default=1024)
    p_vc.add_argument("--out", type=str, default=None)
    p_vc.add_argument("--json", action="store_true")

    # 4. verify-arch
    p_va = sub.add_parser("verify-arch", help="Run ARCH-CRUCIBLE Z3/Python topology verification and sabotage trap audit")
    p_va.add_argument("--topology-file", type=str, default=None)
    p_va.add_argument("--audit-traps", action="store_true")
    p_va.add_argument("--out", type=str, default=None)
    p_va.add_argument("--json", action="store_true")

    # 5. find-isomorphism
    p_fi = sub.add_parser("find-isomorphism", help="Run META-03 typed operator-graph isomorphism matcher")
    p_fi.add_argument("--graph-a-json", type=str, default=None)
    p_fi.add_argument("--graph-b-json", type=str, default=None)
    p_fi.add_argument("--out", type=str, default=None)
    p_fi.add_argument("--json", action="store_true")

    # 6. pack-capsule
    p_pc = sub.add_parser("pack-capsule", help="Pack a PIN-06B OCI v1.1 + Iroh BLAKE3 Epistemic Capsule")
    p_pc.add_argument("--kind", choices=sorted(CAPSULE_MEDIA_TYPES.keys()), required=True)
    p_pc.add_argument("--capsule-id", type=str, required=True)
    p_pc.add_argument("--out-dir", type=str, required=True)
    p_pc.add_argument("--lhs", type=str, default=None)
    p_pc.add_argument("--rhs", type=str, default=None)
    p_pc.add_argument("--precondition", type=str, default=None)
    p_pc.add_argument("--domain", type=str, default=None)
    p_pc.add_argument("--witness-json", type=str, default=None)
    p_pc.add_argument("--payload-json", type=str, default=None)
    p_pc.add_argument("--claimed-taint", type=int, default=3)
    p_pc.add_argument("--author", type=str, default="crucible-v020-node")
    p_pc.add_argument("--tar-out", type=str, default=None)
    p_pc.add_argument("--out", type=str, default=None)
    p_pc.add_argument("--json", action="store_true")

    # 7. verify-capsule
    p_vcap = sub.add_parser("verify-capsule", help="Zero-trust verify an OCI v1.1 + Iroh BLAKE3 capsule directory")
    p_vcap.add_argument("--capsule-dir", type=str, required=True)
    p_vcap.add_argument("--scar-ledger", type=str, default=None)
    p_vcap.add_argument("--out", type=str, default=None)
    p_vcap.add_argument("--json", action="store_true")

    # 8. verify-polyglot
    p_vp = sub.add_parser("verify-polyglot", help="Run WIZARD-CRUCIBLE Z3 QF_BV polyglot WIZ-IR oracle")
    p_vp.add_argument(
        "--mode",
        choices=["ALL", "Q16_16_RNE", "SWAR_4X16", "BENNETT_SYMPLECTIC", "MUTANT_KILL"],
        default="ALL",
    )
    p_vp.add_argument("--steps", type=int, default=256)
    p_vp.add_argument("--pack-wiz-oci-dir", type=str, default=None)
    p_vp.add_argument("--out", type=str, default=None)
    p_vp.add_argument("--json", action="store_true")

    # 9. a2a-card
    p_a2a = sub.add_parser("a2a-card", help="Emit or zero-trust validate clean-room A2A agent cards")
    p_a2a.add_argument("--action", choices=["emit", "validate", "audit-traps"], default="emit")
    p_a2a.add_argument("--write-well-known", type=str, default=None)
    p_a2a.add_argument("--compat-version", type=str, default=None)
    p_a2a.add_argument("--card-file", type=str, default=None)
    p_a2a.add_argument("--out", type=str, default=None)
    p_a2a.add_argument("--json", action="store_true")

    # 10. fuzz-smoke
    p_fz = sub.add_parser("fuzz-smoke", help="Run deterministic Atheris/Hypothesis byte & AST fuzz harness")
    p_fz.add_argument("--min-inputs", type=int, default=256)
    p_fz.add_argument("--out", type=str, default=None)
    p_fz.add_argument("--json", action="store_true")

    # 11. self-test
    p_st = sub.add_parser("self-test", help="Run full 5-domain oracle, A2A card, time-wheel sketch & OCI capsule self-test")
    p_st.add_argument("--out", type=str, default=None)
    p_st.add_argument("--json", action="store_true")

    return parser


def run_self_test() -> dict[str, Any]:
    """Execute self-contained 5-domain oracle, A2A card, time-wheel sketch, and OCI/BLAKE3 verification."""
    b3_empty = iroh_blake3_256(b"")
    b3_ok = b3_empty == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"

    math_res = MathCrucibleOracle().verify_conjecture(
        lhs_expr="(n * n * (n + 3)) - ((n - 1) * ((n + 2) ** 2))",
        rhs_expr="4",
        precondition_expr="n >= 1",
        domain="INT",
    )
    code_res = CodeCrucibleOracle().verify_candidate(
        reference_source=_DEFAULT_REF_CODE,
        candidate_source=_DEFAULT_CAND_CODE,
        fn_name="sum_squares",
        input_kind="int_list",
        max_big_o_exponent=1.45,
        max_retained_bytes=1024,
        hypothesis_examples=25,
    )
    arch_res = ArchCrucibleOracle().audit_sabotage_traps()
    meta_res = MetaCrucibleOracle().audit_metric_degeneracy(
        values=[0.0, 0.25, 0.5, 0.75, 1.0, 1.25], lsb_step=0.01, jitter_amplitude=0.002
    )
    wizard_res = PolyglotWizardOracle().verify_all(mode="ALL", symplectic_steps=256, include_mutants=True)
    a2a_res = audit_a2a_card_traps()
    ville_inv = verify_order2_telescoping_invariants(256)

    sketch = CausalTimeWheelLogSketch()
    gate = Order2TelescopingVilleGate()
    for i in range(64):
        sketch.ingest((1000 + i) << 30, 0.05 * (i % 5))
        gate.update(0.01 * ((i % 3) - 1))

    with tempfile.TemporaryDirectory(prefix="crucible_selftest_") as td:
        cdir = Path(td) / "cap"
        packed = CrucibleCapsuleBundler().pack_capsule_dir(
            kind="CONJECTURE_PROOF",
            capsule_id="CRUC-SELFTEST-01",
            payload={"lhs_expr": "(n * n * (n + 3)) - ((n - 1) * ((n + 2) ** 2))", "rhs_expr": "4"},
            out_dir=cdir,
            claimed_taint_level=0,
        )
        ver = CrucibleCapsuleVerifier().verify_capsule_dir(cdir)
        env_res = DiscoveryEnvelope(
            domain="MATH",
            claim_id="ENV-SELFTEST-01",
            payload={"lhs_expr": "(a + b)**2", "rhs_expr": "a**2 + 2*a*b + b**2", "math_domain": "INT"},
        ).execute()

    ok = bool(
        b3_ok
        and math_res["ok"]
        and code_res["ok"]
        and arch_res["ok"]
        and meta_res["ok"]
        and wizard_res["ok"]
        and a2a_res["ok"]
        and ville_inv["ok"]
        and packed["ok"]
        and ver["ok"]
        and ver["taint_out"] == 0
        and env_res["ok"]
    )
    return {
        "ok": ok,
        "version": VERSION,
        "blake3_empty_vector_ok": b3_ok,
        "math_oracle_ok": math_res["ok"],
        "code_oracle_ok": code_res["ok"],
        "arch_oracle_traps_caught": arch_res["traps_caught"],
        "meta_oracle_ok": meta_res["ok"],
        "wizard_oracle_ok": wizard_res["ok"],
        "wizard_mutant_kill_ratio": wizard_res["mutant_kill_ratio"],
        "a2a_card_ok": a2a_res["ok"],
        "a2a_traps_caught": a2a_res["traps_caught"],
        "order2_ville_telescoping_ok": ville_inv["ok"],
        "sketch_active_count": sketch.active_total_count(),
        "capsule_roundtrip_taint_out": ver["taint_out"],
        "envelope_stages_executed": env_res["stages_executed"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    cmd = str(args.command)

    if cmd == "audit-metric":
        vals = strict_json_loads(args.values_json)
        res = MetaCrucibleOracle().audit_metric_degeneracy(
            values=vals,
            lsb_step=float(args.lsb_step),
            jitter_amplitude=float(args.jitter_amplitude),
        )
        _emit(res, as_json=bool(args.json), out_path=args.out)
        return 0 if res.get("ok") else 1

    if cmd == "verify-math":
        res = MathCrucibleOracle().verify_conjecture(
            lhs_expr=str(args.lhs),
            rhs_expr=str(args.rhs),
            precondition_expr=str(args.precondition),
            domain=str(args.domain),
        )
        _emit(res, as_json=bool(args.json), out_path=args.out)
        return 0 if res.get("ok") else 1

    if cmd == "verify-code":
        ref_src = Path(args.reference_file).read_text(encoding="utf-8") if args.reference_file else _DEFAULT_REF_CODE
        cand_src = Path(args.candidate_file).read_text(encoding="utf-8") if args.candidate_file else _DEFAULT_CAND_CODE
        res = CodeCrucibleOracle().verify_candidate(
            reference_source=ref_src,
            candidate_source=cand_src,
            fn_name=str(args.fn_name),
            input_kind=str(args.input_kind),
            max_big_o_exponent=float(args.max_big_o),
            max_retained_bytes=int(args.max_retained_bytes),
        )
        _emit(res, as_json=bool(args.json), out_path=args.out)
        return 0 if res.get("ok") else 1

    if cmd == "verify-arch":
        oracle = ArchCrucibleOracle()
        if args.audit_traps or not args.topology_file:
            res = oracle.audit_sabotage_traps()
        else:
            doc = strict_json_loads(Path(args.topology_file).read_text(encoding="utf-8"))
            res = oracle.verify_topology_dict(doc)
        _emit(res, as_json=bool(args.json), out_path=args.out)
        return 0 if res.get("ok") else 1

    if cmd == "find-isomorphism":
        default_a = {
            "nodes": [{"id": "n1", "op": "ADD"}, {"id": "n2", "op": "MUL"}, {"id": "n3", "op": "VAR"}],
            "edges": [{"src": "n3", "dst": "n2", "port": "in0"}, {"src": "n2", "dst": "n1", "port": "lhs"}],
        }
        default_b = {
            "nodes": [{"id": "x1", "op": "VAR"}, {"id": "x2", "op": "MUL"}, {"id": "x3", "op": "ADD"}],
            "edges": [{"src": "x1", "dst": "x2", "port": "in0"}, {"src": "x2", "dst": "x3", "port": "lhs"}],
        }
        ga = strict_json_loads(args.graph_a_json) if args.graph_a_json else default_a
        gb = strict_json_loads(args.graph_b_json) if args.graph_b_json else default_b
        res = MetaCrucibleOracle().find_operator_graph_isomorphism(ga, gb)
        _emit(res, as_json=bool(args.json), out_path=args.out)
        return 0 if res.get("ok") else 1

    if cmd == "pack-capsule":
        if args.payload_json:
            payload: dict[str, Any] = dict(strict_json_loads(args.payload_json))
        else:
            payload = {}
            if args.lhs is not None:
                payload["lhs_expr"] = str(args.lhs)
            if args.rhs is not None:
                payload["rhs_expr"] = str(args.rhs)
            if args.precondition is not None:
                payload["precondition"] = str(args.precondition)
            if args.domain is not None:
                payload["domain"] = str(args.domain)
            if args.witness_json is not None:
                payload["witness_point"] = dict(strict_json_loads(args.witness_json))
        bundler = CrucibleCapsuleBundler()
        res = bundler.pack_capsule_dir(
            kind=str(args.kind),
            capsule_id=str(args.capsule_id),
            payload=payload,
            out_dir=Path(args.out_dir),
            author_peer_id=str(args.author),
            claimed_taint_level=int(args.claimed_taint),
        )
        if args.tar_out:
            res["tarball"] = bundler.pack_tarball(Path(args.out_dir), Path(args.tar_out))
        _emit(res, as_json=bool(args.json), out_path=args.out)
        return 0 if res.get("ok") else 1

    if cmd == "verify-capsule":
        ledger = ScarLedger(args.scar_ledger) if args.scar_ledger else None
        res = CrucibleCapsuleVerifier().verify_capsule_dir(Path(args.capsule_dir), scar_ledger=ledger)
        _emit(res, as_json=bool(args.json), out_path=args.out)
        return 0 if res.get("ok") else 1

    if cmd == "verify-polyglot":
        oracle = PolyglotWizardOracle()
        res = oracle.verify_all(
            mode=str(args.mode),
            symplectic_steps=int(args.steps),
            include_mutants=True,
        )
        if args.pack_wiz_oci_dir:
            res["wiz_ir_oci_capsule"] = oracle.pack_wiz_ir_oci_capsule(args.pack_wiz_oci_dir)
        _emit(res, as_json=bool(args.json), out_path=args.out)
        return 0 if res.get("ok") else 1

    if cmd == "a2a-card":
        action = str(args.action)
        if action == "audit-traps":
            res = audit_a2a_card_traps()
        elif action == "validate":
            if not args.card_file:
                res = {"ok": False, "valid": False, "violations": ["MISSING_CARD_FILE_ARG"]}
            else:
                res = validate_peer_agent_card(Path(args.card_file))
        else:
            compat_ver = str(args.compat_version).strip() if args.compat_version else None
            if args.write_well_known:
                res = write_well_known_agent_card(Path(args.write_well_known), compat_version=compat_ver)
            else:
                card = build_crucible_agent_card(compat_version=compat_ver)
                val = validate_peer_agent_card(card)
                res = {"ok": bool(val["ok"]), "card": card, "validation": val}
        _emit(res, as_json=bool(args.json), out_path=args.out)
        return 0 if res.get("ok") else 1

    if cmd == "fuzz-smoke":
        from crucible.fuzz_atheris import run_fuzz_smoke

        res = run_fuzz_smoke(min_inputs=int(args.min_inputs))
        _emit(res, as_json=bool(args.json), out_path=args.out)
        return 0 if res.get("ok") else 1

    # self-test
    res = run_self_test()
    _emit(res, as_json=bool(args.json), out_path=args.out)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
