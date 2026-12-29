"""Zero-Port JSON-RPC 2.0 (2025-11-25) stdio MCP Server (`crucible-mcp`).

Exposes exactly 7 alphabetically sorted tools with zero network ports and allow_nan=False strict JSON:
  1. crucible_audit_meta
  2. crucible_pack_oci_capsule
  3. crucible_run_envelope
  4. crucible_verify_arch
  5. crucible_verify_code
  6. crucible_verify_math
  7. crucible_verify_polyglot_ir
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

from crucible import PROTOCOL_VERSION, SERVER_NAME, VERSION
from crucible.oracles.arch_oracle import ArchCrucibleOracle
from crucible.oracles.math_oracle import MathCrucibleOracle
from crucible.oracles.meta_oracle import MetaCrucibleOracle
from crucible.oracles.polyglot_wizard_oracle import PolyglotWizardOracle
from crucible.protocol import (
    CrucibleCapsuleBundler,
    CrucibleCapsuleVerifier,
    DiscoveryEnvelope,
    ScarLedger,
)
from crucible.scrubber import strict_json_dumps, strict_json_loads

CRUCIBLE_TOOL_NAMES: list[str] = [
    "crucible_audit_meta",
    "crucible_pack_oci_capsule",
    "crucible_run_envelope",
    "crucible_verify_arch",
    "crucible_verify_code",
    "crucible_verify_math",
    "crucible_verify_polyglot_ir",
]

_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "crucible_audit_meta",
        "description": "Run META-CRUCIBLE: META-01 LSB metric degeneracy, META-02 causal tie-breaker J(u*), or META-03 operator-graph isomorphism.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["META-01", "META-02", "META-03"], "default": "META-01"},
                "values": {"type": "array", "items": {"type": "number"}},
                "lsb_step": {"type": "number", "default": 0.01},
                "jitter_amplitude": {"type": "number", "default": 0.002},
                "candidates": {"type": "array", "items": {"type": "object"}},
                "graph_a": {"type": "object"},
                "graph_b": {"type": "object"},
            },
        },
    },
    {
        "name": "crucible_pack_oci_capsule",
        "description": "Pack and optionally verify a PIN-06B OCI v1.1 + Iroh BLAKE3 epistemic capsule.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["CONJECTURE_PROOF", "FISHER_TORTURE_CHALLENGE", "VOL2_COUNTEREXAMPLE_WITNESS"]},
                "capsule_id": {"type": "string"},
                "payload": {"type": "object"},
                "out_dir": {"type": "string"},
                "claimed_taint_level": {"type": "integer", "default": 3},
                "verify_after_pack": {"type": "boolean", "default": True},
            },
            "required": ["kind", "capsule_id", "payload"],
        },
    },
    {
        "name": "crucible_run_envelope",
        "description": "Execute the 6-Stage DiscoveryEnvelope (STAGE_0..STAGE_5) across MATH, CODE, ARCH, META, or WIZARD.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "enum": ["MATH", "CODE", "ARCH", "META", "WIZARD"]},
                "claim_id": {"type": "string"},
                "payload": {"type": "object"},
                "scar_ledger_path": {"type": "string"},
            },
            "required": ["domain", "claim_id", "payload"],
        },
    },
    {
        "name": "crucible_verify_arch",
        "description": "Run ARCH-CRUCIBLE Z3/Python directed topology verification or 5-trap sabotage audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "audit_traps": {"type": "boolean", "default": False},
                "topology": {"type": "object"},
            },
        },
    },
    {
        "name": "crucible_verify_code",
        "description": "Run CODE-CRUCIBLE Hypothesis equivalence fuzzer, AST mutation kill, OLS Big-O scaling, and tracemalloc gate.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "reference_source": {"type": "string"},
                "candidate_source": {"type": "string"},
                "fn_name": {"type": "string"},
                "input_kind": {"type": "string", "default": "int_list"},
                "max_big_o_exponent": {"type": "number", "default": 1.45},
                "max_retained_bytes": {"type": "integer", "default": 1024},
            },
            "required": ["reference_source", "candidate_source", "fn_name"],
        },
    },
    {
        "name": "crucible_verify_math",
        "description": "Run MATH-CRUCIBLE Z3 QF_NIA/QF_NRA negation proof, boundary probes, symmetric MDL, mutant kill, and Newton residual.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "lhs_expr": {"type": "string"},
                "rhs_expr": {"type": "string"},
                "precondition_expr": {"type": "string", "default": "True"},
                "domain": {"type": "string", "enum": ["INT", "REAL"], "default": "INT"},
            },
            "required": ["lhs_expr", "rhs_expr"],
        },
    },
    {
        "name": "crucible_verify_polyglot_ir",
        "description": "Run WIZARD-CRUCIBLE Z3 QF_BV verification for Q16.16 RNE odd-symmetry, 4x16 SWAR carry-masking, and Bennett symplectic reversibility.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["ALL", "Q16_16_RNE", "SWAR_4X16", "BENNETT_SYMPLECTIC", "MUTANT_KILL"],
                    "default": "ALL",
                },
                "symplectic_steps": {"type": "integer", "default": 256},
                "include_mutants": {"type": "boolean", "default": True},
            },
        },
    },
]


class CrucibleMcpService:
    """In-process dispatcher for the 7 sorted Crucible MCP tools."""

    def list_tools(self) -> list[dict[str, Any]]:
        return list(_TOOL_SCHEMAS)

    def call_tool(self, name: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
        args = dict(arguments or {})
        if name == "crucible_audit_meta":
            oracle = MetaCrucibleOracle()
            mode = str(args.get("mode") or "META-01").strip().upper()
            if mode == "META-02":
                return oracle.optimize_causal_tie_breaker(
                    candidates=args.get("candidates") or [],
                    weights=args.get("weights"),
                )
            if mode == "META-03":
                return oracle.find_operator_graph_isomorphism(
                    args.get("graph_a") or {},
                    args.get("graph_b") or {},
                )
            return oracle.audit_metric_degeneracy(
                values=args.get("values") or [0.0, 0.25, 0.5, 0.75, 1.0, 1.25],
                lsb_step=float(args.get("lsb_step", 0.01)),
                jitter_amplitude=float(args.get("jitter_amplitude", 0.002)),
            )

        if name == "crucible_pack_oci_capsule":
            bundler = CrucibleCapsuleBundler()
            out_dir_arg = args.get("out_dir")
            verify_after = bool(args.get("verify_after_pack", True))
            if out_dir_arg:
                packed = bundler.pack_capsule_dir(
                    kind=str(args["kind"]),
                    capsule_id=str(args["capsule_id"]),
                    payload=args["payload"],
                    out_dir=Path(str(out_dir_arg)),
                    claimed_taint_level=int(args.get("claimed_taint_level", 3)),
                )
                if verify_after:
                    packed["verification"] = CrucibleCapsuleVerifier().verify_capsule_dir(Path(str(out_dir_arg)))
                return packed
            with tempfile.TemporaryDirectory(prefix="crucible_mcp_cap_") as td:
                cdir = Path(td) / "capsule"
                packed = bundler.pack_capsule_dir(
                    kind=str(args["kind"]),
                    capsule_id=str(args["capsule_id"]),
                    payload=args["payload"],
                    out_dir=cdir,
                    claimed_taint_level=int(args.get("claimed_taint_level", 3)),
                )
                if verify_after:
                    packed["verification"] = CrucibleCapsuleVerifier().verify_capsule_dir(cdir)
                return packed

        if name == "crucible_run_envelope":
            ledger = ScarLedger(args["scar_ledger_path"]) if args.get("scar_ledger_path") else None
            return DiscoveryEnvelope(
                domain=str(args["domain"]),
                claim_id=str(args["claim_id"]),
                payload=dict(args.get("payload") or {}),
            ).execute(scar_ledger=ledger)

        if name == "crucible_verify_arch":
            oracle = ArchCrucibleOracle()
            if bool(args.get("audit_traps", False)) or not args.get("topology"):
                return oracle.audit_sabotage_traps()
            return oracle.verify_topology_dict(args["topology"])

        if name == "crucible_verify_code":
            from crucible.oracles.code_oracle import CodeCrucibleOracle

            return CodeCrucibleOracle().verify_candidate(
                reference_source=str(args["reference_source"]),
                candidate_source=str(args["candidate_source"]),
                fn_name=str(args["fn_name"]),
                input_kind=str(args.get("input_kind", "int_list")),
                max_big_o_exponent=float(args.get("max_big_o_exponent", 1.45)),
                max_retained_bytes=int(args.get("max_retained_bytes", 1024)),
            )

        if name == "crucible_verify_math":
            return MathCrucibleOracle().verify_conjecture(
                lhs_expr=str(args["lhs_expr"]),
                rhs_expr=str(args["rhs_expr"]),
                precondition_expr=str(args.get("precondition_expr", "True")),
                domain=str(args.get("domain", "INT")),
            )

        if name == "crucible_verify_polyglot_ir":
            return PolyglotWizardOracle().verify_all(
                mode=str(args.get("mode", "ALL")),
                symplectic_steps=int(args.get("symplectic_steps", 256)),
                include_mutants=bool(args.get("include_mutants", True)),
            )

        raise KeyError(f"Unknown tool: {name!r}")


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": int(code), "message": str(message)}}


def handle_jsonrpc_message(
    msg: Mapping[str, Any],
    service: CrucibleMcpService | None = None,
) -> dict[str, Any] | None:
    """Dispatch a single JSON-RPC 2.0 MCP message (2025-11-25)."""
    svc = service if service is not None else CrucibleMcpService()
    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params") if isinstance(msg.get("params"), Mapping) else {}

    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": VERSION},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": svc.list_tools()}}
    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments") if isinstance(params.get("arguments"), Mapping) else {}
        try:
            out = svc.call_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": strict_json_dumps(out)}],
                    "structuredContent": out,
                    "isError": False,
                },
            }
        except KeyError as exc:
            return _jsonrpc_error(req_id, -32601, str(exc))
        except Exception as exc:
            return _jsonrpc_error(req_id, -32603, str(exc))
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method!r}")


def run_stdio_server(service: CrucibleMcpService | None = None) -> int:
    """Serve newline-delimited JSON-RPC 2.0 MCP traffic over stdin/stdout (zero ports)."""
    svc = service if service is not None else CrucibleMcpService()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = strict_json_loads(line)
        except Exception as exc:
            sys.stdout.write(strict_json_dumps(_jsonrpc_error(None, -32700, f"Parse error: {exc}")) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_jsonrpc_message(req, svc)
        if resp is not None:
            sys.stdout.write(strict_json_dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


def run_smoke() -> int:
    """Run hermetic zero-port MCP smoke check across initialize, tools/list, and tool calls."""
    svc = CrucibleMcpService()
    init_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, svc)
    list_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, svc)
    assert init_resp is not None and init_resp["result"]["protocolVersion"] == PROTOCOL_VERSION
    assert init_resp["result"]["serverInfo"]["name"] == SERVER_NAME
    assert init_resp["result"]["serverInfo"]["version"] == VERSION
    assert list_resp is not None
    names = [t["name"] for t in list_resp["result"]["tools"]]
    assert names == sorted(names) == CRUCIBLE_TOOL_NAMES and len(names) == 7

    math_call = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "crucible_verify_math",
                "arguments": {
                    "lhs_expr": "(n * n * (n + 3)) - ((n - 1) * ((n + 2) ** 2))",
                    "rhs_expr": "4",
                    "precondition_expr": "n >= 1",
                    "domain": "INT",
                },
            },
        },
        svc,
    )
    assert math_call is not None and math_call["result"]["structuredContent"]["ok"] is True

    arch_call = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "crucible_verify_arch", "arguments": {"audit_traps": True}},
        },
        svc,
    )
    assert arch_call is not None and arch_call["result"]["structuredContent"]["ok"] is True
    traps = arch_call["result"]["structuredContent"]["traps_caught"]

    cap_call = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "crucible_pack_oci_capsule",
                "arguments": {
                    "kind": "CONJECTURE_PROOF",
                    "capsule_id": "CRUC-MCP-SMOKE",
                    "payload": {"lhs_expr": "(a + b)**2", "rhs_expr": "a**2 + 2*a*b + b**2"},
                    "claimed_taint_level": 0,
                    "verify_after_pack": True,
                },
            },
        },
        svc,
    )
    assert cap_call is not None and cap_call["result"]["structuredContent"]["verification"]["taint_out"] == 0

    wiz_call = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "crucible_verify_polyglot_ir",
                "arguments": {"mode": "ALL", "symplectic_steps": 256, "include_mutants": True},
            },
        },
        svc,
    )
    assert wiz_call is not None
    wiz_out = wiz_call["result"]["structuredContent"]
    assert wiz_out["ok"] is True and wiz_out["mutant_kill_ratio"] == 1.0

    print(
        f"SMOKE_OK {SERVER_NAME} {PROTOCOL_VERSION} {len(names)} "
        f"version={VERSION} arch_traps={traps}/5 wizard_ok={wiz_out['ok']}"
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="crucible-mcp", description="Project Crucible Zero-Port stdio MCP Server")
    parser.add_argument("--smoke", action="store_true", help="Run hermetic MCP protocol & 7-tool smoke verification")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.smoke:
        return run_smoke()
    return run_stdio_server()


if __name__ == "__main__":
    raise SystemExit(main())
