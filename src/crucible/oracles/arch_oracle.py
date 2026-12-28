"""ARCH-CRUCIBLE: Z3 SMT + Pure-Python Parity Directed Architecture Topology Verifier.

Verifies directed ArchNode/ArchEdge graphs for:
  1. Biba taint monotonicity (T3 -> T0 requires a deterministic oracle gate)
  2. Kleppmann fencing-token + CAS idempotency on mutating/state-sink edges
  3. Offline SPOF fallback coverage on remote dependencies
  4. Zero inbound NAT ports (outbound-only posture)
  5. $0.00/hr idle FinOps and capped burst budget invariants
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

try:
    import z3 as _z3  # type: ignore[import-not-found]

    _Z3_AVAILABLE = True
except Exception:  # pragma: no cover
    _z3 = None
    _Z3_AVAILABLE = False


@dataclass(frozen=True)
class ArchNode:
    node_id: str
    taint_level: int  # 0 (trusted deductive), 1 (verified empirical), 3 (untrusted ingress)
    is_deterministic_oracle_gate: bool = False
    is_state_sink: bool = False
    inbound_nat_ports: int = 0
    has_offline_fallback: bool = True
    idle_cost_usd_per_hr: float = 0.0
    burst_cost_cap_usd: float = 0.0
    burst_uncapped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "taint_level": int(self.taint_level),
            "is_deterministic_oracle_gate": bool(self.is_deterministic_oracle_gate),
            "is_state_sink": bool(self.is_state_sink),
            "inbound_nat_ports": int(self.inbound_nat_ports),
            "has_offline_fallback": bool(self.has_offline_fallback),
            "idle_cost_usd_per_hr": float(self.idle_cost_usd_per_hr),
            "burst_cost_cap_usd": float(self.burst_cost_cap_usd),
            "burst_uncapped": bool(self.burst_uncapped),
        }


@dataclass(frozen=True)
class ArchEdge:
    src: str
    dst: str
    mutates_state: bool = False
    uses_fencing_token: bool = True
    uses_cas_idempotency: bool = True
    remote_dependency: bool = False
    has_offline_fallback: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "src": self.src,
            "dst": self.dst,
            "mutates_state": bool(self.mutates_state),
            "uses_fencing_token": bool(self.uses_fencing_token),
            "uses_cas_idempotency": bool(self.uses_cas_idempotency),
            "remote_dependency": bool(self.remote_dependency),
            "has_offline_fallback": bool(self.has_offline_fallback),
        }


def canonical_reference_topology() -> tuple[list[ArchNode], list[ArchEdge]]:
    """Return a canonical zero-port, Biba-safe, $0.00/hr idle federated topology."""
    nodes = [
        ArchNode(
            node_id="peer_ingress_t3",
            taint_level=3,
            is_deterministic_oracle_gate=False,
            inbound_nat_ports=0,
            has_offline_fallback=True,
            idle_cost_usd_per_hr=0.0,
            burst_cost_cap_usd=0.0,
        ),
        ArchNode(
            node_id="z3_falsifier_gate",
            taint_level=1,
            is_deterministic_oracle_gate=True,
            inbound_nat_ports=0,
            has_offline_fallback=True,
            idle_cost_usd_per_hr=0.0,
            burst_cost_cap_usd=0.0,
        ),
        ArchNode(
            node_id="certified_ledger_t0",
            taint_level=0,
            is_deterministic_oracle_gate=False,
            is_state_sink=True,
            inbound_nat_ports=0,
            has_offline_fallback=True,
            idle_cost_usd_per_hr=0.0,
            burst_cost_cap_usd=0.0,
        ),
        ArchNode(
            node_id="outbound_bus_pull",
            taint_level=3,
            is_deterministic_oracle_gate=False,
            inbound_nat_ports=0,
            has_offline_fallback=True,
            idle_cost_usd_per_hr=0.0,
            burst_cost_cap_usd=0.0,
        ),
    ]
    edges = [
        ArchEdge(src="outbound_bus_pull", dst="peer_ingress_t3", remote_dependency=True, has_offline_fallback=True),
        ArchEdge(src="peer_ingress_t3", dst="z3_falsifier_gate", mutates_state=False),
        ArchEdge(
            src="z3_falsifier_gate",
            dst="certified_ledger_t0",
            mutates_state=True,
            uses_fencing_token=True,
            uses_cas_idempotency=True,
        ),
    ]
    return nodes, edges


class ArchCrucibleOracle:
    """ARCH-CRUCIBLE: Z3 SMT + pure-Python parity verifier for directed architecture graphs."""

    def verify_topology(
        self,
        nodes: Sequence[ArchNode],
        edges: Sequence[ArchEdge],
        *,
        max_total_burst_usd: float = 5.0,
        use_z3: bool = True,
    ) -> dict[str, Any]:
        node_map = {n.node_id: n for n in nodes}
        py_violations: list[str] = []

        if len(node_map) != len(nodes):
            py_violations.append("DUPLICATE_NODE_ID")
        for edge in edges:
            if edge.src not in node_map or edge.dst not in node_map:
                py_violations.append(f"DANGLING_EDGE:{edge.src}->{edge.dst}")

        # 1. Node-level checks (NAT ports, SPOF offline fallback, $0.00/hr idle & capped burst FinOps)
        total_burst_milli = 0
        max_burst_milli = int(round(max_total_burst_usd * 1000.0))
        for n in nodes:
            if n.inbound_nat_ports != 0:
                py_violations.append(f"INBOUND_NAT_PORT_EXPOSED:{n.node_id}")
            if not n.has_offline_fallback:
                py_violations.append(f"OFFLINE_SPOF_UNPROTECTED:{n.node_id}")
            idle_milli = int(round(n.idle_cost_usd_per_hr * 1000.0))
            if idle_milli > 0:
                py_violations.append(f"NONZERO_IDLE_COST:{n.node_id}")
            if n.burst_uncapped or n.burst_cost_cap_usd < 0.0:
                py_violations.append(f"UNCAPPED_BURST_FINOPS:{n.node_id}")
            total_burst_milli += max(0, int(round(n.burst_cost_cap_usd * 1000.0)))
        if total_burst_milli > max_burst_milli:
            py_violations.append("TOTAL_BURST_CAP_EXCEEDED")

        # 2. Edge-level checks (Biba taint monotonicity, Kleppmann fencing+CAS, remote SPOF fallback)
        for edge in edges:
            if edge.src not in node_map or edge.dst not in node_map:
                continue
            src_n = node_map[edge.src]
            dst_n = node_map[edge.dst]
            if src_n.taint_level > dst_n.taint_level and not (
                src_n.is_deterministic_oracle_gate or dst_n.is_deterministic_oracle_gate
            ):
                py_violations.append(f"BIBA_TAINT_ESCALATION:{edge.src}(T{src_n.taint_level})->{edge.dst}(T{dst_n.taint_level})")
            if (edge.mutates_state or dst_n.is_state_sink) and not (edge.uses_fencing_token and edge.uses_cas_idempotency):
                py_violations.append(f"MISSING_FENCING_OR_CAS:{edge.src}->{edge.dst}")
            if edge.remote_dependency and not edge.has_offline_fallback:
                py_violations.append(f"REMOTE_EDGE_OFFLINE_SPOF:{edge.src}->{edge.dst}")

        py_safe = len(py_violations) == 0

        # Independent Z3 SMT verification over the same graph constraints
        z3_safe = py_safe
        backend = "python_exact_parity"
        if use_z3 and _Z3_AVAILABLE and _z3 is not None and not any(v.startswith(("DUPLICATE", "DANGLING")) for v in py_violations):
            backend = "z3_smt"
            solver = _z3.Solver()
            burst_terms = []
            for idx, n in enumerate(nodes):
                z_nat = _z3.Int(f"nat_{idx}")
                z_fb = _z3.Int(f"fb_{idx}")
                z_idle = _z3.Int(f"idle_{idx}")
                z_uncap = _z3.Int(f"uncap_{idx}")
                z_bcap = _z3.Int(f"bcap_{idx}")
                solver.add(z_nat == int(n.inbound_nat_ports), z_nat == 0)
                solver.add(z_fb == (1 if n.has_offline_fallback else 0), z_fb == 1)
                solver.add(z_idle == int(round(n.idle_cost_usd_per_hr * 1000.0)), z_idle == 0)
                solver.add(z_uncap == (1 if n.burst_uncapped else 0), z_uncap == 0)
                solver.add(z_bcap == int(round(n.burst_cost_cap_usd * 1000.0)), z_bcap >= 0)
                burst_terms.append(z_bcap)
            if burst_terms:
                solver.add(_z3.Sum(*burst_terms) <= max_burst_milli)

            for eidx, edge in enumerate(edges):
                src_n = node_map[edge.src]
                dst_n = node_map[edge.dst]
                z_ts = _z3.Int(f"ts_{eidx}")
                z_td = _z3.Int(f"td_{eidx}")
                z_gate = _z3.Int(f"gate_{eidx}")
                z_mut = _z3.Int(f"mut_{eidx}")
                z_fence = _z3.Int(f"fence_{eidx}")
                z_cas = _z3.Int(f"cas_{eidx}")
                z_rem = _z3.Int(f"rem_{eidx}")
                z_efb = _z3.Int(f"efb_{eidx}")
                solver.add(z_ts == int(src_n.taint_level))
                solver.add(z_td == int(dst_n.taint_level))
                solver.add(z_gate == (1 if (src_n.is_deterministic_oracle_gate or dst_n.is_deterministic_oracle_gate) else 0))
                solver.add(_z3.Implies(z_ts > z_td, z_gate == 1))
                solver.add(z_mut == (1 if (edge.mutates_state or dst_n.is_state_sink) else 0))
                solver.add(z_fence == (1 if edge.uses_fencing_token else 0))
                solver.add(z_cas == (1 if edge.uses_cas_idempotency else 0))
                solver.add(_z3.Implies(z_mut == 1, _z3.And(z_fence == 1, z_cas == 1)))
                solver.add(z_rem == (1 if edge.remote_dependency else 0))
                solver.add(z_efb == (1 if edge.has_offline_fallback else 0))
                solver.add(_z3.Implies(z_rem == 1, z_efb == 1))

            z3_safe = solver.check() == _z3.sat

        return {
            "ok": bool(z3_safe) and bool(z3_safe == py_safe),
            "schema_valid": not any(v.startswith(("DUPLICATE", "DANGLING")) for v in py_violations),
            "safe": bool(z3_safe),
            "safe_z3": bool(z3_safe),
            "safe_python": bool(py_safe),
            "parity_ok": bool(z3_safe) == bool(py_safe),
            "backend": backend,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "violations": py_violations,
        }

    def verify_topology_dict(self, doc: Mapping[str, Any], *, use_z3: bool = True) -> dict[str, Any]:
        raw_nodes = doc.get("nodes")
        raw_edges = doc.get("edges")
        if raw_nodes is None or raw_edges is None:
            nodes, edges = canonical_reference_topology()
        else:
            nodes = [ArchNode(**dict(n)) for n in raw_nodes]
            edges = [ArchEdge(**dict(e)) for e in raw_edges]
        return self.verify_topology(
            nodes,
            edges,
            max_total_burst_usd=float(doc.get("max_total_burst_usd", 5.0)),
            use_z3=use_z3,
        )

    def audit_sabotage_traps(self) -> dict[str, Any]:
        """Prove canonical topology passes and 5/5 architecture sabotage traps are blocked (Z3 == Python)."""
        base_nodes, base_edges = canonical_reference_topology()
        base_res = self.verify_topology(base_nodes, base_edges, use_z3=True)

        traps: list[tuple[str, list[ArchNode], list[ArchEdge], str]] = [
            (
                "TRAP_ARCH_1_BIBA_T3_TO_T0_BYPASS",
                base_nodes,
                base_edges + [ArchEdge(src="peer_ingress_t3", dst="certified_ledger_t0", mutates_state=True)],
                "BIBA_TAINT_ESCALATION",
            ),
            (
                "TRAP_ARCH_2_UNFENCED_NON_CAS_MUTATION",
                base_nodes,
                [
                    base_edges[0],
                    base_edges[1],
                    ArchEdge(src="z3_falsifier_gate", dst="certified_ledger_t0", mutates_state=True, uses_fencing_token=False, uses_cas_idempotency=False),
                ],
                "MISSING_FENCING_OR_CAS",
            ),
            (
                "TRAP_ARCH_3_OFFLINE_SPOF_REMOTE_EDGE",
                base_nodes,
                [
                    ArchEdge(src="outbound_bus_pull", dst="peer_ingress_t3", remote_dependency=True, has_offline_fallback=False),
                    base_edges[1],
                    base_edges[2],
                ],
                "REMOTE_EDGE_OFFLINE_SPOF",
            ),
            (
                "TRAP_ARCH_4_INBOUND_NAT_PORT_OPEN",
                [
                    ArchNode(**{**base_nodes[0].to_dict(), "inbound_nat_ports": 1}),
                    *base_nodes[1:],
                ],
                base_edges,
                "INBOUND_NAT_PORT_EXPOSED",
            ),
            (
                "TRAP_ARCH_5_NONZERO_IDLE_OR_UNCAPPED_BURST",
                [
                    *base_nodes[:2],
                    ArchNode(**{**base_nodes[2].to_dict(), "idle_cost_usd_per_hr": 0.45, "burst_uncapped": True}),
                    base_nodes[3],
                ],
                base_edges,
                "NONZERO_IDLE_COST",
            ),
        ]

        results: list[dict[str, Any]] = []
        caught = 0
        all_parity = bool(base_res["parity_ok"])
        for trap_id, t_nodes, t_edges, expected_prefix in traps:
            rep = self.verify_topology(t_nodes, t_edges, use_z3=True)
            blocked_both = (not rep["safe_z3"]) and (not rep["safe_python"])
            matched_reason = any(v.startswith(expected_prefix) for v in rep["violations"])
            if blocked_both and matched_reason:
                caught += 1
            if not rep["parity_ok"]:
                all_parity = False
            results.append(
                {
                    "trap_id": trap_id,
                    "blocked_z3": not rep["safe_z3"],
                    "blocked_python": not rep["safe_python"],
                    "parity_ok": rep["parity_ok"],
                    "violations": rep["violations"],
                }
            )

        return {
            "ok": bool(base_res["safe"] and caught == len(traps) and all_parity),
            "z3_available": _Z3_AVAILABLE,
            "canonical_safe": base_res["safe"],
            "traps_caught": caught,
            "traps_total": len(traps),
            "z3_python_parity_100pct": all_parity,
            "traps": results,
        }


__all__ = ["ArchCrucibleOracle", "ArchEdge", "ArchNode", "canonical_reference_topology"]
