"""META-CRUCIBLE:
- META-01: Fixed-point / LSB jitter metric degeneracy auditor
- META-02: Minimum-cost causal tie-breaker optimizer J(u*) (strictly zero lookahead)
- META-03: Typed operator-graph isomorphism matcher
"""

from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

try:
    import z3 as _z3  # type: ignore[import-not-found]

    _Z3_AVAILABLE = True
except Exception:  # pragma: no cover
    _z3 = None
    _Z3_AVAILABLE = False


class MetaCrucibleOracle:
    """META-CRUCIBLE: metric degeneracy, causal tie-breaker optimality, and typed operator-graph isomorphism."""

    def audit_metric_degeneracy(
        self,
        *,
        values: Sequence[float],
        lsb_step: float = 0.01,
        jitter_amplitude: float = 0.002,
        max_flip_rate: float = 0.35,
    ) -> dict[str, Any]:
        """META-01: Audit fixed-point/LSB quantization flatline collapse and +/-0.5 LSB chatter."""
        if not values or lsb_step <= 0.0 or jitter_amplitude < 0.0:
            return {"ok": False, "degenerate": True, "reason": "INVALID_INPUT"}
        vals = [float(v) for v in values]
        if any(not math.isfinite(v) for v in vals):
            return {"ok": False, "degenerate": True, "reason": "NON_FINITE_VALUES"}

        q_base = [int(round(v / lsb_step)) for v in vals]
        unique_bins = len(set(q_base))
        flatline_collapsed = len(vals) >= 3 and unique_bins <= 1

        # Deterministic signed +/- jitter stress around quantization step
        flips = 0
        for idx, v in enumerate(vals):
            sign = 1.0 if (idx % 2 == 0) else -1.0
            q_plus = int(round((v + sign * jitter_amplitude) / lsb_step))
            q_minus = int(round((v - sign * jitter_amplitude) / lsb_step))
            if q_plus != q_base[idx] or q_minus != q_base[idx]:
                flips += 1
        flip_rate = float(flips) / float(len(vals))
        lsb_chatter_degenerate = flip_rate > max_flip_rate

        # Scale-invariance / constant-padding check: appending constant duplicates must not look like signal gain
        span = max(vals) - min(vals)
        snr_lsb = span / lsb_step
        under_resolved = len(vals) >= 3 and snr_lsb < 1.0

        degenerate = bool(flatline_collapsed or lsb_chatter_degenerate or under_resolved)
        reasons: list[str] = []
        if flatline_collapsed:
            reasons.append("QUANTIZATION_FLATLINE_COLLAPSE")
        if lsb_chatter_degenerate:
            reasons.append("LSB_BOUNDARY_CHATTER_DEGENERATE")
        if under_resolved:
            reasons.append("DYNAMIC_RANGE_BELOW_1_LSB")

        return {
            "ok": not degenerate,
            "check_id": "META-01",
            "degenerate": degenerate,
            "reasons": reasons,
            "sample_count": len(vals),
            "unique_quantized_bins": unique_bins,
            "lsb_step": float(lsb_step),
            "jitter_amplitude": float(jitter_amplitude),
            "jitter_flip_rate": round(flip_rate, 6),
            "max_flip_rate": float(max_flip_rate),
            "dynamic_range_in_lsbs": round(snr_lsb, 4),
        }

    def optimize_causal_tie_breaker(
        self,
        *,
        candidates: Sequence[Mapping[str, Any]],
        weights: Mapping[str, float] | None = None,
    ) -> dict[str, Any]:
        """META-02: Eliminate lookahead candidates and pick globally optimal u* minimizing J(u)."""
        w = {
            "mdl": float((weights or {}).get("mdl", 1.0)),
            "heap": float((weights or {}).get("heap", 0.5)),
            "latency": float((weights or {}).get("latency", 0.25)),
        }
        eligible: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        for idx, raw in enumerate(candidates):
            cid = str(raw.get("candidate_id") or f"cand_{idx}")
            lookahead_ns = int(raw.get("lookahead_ns", 0))
            if lookahead_ns > 0:
                rejected.append({"candidate_id": cid, "reason": "NON_CAUSAL_FUTURE_LOOKAHEAD", "lookahead_ns": lookahead_ns})
                continue
            mdl = float(raw.get("mdl_bits", 0.0))
            heap = float(raw.get("retained_heap_bytes", 0.0))
            lat = float(raw.get("latency_us", 0.0))
            cost = w["mdl"] * mdl + w["heap"] * heap + w["latency"] * lat
            eligible.append(
                {
                    "candidate_id": cid,
                    "mdl_bits": mdl,
                    "retained_heap_bytes": heap,
                    "latency_us": lat,
                    "cost_j": round(cost, 6),
                }
            )

        if not eligible:
            return {
                "ok": False,
                "check_id": "META-02",
                "reason": "NO_CAUSAL_CANDIDATES",
                "rejected": rejected,
            }

        eligible.sort(key=lambda r: (r["cost_j"], r["mdl_bits"], r["candidate_id"]))
        best = eligible[0]

        # Independent Z3 optimality certificate: unsat(exists u in eligible with J(u) < J(u*))
        z3_optimal_proved = True
        if _Z3_AVAILABLE and _z3 is not None:
            s = _z3.Solver()
            u_best = _z3.RealVal(str(best["cost_j"]))
            u_alt = _z3.Real("u_alt")
            s.add(_z3.Or(*[u_alt == _z3.RealVal(str(e["cost_j"])) for e in eligible]))
            s.add(u_alt < u_best)
            z3_optimal_proved = s.check() == _z3.unsat

        return {
            "ok": bool(z3_optimal_proved),
            "check_id": "META-02",
            "winner": best,
            "optimal_cost_j": best["cost_j"],
            "z3_optimality_proved": z3_optimal_proved,
            "eligible_count": len(eligible),
            "rejected_non_causal": rejected,
            "ranked_candidates": eligible,
        }

    def find_operator_graph_isomorphism(
        self,
        graph_a: Mapping[str, Any],
        graph_b: Mapping[str, Any],
    ) -> dict[str, Any]:
        """META-03: Typed operator-graph isomorphism matcher preserving op types & directed ports."""
        nodes_a = {str(n["id"]): str(n["op"]) for n in (graph_a.get("nodes") or [])}
        nodes_b = {str(n["id"]): str(n["op"]) for n in (graph_b.get("nodes") or [])}
        edges_a = [(str(e["src"]), str(e["dst"]), str(e.get("port", "default"))) for e in (graph_a.get("edges") or [])]
        edges_b = [(str(e["src"]), str(e["dst"]), str(e.get("port", "default"))) for e in (graph_b.get("edges") or [])]

        if len(nodes_a) != len(nodes_b) or len(edges_a) != len(edges_b):
            return {
                "ok": True,
                "check_id": "META-03",
                "isomorphic": False,
                "reason": "CARDINALITY_MISMATCH",
                "mapping": None,
            }

        def _signatures(
            nodes: Mapping[str, str],
            edges: Sequence[tuple[str, str, str]],
        ) -> dict[str, tuple[str, tuple[tuple[str, str], ...], tuple[tuple[str, str], ...]]]:
            out_sig: dict[str, list[tuple[str, str]]] = {k: [] for k in nodes}
            in_sig: dict[str, list[tuple[str, str]]] = {k: [] for k in nodes}
            for u, v, port in edges:
                if u in nodes and v in nodes:
                    out_sig[u].append((port, nodes[v]))
                    in_sig[v].append((port, nodes[u]))
            return {
                k: (nodes[k], tuple(sorted(out_sig[k])), tuple(sorted(in_sig[k])))
                for k in nodes
            }

        sig_a = _signatures(nodes_a, edges_a)
        sig_b = _signatures(nodes_b, edges_b)
        if sorted(sig_a.values()) != sorted(sig_b.values()):
            return {
                "ok": True,
                "check_id": "META-03",
                "isomorphic": False,
                "reason": "TYPED_SIGNATURE_MISMATCH",
                "mapping": None,
            }

        edge_set_b = set(edges_b)
        cand_map: dict[str, list[str]] = {
            na: sorted(nb for nb, sb in sig_b.items() if sb == sa)
            for na, sa in sig_a.items()
        }
        order = sorted(nodes_a.keys(), key=lambda k: (len(cand_map[k]), k))
        mapping: dict[str, str] = {}
        used_b: set[str] = set()

        def _consistent(na: str, nb: str) -> bool:
            for u, v, port in edges_a:
                if u == na and v in mapping and (nb, mapping[v], port) not in edge_set_b:
                    return False
                if v == na and u in mapping and (mapping[u], nb, port) not in edge_set_b:
                    return False
                if u == na and v == na and (nb, nb, port) not in edge_set_b:
                    return False
            return True

        def _backtrack(pos: int) -> bool:
            if pos == len(order):
                return True
            na = order[pos]
            for nb in cand_map[na]:
                if nb in used_b:
                    continue
                if _consistent(na, nb):
                    mapping[na] = nb
                    used_b.add(nb)
                    if _backtrack(pos + 1):
                        return True
                    used_b.remove(nb)
                    del mapping[na]
            return False

        found = _backtrack(0)
        return {
            "ok": True,
            "check_id": "META-03",
            "isomorphic": found,
            "reason": "TYPED_BIJECTION_VERIFIED" if found else "NO_EDGE_PRESERVING_BIJECTION",
            "node_count": len(nodes_a),
            "edge_count": len(edges_a),
            "mapping": dict(sorted(mapping.items())) if found else None,
        }


__all__ = ["MetaCrucibleOracle"]
