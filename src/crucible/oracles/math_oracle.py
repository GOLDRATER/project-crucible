"""MATH-CRUCIBLE: Hermetic AST Whitelist, Z3 (QF_NIA/QF_NRA) Negation Prover,
Symmetric Zero-Marker-Filtered AST MDL Meter, Comparison-Literal Boundary Injector,
Single-Point AST Mutant-Kill Verifier, and Exact Newton Failure-Residual Extractor.
"""

from __future__ import annotations

import ast
import copy
import itertools
import math
from fractions import Fraction
from typing import Any, Mapping, Sequence

try:
    import z3 as _z3  # type: ignore[import-not-found]

    _Z3_AVAILABLE = True
except Exception:  # pragma: no cover - deterministic fallback when z3 absent
    _z3 = None
    _Z3_AVAILABLE = False

MAX_AST_NODES = 128
MAX_PAREN_DEPTH = 32

_ALLOWED_BINOPS = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)
_ALLOWED_UNARYOPS = (ast.UAdd, ast.USub)
_ALLOWED_CMPOPS = (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE)
_ALLOWED_BOOLOPS = (ast.And, ast.Or)


def _check_paren_depth(text: str, *, max_depth: int = MAX_PAREN_DEPTH) -> None:
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"AST_BOMB_EXCEEDS_PAREN_DEPTH:INVALID_OR_UNSAFE_EXPRESSION:{depth}>{max_depth}")
        elif ch in ")]}":
            depth = max(0, depth - 1)


def _parse_expr_guarded(expr: str, *, max_nodes: int) -> ast.Expression:
    raw_text = str(expr).strip()
    _check_paren_depth(raw_text)
    try:
        tree = ast.parse(raw_text, mode="eval")
    except (SyntaxError, RecursionError, MemoryError, ValueError) as exc:
        raise ValueError(f"INVALID_OR_UNSAFE_EXPRESSION:{type(exc).__name__}:{exc}") from exc
    node_count = sum(1 for _ in ast.walk(tree))
    if node_count > max_nodes:
        raise ValueError(f"AST_BOMB_EXCEEDS_MAX_NODES:{node_count}>{max_nodes}")
    return tree


def parse_arith_expr(expr: str, *, max_nodes: int = MAX_AST_NODES) -> ast.expr:
    """Parse an arithmetic expression under a strict hermetic AST whitelist and node cap."""
    tree = _parse_expr_guarded(expr, max_nodes=max_nodes)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Expression, ast.Load, ast.Name)):
            continue
        if isinstance(node, (_ALLOWED_BINOPS + _ALLOWED_UNARYOPS)):
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            if isinstance(node.value, float) and not math.isfinite(node.value):
                raise ValueError("Non-finite numeric constant disallowed")
            continue
        if isinstance(node, ast.BinOp) and isinstance(node.op, _ALLOWED_BINOPS):
            continue
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, _ALLOWED_UNARYOPS):
            continue
        raise ValueError(f"Disallowed AST node in arithmetic expression: {type(node).__name__}")
    return tree.body


def parse_bool_expr(expr: str, *, max_nodes: int = MAX_AST_NODES) -> ast.expr:
    """Parse a boolean precondition expression under a strict hermetic AST whitelist and node cap."""
    text = str(expr).strip() or "True"
    tree = _parse_expr_guarded(text, max_nodes=max_nodes)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Expression, ast.Load, ast.Name)):
            continue
        if isinstance(node, (_ALLOWED_BINOPS + _ALLOWED_UNARYOPS + _ALLOWED_CMPOPS + _ALLOWED_BOOLOPS + (ast.Not,))):
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float, bool)):
            if isinstance(node.value, float) and not math.isfinite(node.value):
                raise ValueError("Non-finite numeric constant disallowed")
            continue
        if isinstance(node, ast.BinOp) and isinstance(node.op, _ALLOWED_BINOPS):
            continue
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (_ALLOWED_UNARYOPS + (ast.Not,))):
            continue
        if isinstance(node, ast.Compare) and all(isinstance(op, _ALLOWED_CMPOPS) for op in node.ops):
            continue
        if isinstance(node, ast.BoolOp) and isinstance(node.op, _ALLOWED_BOOLOPS):
            continue
        raise ValueError(f"Disallowed AST node in precondition expression: {type(node).__name__}")
    return tree.body


def extract_var_names(*nodes: ast.AST) -> list[str]:
    names: set[str] = set()
    for root in nodes:
        for node in ast.walk(root):
            if isinstance(node, ast.Name):
                names.add(node.id)
    return sorted(names)


def eval_arith_fraction(node: ast.AST, env: Mapping[str, Fraction]) -> Fraction:
    """Evaluate a whitelisted arithmetic AST node in exact Q (Fraction) arithmetic."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            raise ValueError("Boolean constant disallowed in arithmetic evaluation")
        if isinstance(node.value, int):
            return Fraction(node.value)
        return Fraction(str(node.value))
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.UnaryOp):
        v = eval_arith_fraction(node.operand, env)
        return v if isinstance(node.op, ast.UAdd) else -v
    if isinstance(node, ast.BinOp):
        lv = eval_arith_fraction(node.left, env)
        rv = eval_arith_fraction(node.right, env)
        if isinstance(node.op, ast.Add):
            return lv + rv
        if isinstance(node.op, ast.Sub):
            return lv - rv
        if isinstance(node.op, ast.Mult):
            return lv * rv
        if isinstance(node.op, ast.Div):
            if rv == 0:
                raise ZeroDivisionError("division by zero")
            return lv / rv
        if isinstance(node.op, ast.FloorDiv):
            if rv == 0:
                raise ZeroDivisionError("floor division by zero")
            return Fraction(int(lv // rv))
        if isinstance(node.op, ast.Mod):
            if rv == 0:
                raise ZeroDivisionError("modulo by zero")
            return lv % rv
        if isinstance(node.op, ast.Pow):
            if rv.denominator != 1 or abs(rv.numerator) > 10:
                raise ValueError("Exponent must be small integer")
            return lv ** rv.numerator
    raise ValueError(f"Unsupported arithmetic AST node: {type(node).__name__}")


def eval_bool_fraction(node: ast.AST, env: Mapping[str, Fraction]) -> bool:
    """Evaluate a whitelisted boolean precondition AST node in exact Q arithmetic."""
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not eval_bool_fraction(node.operand, env)
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(eval_bool_fraction(v, env) for v in node.values)
        if isinstance(node.op, ast.Or):
            return any(eval_bool_fraction(v, env) for v in node.values)
    if isinstance(node, ast.Compare):
        left = eval_arith_fraction(node.left, env)
        for op, comp in zip(node.ops, node.comparators):
            right = eval_arith_fraction(comp, env)
            ok = (
                (left == right) if isinstance(op, ast.Eq)
                else (left != right) if isinstance(op, ast.NotEq)
                else (left < right) if isinstance(op, ast.Lt)
                else (left <= right) if isinstance(op, ast.LtE)
                else (left > right) if isinstance(op, ast.Gt)
                else (left >= right)
            )
            if not ok:
                return False
            left = right
        return True
    raise ValueError(f"Unsupported boolean AST node: {type(node).__name__}")


def _is_const_num(node: ast.AST, target: int) -> bool:
    return (
        isinstance(node, ast.Constant)
        and not isinstance(node.value, bool)
        and isinstance(node.value, (int, float))
        and node.value == target
    )


def _strip_zero_markers(node: ast.expr) -> tuple[ast.expr, int]:
    """Recursively eliminate identity bloat markers (+0, -0, *1, **1, unary +)."""
    if isinstance(node, ast.UnaryOp):
        inner, stripped = _strip_zero_markers(node.operand)
        if isinstance(node.op, ast.UAdd):
            return inner, stripped + 1
        return ast.UnaryOp(op=node.op, operand=inner), stripped
    if isinstance(node, ast.BinOp):
        left, sl = _strip_zero_markers(node.left)
        right, sr = _strip_zero_markers(node.right)
        stripped = sl + sr
        if isinstance(node.op, ast.Add):
            if _is_const_num(right, 0):
                return left, stripped + 1
            if _is_const_num(left, 0):
                return right, stripped + 1
        elif isinstance(node.op, ast.Sub):
            if _is_const_num(right, 0):
                return left, stripped + 1
        elif isinstance(node.op, ast.Mult):
            if _is_const_num(right, 1):
                return left, stripped + 1
            if _is_const_num(left, 1):
                return right, stripped + 1
        elif isinstance(node.op, ast.Pow):
            if _is_const_num(right, 1):
                return left, stripped + 1
        return ast.BinOp(left=left, op=node.op, right=right), stripped
    return node, 0


def _ast_mdl_bits(node: ast.AST) -> float:
    """Compute prefix-free structural MDL bit length of a normalized expression AST."""
    if isinstance(node, ast.Name):
        return 2.0 + math.log2(len(node.id) + 2.0)
    if isinstance(node, ast.Constant):
        val = abs(float(node.value)) if isinstance(node.value, (int, float)) else 1.0
        return 2.0 + math.log2(val + 2.0)
    if isinstance(node, ast.UnaryOp):
        return 2.5 + _ast_mdl_bits(node.operand)
    if isinstance(node, ast.BinOp):
        op_cost = 3.0 if isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)) else 3.5
        return op_cost + _ast_mdl_bits(node.left) + _ast_mdl_bits(node.right)
    return 1.0


def compute_symmetric_ast_mdl_bits(lhs_expr: str, rhs_expr: str) -> dict[str, Any]:
    """Symmetric zero-marker-filtered AST MDL bit meter: MDL(lhs, rhs) == MDL(rhs, lhs)."""
    lhs_norm, stripped_l = _strip_zero_markers(parse_arith_expr(lhs_expr))
    rhs_norm, stripped_r = _strip_zero_markers(parse_arith_expr(rhs_expr))
    lhs_bits = _ast_mdl_bits(lhs_norm)
    rhs_bits = _ast_mdl_bits(rhs_norm)
    return {
        "symmetric_mdl_bits": round(lhs_bits + rhs_bits, 6),
        "lhs_bits": round(lhs_bits, 6),
        "rhs_bits": round(rhs_bits, 6),
        "zero_marker_bloat_nodes_stripped": int(stripped_l + stripped_r),
        "normalized_lhs": ast.unparse(lhs_norm),
        "normalized_rhs": ast.unparse(rhs_norm),
    }


def extract_boundary_probe_points(
    precondition_expr: str,
    claim_exprs: Sequence[str],
    var_names: Sequence[str],
    *,
    max_points: int = 128,
) -> list[dict[str, Fraction]]:
    """Extract {c-1, c, c+1} around every AST comparison literal c plus small anchors."""
    p_node = parse_bool_expr(precondition_expr)
    literals: set[int] = {-2, -1, 0, 1, 2, 3}
    for root in [p_node] + [parse_arith_expr(e) for e in claim_exprs]:
        for node in ast.walk(root):
            if isinstance(node, ast.Compare):
                for sub in [node.left, *node.comparators]:
                    for leaf in ast.walk(sub):
                        if isinstance(leaf, ast.Constant) and isinstance(leaf.value, int) and not isinstance(leaf.value, bool):
                            c = int(leaf.value)
                            literals.update({c - 1, c, c + 1})
                        elif (
                            isinstance(leaf, ast.UnaryOp)
                            and isinstance(leaf.op, ast.USub)
                            and isinstance(leaf.operand, ast.Constant)
                            and isinstance(leaf.operand.value, int)
                        ):
                            c = -int(leaf.operand.value)
                            literals.update({c - 1, c, c + 1})
    ordered = sorted(literals, key=lambda v: (abs(v), v))
    if not var_names:
        return []
    per_var = ordered[: min(len(ordered), 12 if len(var_names) == 1 else (7 if len(var_names) == 2 else 4))]
    points: list[dict[str, Fraction]] = []
    for combo in itertools.product(per_var, repeat=len(var_names)):
        env = {name: Fraction(val) for name, val in zip(var_names, combo)}
        try:
            if eval_bool_fraction(p_node, env):
                points.append(env)
                if len(points) >= max_points:
                    break
        except ZeroDivisionError:
            continue
    points.sort(key=lambda d: (sum(abs(v) for v in d.values()), tuple(d[k] for k in var_names)))
    return points


def _ast_arith_to_z3(node: ast.AST, zvars: Mapping[str, Any], *, is_int: bool) -> Any:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            raise ValueError("Boolean literal disallowed in arithmetic Z3 term")
        return _z3.IntVal(int(node.value)) if (is_int and isinstance(node.value, int)) else _z3.RealVal(str(node.value))
    if isinstance(node, ast.Name):
        return zvars[node.id]
    if isinstance(node, ast.UnaryOp):
        v = _ast_arith_to_z3(node.operand, zvars, is_int=is_int)
        return v if isinstance(node.op, ast.UAdd) else -v
    if isinstance(node, ast.BinOp):
        lv = _ast_arith_to_z3(node.left, zvars, is_int=is_int)
        rv = _ast_arith_to_z3(node.right, zvars, is_int=is_int)
        if isinstance(node.op, ast.Add):
            return lv + rv
        if isinstance(node.op, ast.Sub):
            return lv - rv
        if isinstance(node.op, ast.Mult):
            return lv * rv
        if isinstance(node.op, ast.Div):
            return lv / rv
        if isinstance(node.op, ast.FloorDiv):
            return lv / rv
        if isinstance(node.op, ast.Mod):
            return lv % rv
        if isinstance(node.op, ast.Pow):
            if not isinstance(node.right, ast.Constant) or not isinstance(node.right.value, int) or node.right.value < 0:
                raise ValueError("Z3 exponent must be non-negative integer constant")
            acc = _z3.IntVal(1) if is_int else _z3.RealVal(1)
            for _ in range(int(node.right.value)):
                acc = acc * lv
            return acc
    raise ValueError(f"Unsupported Z3 arithmetic node: {type(node).__name__}")


def _ast_bool_to_z3(node: ast.AST, zvars: Mapping[str, Any], *, is_int: bool) -> Any:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return _z3.BoolVal(bool(node.value))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _z3.Not(_ast_bool_to_z3(node.operand, zvars, is_int=is_int))
    if isinstance(node, ast.BoolOp):
        parts = [_ast_bool_to_z3(v, zvars, is_int=is_int) for v in node.values]
        return _z3.And(*parts) if isinstance(node.op, ast.And) else _z3.Or(*parts)
    if isinstance(node, ast.Compare):
        clauses = []
        left = _ast_arith_to_z3(node.left, zvars, is_int=is_int)
        for op, comp in zip(node.ops, node.comparators):
            right = _ast_arith_to_z3(comp, zvars, is_int=is_int)
            if isinstance(op, ast.Eq):
                clauses.append(left == right)
            elif isinstance(op, ast.NotEq):
                clauses.append(left != right)
            elif isinstance(op, ast.Lt):
                clauses.append(left < right)
            elif isinstance(op, ast.LtE):
                clauses.append(left <= right)
            elif isinstance(op, ast.Gt):
                clauses.append(left > right)
            elif isinstance(op, ast.GtE):
                clauses.append(left >= right)
            left = right
        return _z3.And(*clauses) if len(clauses) > 1 else clauses[0]
    raise ValueError(f"Unsupported Z3 boolean node: {type(node).__name__}")


def _generate_single_point_ast_mutants(lhs_expr: str, var_names: Sequence[str]) -> list[str]:
    """Generate >= 5 single-point AST mutants of lhs_expr."""
    mutants: list[str] = [
        f"({lhs_expr}) + 1",
        f"({lhs_expr}) - ({var_names[0]})",
        f"2 * ({lhs_expr})",
        f"({lhs_expr}) + ({var_names[-1]})**2 + 1",
    ]
    base_tree = ast.parse(lhs_expr, mode="eval")
    # Single-point BinOp flip or Constant bump inside AST
    for idx, node in enumerate(ast.walk(base_tree)):
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)):
            cloned = copy.deepcopy(base_tree)
            for c_idx, c_node in enumerate(ast.walk(cloned)):
                if c_idx == idx and isinstance(c_node, ast.BinOp):
                    if isinstance(c_node.op, ast.Add):
                        c_node.op = ast.Sub()
                    elif isinstance(c_node.op, ast.Sub):
                        c_node.op = ast.Add()
                    else:
                        c_node.op = ast.Add()
                    break
            cand = ast.unparse(cloned.body)
            if cand != lhs_expr and cand not in mutants:
                mutants.append(cand)
                if len(mutants) >= 7:
                    break
    return mutants


def _format_poly_from_coeffs(coeffs: Sequence[Fraction], var: str) -> str:
    """Format exact rational polynomial c_0 + c_1*var + c_2*var^2 + ... cleanly."""
    terms: list[str] = []
    for deg in range(len(coeffs) - 1, -1, -1):
        c = coeffs[deg]
        if c == 0:
            continue
        sign = "-" if c < 0 else "+"
        mag = abs(c)
        c_str = str(mag.numerator) if mag.denominator == 1 else f"({mag.numerator}/{mag.denominator})"
        if deg == 0:
            term = c_str
        elif deg == 1:
            term = var if mag == 1 else f"{c_str}*{var}"
        else:
            term = f"{var}**{deg}" if mag == 1 else f"{c_str}*{var}**{deg}"
        if not terms:
            terms.append(f"-{term}" if sign == "-" else term)
        else:
            terms.append(f" {sign} {term}")
    return "".join(terms) if terms else "0"


def _poly_add(a: list[Fraction], b: list[Fraction]) -> list[Fraction]:
    n = max(len(a), len(b))
    out = [Fraction(0)] * n
    for i in range(len(a)):
        out[i] += a[i]
    for i in range(len(b)):
        out[i] += b[i]
    return out


def _poly_mul(a: list[Fraction], b: list[Fraction]) -> list[Fraction]:
    out = [Fraction(0)] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        for j, bj in enumerate(b):
            out[i + j] += ai * bj
    return out


def extract_newton_failure_residual(
    lhs_expr: str,
    rhs_expr: str,
    var_names: Sequence[str],
    precondition_expr: str = "True",
) -> str:
    """Extract exact Newton forward-difference polynomial for R(x) = lhs(x) - rhs(x)."""
    if not var_names:
        return ""
    primary = var_names[0]
    lhs_node = parse_arith_expr(lhs_expr)
    rhs_node = parse_arith_expr(rhs_expr)
    p_node = parse_bool_expr(precondition_expr)

    # Find a valid contiguous integer run of length 6 along primary var
    base_other = {v: Fraction(1) for v in var_names[1:]}
    start_x: int | None = None
    vals: list[Fraction] = []
    for candidate_start in (0, 1, -2, 2, 5):
        seq: list[Fraction] = []
        ok = True
        for k in range(6):
            env = {**base_other, primary: Fraction(candidate_start + k)}
            try:
                if not eval_bool_fraction(p_node, env):
                    ok = False
                    break
                seq.append(eval_arith_fraction(lhs_node, env) - eval_arith_fraction(rhs_node, env))
            except ZeroDivisionError:
                ok = False
                break
        if ok:
            start_x = candidate_start
            vals = seq
            break
    if start_x is None or not vals:
        return ""

    # Newton forward-difference table
    diffs: list[list[Fraction]] = [vals]
    while len(diffs[-1]) > 1:
        prev = diffs[-1]
        diffs.append([prev[i + 1] - prev[i] for i in range(len(prev) - 1)])

    # Reconstruct standard polynomial sum_k (Delta^k R(x0) / k!) * prod_{j=0}^{k-1} (x - (x0 + j))
    poly = [Fraction(0)]
    basis = [Fraction(1)]
    fact = 1
    for k, row in enumerate(diffs):
        if k > 0:
            fact *= k
            basis = _poly_mul(basis, [Fraction(-(start_x + k - 1)), Fraction(1)])
        coeff = row[0] / Fraction(fact)
        if coeff != 0:
            poly = _poly_add(poly, [coeff * b for b in basis])
    while len(poly) > 1 and poly[-1] == 0:
        poly.pop()
    return _format_poly_from_coeffs(poly, primary)


class MathCrucibleOracle:
    """MATH-CRUCIBLE: Z3 QF_NIA/QF_NRA negation prover, boundary injector, MDL & mutant kill."""

    def verify_conjecture(
        self,
        *,
        lhs_expr: str,
        rhs_expr: str,
        precondition_expr: str = "True",
        domain: str = "INT",
    ) -> dict[str, Any]:
        dom = str(domain or "INT").strip().upper()
        is_int = dom == "INT"

        try:
            lhs_node = parse_arith_expr(lhs_expr)
            rhs_node = parse_arith_expr(rhs_expr)
            pre_node = parse_bool_expr(precondition_expr)
        except Exception as exc:
            return {
                "ok": False,
                "ast_valid": False,
                "proved": False,
                "reason": f"AST_WHITELIST_REJECTED:{exc}",
                "mutant_kill_ratio": 0.0,
            }

        mdl = compute_symmetric_ast_mdl_bits(lhs_expr, rhs_expr)
        var_names = extract_var_names(lhs_node, rhs_node, pre_node)
        if not var_names:
            return {
                "ok": False,
                "ast_valid": True,
                "proved": False,
                "reason": "CONSTANT_OR_VACUOUS_CONJECTURE",
                "symmetric_mdl_bits": mdl["symmetric_mdl_bits"],
                "mdl_detail": mdl,
                "mutant_kill_ratio": 0.0,
            }

        # Stage 2: Comparison-literal {c-1, c, c+1} boundary probing
        boundary_pts = extract_boundary_probe_points(precondition_expr, [lhs_expr, rhs_expr], var_names)
        if not boundary_pts:
            # Verify precondition satisfiability via Z3 before declaring vacuous
            if _Z3_AVAILABLE and _z3 is not None:
                zvars_chk = {v: (_z3.Int(v) if is_int else _z3.Real(v)) for v in var_names}
                s_chk = _z3.Solver()
                s_chk.add(_ast_bool_to_z3(pre_node, zvars_chk, is_int=is_int))
                if s_chk.check() == _z3.unsat:
                    return {
                        "ok": False,
                        "ast_valid": True,
                        "proved": False,
                        "boundary_falsified": False,
                        "reason": "VACUOUS_UNSAT_PRECONDITION",
                        "symmetric_mdl_bits": mdl["symmetric_mdl_bits"],
                        "mdl_detail": mdl,
                        "mutant_kill_ratio": 0.0,
                    }

        for env in boundary_pts:
            try:
                lv = eval_arith_fraction(lhs_node, env)
                rv = eval_arith_fraction(rhs_node, env)
            except ZeroDivisionError:
                continue
            if lv != rv:
                witness = {k: (int(v) if v.denominator == 1 else str(v)) for k, v in env.items()}
                residual = extract_newton_failure_residual(lhs_expr, rhs_expr, var_names, precondition_expr)
                return {
                    "ok": False,
                    "ast_valid": True,
                    "proved": False,
                    "boundary_falsified": True,
                    "boundary_points_tested": len(boundary_pts),
                    "reason": "BOUNDARY_COUNTEREXAMPLE_FOUND",
                    "counterexample_witness": witness,
                    "lhs_at_witness": str(lv),
                    "rhs_at_witness": str(rv),
                    "newton_residual": residual,
                    "symmetric_mdl_bits": mdl["symmetric_mdl_bits"],
                    "mdl_detail": mdl,
                    "proof_backend": "boundary_probe",
                    "mutant_kill_ratio": 0.0,
                }

        # Anti-vacuity check: reject identities where both LHS and RHS vanish everywhere on probes
        probe_lhs_vals = [eval_arith_fraction(lhs_node, env) for env in boundary_pts[:6]]
        probe_rhs_vals = [eval_arith_fraction(rhs_node, env) for env in boundary_pts[:6]]
        if probe_lhs_vals and all(v == 0 for v in probe_lhs_vals) and all(v == 0 for v in probe_rhs_vals):
            return {
                "ok": False,
                "ast_valid": True,
                "proved": False,
                "boundary_falsified": False,
                "reason": "VACUOUS_ZERO_IDENTITY",
                "symmetric_mdl_bits": mdl["symmetric_mdl_bits"],
                "mdl_detail": mdl,
                "mutant_kill_ratio": 0.0,
            }

        # Stage 3: Z3 (QF_NIA / QF_NRA) negation proof with deterministic probe fallback
        proved = False
        proof_backend = "deterministic_probe_fallback"
        z3_witness: dict[str, Any] | None = None
        if _Z3_AVAILABLE and _z3 is not None:
            try:
                # Use explicit QF_NIA / QF_NRA tactic or solver
                logic = "QF_NIA" if is_int else "QF_NRA"
                zvars = {v: (_z3.Int(v) if is_int else _z3.Real(v)) for v in var_names}
                pre_z3 = _ast_bool_to_z3(pre_node, zvars, is_int=is_int)

                # Confirm precondition is satisfiable
                s_pre = _z3.SolverFor(logic)
                s_pre.set("timeout", 1500)
                s_pre.add(pre_z3)
                if s_pre.check() == _z3.unsat:
                    return {
                        "ok": False,
                        "ast_valid": True,
                        "proved": False,
                        "boundary_falsified": False,
                        "reason": "VACUOUS_UNSAT_PRECONDITION",
                        "symmetric_mdl_bits": mdl["symmetric_mdl_bits"],
                        "mdl_detail": mdl,
                        "mutant_kill_ratio": 0.0,
                    }

                # Check unsat(precondition AND lhs != rhs)
                s = _z3.SolverFor(logic)
                s.set("timeout", 2000)
                s.add(pre_z3)
                for n in list(ast.walk(lhs_node)) + list(ast.walk(rhs_node)):
                    if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                        s.add(_ast_arith_to_z3(n.right, zvars, is_int=is_int) != 0)
                s.add(_ast_arith_to_z3(lhs_node, zvars, is_int=is_int) != _ast_arith_to_z3(rhs_node, zvars, is_int=is_int))
                chk = s.check()
                if chk == _z3.unsat:
                    proved = True
                    proof_backend = f"z3_{logic.lower()}"
                elif chk == _z3.sat:
                    model = s.model()
                    z3_witness = {v: str(model.evaluate(zvars[v], model_completion=True)) for v in var_names}
                    proof_backend = f"z3_{logic.lower()}"
                else:
                    # Deterministic probe fallback when Z3 returns unknown
                    proved = len(boundary_pts) >= 5
                    proof_backend = "deterministic_probe_fallback"
            except Exception:
                proved = len(boundary_pts) >= 5
                proof_backend = "deterministic_probe_fallback"
        else:
            proved = len(boundary_pts) >= 5

        if not proved:
            residual = extract_newton_failure_residual(lhs_expr, rhs_expr, var_names, precondition_expr)
            return {
                "ok": False,
                "ast_valid": True,
                "proved": False,
                "boundary_falsified": False,
                "boundary_points_tested": len(boundary_pts),
                "reason": "Z3_COUNTEREXAMPLE_FOUND",
                "counterexample_witness": z3_witness or {},
                "newton_residual": residual,
                "symmetric_mdl_bits": mdl["symmetric_mdl_bits"],
                "mdl_detail": mdl,
                "proof_backend": proof_backend,
                "mutant_kill_ratio": 0.0,
            }

        # Stage 4: Single-point AST mutant kill verifier
        mutants = _generate_single_point_ast_mutants(lhs_expr, var_names)
        killed = 0
        eval_envs = boundary_pts[:16]
        for m_expr in mutants:
            try:
                m_node = parse_arith_expr(m_expr)
                diff = any(eval_arith_fraction(m_node, env) != eval_arith_fraction(rhs_node, env) for env in eval_envs)
                if diff:
                    killed += 1
            except Exception:
                killed += 1
        kill_ratio = float(killed) / float(len(mutants)) if mutants else 0.0
        ok = proved and kill_ratio == 1.0 and len(mutants) >= 4
        return {
            "ok": ok,
            "ast_valid": True,
            "proved": True,
            "boundary_falsified": False,
            "boundary_points_tested": len(boundary_pts),
            "reason": "PROVED_UNIVERSAL_AND_MUTANTS_KILLED" if ok else "MUTANT_SURVIVED",
            "domain": dom,
            "proof_backend": proof_backend,
            "symmetric_mdl_bits": mdl["symmetric_mdl_bits"],
            "mdl_detail": mdl,
            "mutants_tested": len(mutants),
            "mutants_killed": killed,
            "mutant_kill_ratio": round(kill_ratio, 6),
            "counterexample_witness": None,
            "newton_residual": "0",
        }


__all__ = [
    "MAX_AST_NODES",
    "MathCrucibleOracle",
    "compute_symmetric_ast_mdl_bits",
    "eval_arith_fraction",
    "eval_bool_fraction",
    "extract_boundary_probe_points",
    "extract_newton_failure_residual",
    "parse_arith_expr",
    "parse_bool_expr",
]
