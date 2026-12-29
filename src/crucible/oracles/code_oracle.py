"""CODE-CRUCIBLE: Hypothesis Property Equivalence Fuzzer vs. Baseline C_A,
Single-Point Candidate AST Mutation Kill, OLS Log-Log Big-O Scaling Fitter
over N in (64, 256, 1024, 4096), and tracemalloc Zero-Retained-Growth Pareto Gate.
"""

from __future__ import annotations

import array
import ast
import copy
import gc
import math
import time
import tracemalloc
from typing import Any, Callable, Sequence

_FORBIDDEN_CALL_NAMES = frozenset({"open", "exec", "eval", "__import__", "compile", "getattr", "setattr", "delattr", "globals", "locals"})
_SAFE_BUILTINS: dict[str, Any] = {
    "abs": abs,
    "all": all,
    "any": any,
    "bool": bool,
    "dict": dict,
    "enumerate": enumerate,
    "float": float,
    "int": int,
    "len": len,
    "list": list,
    "max": max,
    "min": min,
    "range": range,
    "reversed": reversed,
    "round": round,
    "set": set,
    "sorted": sorted,
    "sum": sum,
    "tuple": tuple,
    "zip": zip,
}


def compile_hermetic_function(source: str, fn_name: str) -> Callable[..., Any]:
    """Compile a pure Python function in a hermetic AST-validated sandbox."""
    tree = ast.parse(source, mode="exec")
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal)):
            raise ValueError(f"Disallowed statement in hermetic code: {type(node).__name__}")
        if isinstance(node, ast.Attribute) and node.attr.startswith("__"):
            raise ValueError(f"Disallowed dunder attribute access: {node.attr!r}")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _FORBIDDEN_CALL_NAMES:
            raise ValueError(f"Disallowed builtin call: {node.func.id!r}")
    ns: dict[str, Any] = {"__builtins__": dict(_SAFE_BUILTINS), "math": math, "array": array}
    exec(compile(tree, "<crucible_sandbox>", "exec"), ns, ns)
    fn = ns.get(fn_name)
    if not callable(fn):
        raise ValueError(f"Function {fn_name!r} not defined in source")
    return fn


def _generate_candidate_ast_mutants(candidate_source: str, fn_name: str, *, max_mutants: int = 8) -> list[str]:
    tree = ast.parse(candidate_source, mode="exec")
    mutants: list[str] = []
    nodes = list(ast.walk(tree))
    for idx, node in enumerate(nodes):
        if len(mutants) >= max_mutants:
            break
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)):
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            if isinstance(target, ast.BinOp):
                target.op = ast.Sub() if isinstance(target.op, ast.Add) else ast.Add()
                src = ast.unparse(cloned)
                if src != candidate_source and src not in mutants:
                    mutants.append(src)
        elif isinstance(node, ast.AugAssign) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)):
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            if isinstance(target, ast.AugAssign):
                target.op = ast.Sub() if isinstance(target.op, ast.Add) else ast.Add()
                src = ast.unparse(cloned)
                if src != candidate_source and src not in mutants:
                    mutants.append(src)
        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Eq, ast.NotEq)):
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            if isinstance(target, ast.Compare):
                op = target.ops[0]
                target.ops[0] = (
                    ast.Gt() if isinstance(op, ast.Lt)
                    else ast.GtE() if isinstance(op, ast.LtE)
                    else ast.Lt() if isinstance(op, ast.Gt)
                    else ast.LtE() if isinstance(op, ast.GtE)
                    else ast.NotEq() if isinstance(op, ast.Eq)
                    else ast.Eq()
                )
                src = ast.unparse(cloned)
                if src != candidate_source and src not in mutants:
                    mutants.append(src)
        elif isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            cloned = copy.deepcopy(tree)
            target = list(ast.walk(cloned))[idx]
            if isinstance(target, ast.Constant):
                target.value = int(target.value) + 1
                src = ast.unparse(cloned)
                if src != candidate_source and src not in mutants:
                    mutants.append(src)
    # Guarantee at least one mutant via return perturbation if source was trivial
    if not mutants:
        mutants.append(candidate_source + f"\n_orig_{fn_name} = {fn_name}\ndef {fn_name}(*a, **k): return _orig_{fn_name}(*a, **k) + 1\n")
    return mutants


def _make_scaling_input(input_kind: str, n: int) -> tuple[Any, ...]:
    if input_kind == "int":
        return (n,)
    if input_kind == "int_pair":
        return (n, max(1, n // 2))
    if input_kind == "float_list":
        return ([float((i * 17 + 3) % 97) * 0.25 for i in range(n)],)
    return ([(i * 17 + 3) % 97 - 48 for i in range(n)],)


def _ols_log_log_exponent(sizes: Sequence[int], times_ns: Sequence[float]) -> float:
    xs = [math.log(float(n)) for n in sizes]
    ys = [math.log(max(1.0, float(t))) for t in times_ns]
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    var_x = sum((x - mx) ** 2 for x in xs)
    if var_x <= 0.0:
        return 0.0
    cov_xy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    return cov_xy / var_x


def _classify_big_o(alpha: float) -> str:
    if alpha < 0.35:
        return "O(1)"
    if alpha < 1.25:
        return "O(N)"
    if alpha < 1.55:
        return "O(N log N)"
    return "O(N^2+)"


class CodeCrucibleOracle:
    """CODE-CRUCIBLE: Hypothesis equivalence, AST mutation kill, Big-O OLS & tracemalloc gate."""

    SCALING_SIZES: tuple[int, ...] = (64, 256, 1024, 4096)

    def verify_candidate(
        self,
        *,
        reference_source: str,
        candidate_source: str,
        fn_name: str,
        input_kind: str = "int_list",
        max_big_o_exponent: float = 1.35,
        max_retained_bytes: int = 1024,
        hypothesis_examples: int = 40,
    ) -> dict[str, Any]:
        try:
            ref_fn = compile_hermetic_function(reference_source, fn_name)
            cand_fn = compile_hermetic_function(candidate_source, fn_name)
        except Exception as exc:
            return {
                "ok": False,
                "compiled_ok": False,
                "hypothesis_equivalent": False,
                "mutant_kill_ratio": 0.0,
                "pareto_scaling_ok": False,
                "tracemalloc_zero_growth_ok": False,
                "error": str(exc),
            }

        # 1. Hypothesis randomized property equivalence fuzzer vs. baseline C_A
        from hypothesis import HealthCheck, given, settings
        from hypothesis import strategies as st

        corpus: list[tuple[Any, ...]] = []
        falsifying: dict[str, Any] | None = None
        if input_kind == "int":
            strat = st.tuples(st.integers(min_value=0, max_value=200))
        elif input_kind == "int_pair":
            strat = st.tuples(st.integers(min_value=0, max_value=120), st.integers(min_value=0, max_value=120))
        elif input_kind == "float_list":
            strat = st.tuples(st.lists(st.floats(min_value=-1e4, max_value=1e4, allow_nan=False, allow_infinity=False), min_size=1, max_size=40))
        else:
            strat = st.tuples(st.lists(st.integers(min_value=-500, max_value=500), min_size=1, max_size=40))

        def _equal(a: Any, b: Any) -> bool:
            if isinstance(a, float) or isinstance(b, float):
                return math.isclose(float(a), float(b), rel_tol=1e-9, abs_tol=1e-9)
            return bool(a == b)

        @settings(
            max_examples=int(hypothesis_examples),
            database=None,
            deadline=None,
            derandomize=True,
            suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
        )
        @given(strat)
        def _prop_check(args: tuple[Any, ...]) -> None:
            nonlocal falsifying
            if len(corpus) < 32:
                corpus.append(args)
            r_val = ref_fn(*args)
            c_val = cand_fn(*args)
            if not _equal(r_val, c_val):
                falsifying = {"args": list(args), "expected": r_val, "actual": c_val}
                raise AssertionError(f"Equivalence mismatch: {r_val!r} != {c_val!r}")

        equiv_ok = True
        try:
            _prop_check()
        except AssertionError:
            equiv_ok = False

        if not equiv_ok:
            return {
                "ok": False,
                "compiled_ok": True,
                "hypothesis_equivalent": False,
                "hypothesis_examples": int(hypothesis_examples),
                "falsifying_example": falsifying,
                "mutant_kill_ratio": 0.0,
                "pareto_scaling_ok": False,
                "tracemalloc_zero_growth_ok": False,
            }

        # 2. Single-point candidate AST mutation survival check
        mutants = _generate_candidate_ast_mutants(candidate_source, fn_name)
        probe_corpus = list(corpus) + [_make_scaling_input(input_kind, n) for n in (4, 16, 32)]
        killed = 0
        for m_src in mutants:
            try:
                m_fn = compile_hermetic_function(m_src, fn_name)
                diff_found = False
                for args in probe_corpus:
                    try:
                        if not _equal(ref_fn(*args), m_fn(*args)):
                            diff_found = True
                            break
                    except Exception:
                        diff_found = True
                        break
                if diff_found:
                    killed += 1
            except Exception:
                killed += 1
        kill_ratio = float(killed) / float(len(mutants)) if mutants else 0.0

        # 3. OLS log-log Big-O scaling exponent over N in (64, 256, 1024, 4096)
        scaling_ns: dict[str, float] = {}
        times_list: list[float] = []
        for n in self.SCALING_SIZES:
            inp = _make_scaling_input(input_kind, n)
            cand_fn(*inp)  # warmup
            reps = 30 if n <= 256 else (12 if n == 1024 else 5)
            samples: list[float] = []
            for _ in range(3):
                t0 = time.perf_counter_ns()
                for _ in range(reps):
                    cand_fn(*inp)
                samples.append((time.perf_counter_ns() - t0) / float(reps))
            samples.sort()
            med = samples[1]
            scaling_ns[str(n)] = round(med, 2)
            times_list.append(med)
        alpha = _ols_log_log_exponent(self.SCALING_SIZES, times_list)
        big_o_ok = alpha <= float(max_big_o_exponent)

        # 4. tracemalloc zero-retained-container-growth Pareto gate
        tm_inp = _make_scaling_input(input_kind, 256)
        was_tracing = tracemalloc.is_tracing()
        if not was_tracing:
            tracemalloc.start()
        try:
            for _ in range(10):
                cand_fn(*tm_inp)
            gc.collect()
            before_cur, _ = tracemalloc.get_traced_memory()
            for _ in range(200):
                cand_fn(*tm_inp)
            gc.collect()
            after_cur, _ = tracemalloc.get_traced_memory()
            net_retained = max(0, int(after_cur - before_cur))
        finally:
            if not was_tracing:
                tracemalloc.stop()
        heap_ok = net_retained <= int(max_retained_bytes)

        ok = bool(equiv_ok and kill_ratio == 1.0 and big_o_ok and heap_ok)
        return {
            "ok": ok,
            "compiled_ok": True,
            "hypothesis_equivalent": True,
            "hypothesis_examples": int(hypothesis_examples),
            "falsifying_example": None,
            "mutants_tested": len(mutants),
            "mutants_killed": killed,
            "mutant_kill_ratio": round(kill_ratio, 6),
            "scaling_sizes": list(self.SCALING_SIZES),
            "scaling_median_ns": scaling_ns,
            "empirical_big_o_exponent": round(alpha, 4),
            "empirical_big_o_class": _classify_big_o(alpha),
            "max_big_o_exponent": float(max_big_o_exponent),
            "pareto_scaling_ok": big_o_ok,
            "net_retained_bytes": net_retained,
            "max_retained_bytes": int(max_retained_bytes),
            "tracemalloc_zero_growth_ok": heap_ok,
        }

    def measure_streaming_zero_growth(
        self,
        warmup_fn: Callable[[], None],
        steady_fn: Callable[[], None],
    ) -> dict[str, Any]:
        """Measure net retained heap growth under tracemalloc for a stateful streaming kernel."""
        was_tracing = tracemalloc.is_tracing()
        if not was_tracing:
            tracemalloc.start()
        try:
            warmup_fn()
            gc.collect()
            before_cur, _ = tracemalloc.get_traced_memory()
            steady_fn()
            gc.collect()
            after_cur, peak_cur = tracemalloc.get_traced_memory()
            delta = int(after_cur - before_cur)
        finally:
            if not was_tracing:
                tracemalloc.stop()
        return {
            "ok": delta <= 0,
            "net_retained_bytes": max(0, delta),
            "raw_delta_bytes": delta,
            "peak_bytes": int(peak_cur),
        }


__all__ = ["CodeCrucibleOracle", "compile_hermetic_function"]
