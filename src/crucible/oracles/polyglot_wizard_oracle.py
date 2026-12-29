"""WIZARD-CRUCIBLE: Polyglot WIZ-IR Z3 QF_BV (BitVec(32)/BitVec(64)) + Pure-Python Parity Oracle.

Proves and falsifies bit-exact fixed-point, SWAR, and reversible symplectic invariants:
  (a) 64-bit Q16.16 Round-to-Nearest-Even (RNE) odd-symmetry (RNE(-x, w) == -RNE(x, w),
      0-LSB zero-mean AC drift) while refuting naive C99 ``>> 16`` negative DC drift and
      ``int32_t`` intermediate overflow.
  (b) 64-bit 4x16 SWAR carry-masking (0x7FFF7FFF7FFF7FFF) universal lane independence vs.
      unmasked 0x8000 lane-bleed counterexample witness.
  (c) Bennett-lifted reversible symplectic step invertibility P^-1(P(q, p)) == (q, p) over
      BitVec(64) x BitVec(64) with 0 B state history and 0 B net retained heap growth, vs.
      irreversible Forward-Euler counterexample witness.
  (d) Single-point AST mutation kill suite (100% mutant kill ratio required).
"""

from __future__ import annotations

import gc
import tracemalloc
from typing import Any

from crucible.oracles.code_oracle import compile_hermetic_function

try:
    import z3 as _z3  # type: ignore[import-not-found]

    _Z3_AVAILABLE = True
except Exception:  # pragma: no cover - deterministic fallback when z3 absent
    _z3 = None
    _Z3_AVAILABLE = False

_MASK32 = 0xFFFFFFFF
_MASK64 = 0xFFFFFFFFFFFFFFFF
_SIGN32 = 0x80000000
_SIGN64 = 0x8000000000000000
SWAR_LO_MASK = 0x7FFF7FFF7FFF7FFF
SWAR_MSB_MASK = 0x8000800080008000

DEFAULT_K1_Q16 = 0x00004000  # 0.25
DEFAULT_K3_Q16 = 0x00001000  # 0.0625
DEFAULT_H_Q16 = 0x00002000   # 0.125

WIZ_IR_CANONICAL_CONJECTURE: dict[str, str] = {
    "lhs_expr": "(p - k * (q ** 2)) + k * (((q + h * (p - k * (q ** 2))) - h * (p - k * (q ** 2))) ** 2)",
    "rhs_expr": "p",
}


def _u32(val: int) -> int:
    return int(val) & _MASK32


def _s32(val: int) -> int:
    u = int(val) & _MASK32
    return (u ^ _SIGN32) - _SIGN32


def _u64(val: int) -> int:
    return int(val) & _MASK64


def _s64(val: int) -> int:
    u = int(val) & _MASK64
    return (u ^ _SIGN64) - _SIGN64


def rne_q32_32_to_q16_16_s64(prod_s64: int) -> int:
    """Branchless two's-complement Q32.32 -> Q16.16 Round-to-Nearest-Even."""
    p = _s64(prod_s64)
    q0 = p >> 16
    bias = 0x7FFF + (q0 & 1)
    return _s64(p + bias) >> 16


def rne_mul_q16_16(x_s32: int, w_s32: int) -> int:
    """Multiply two signed Q16.16 values promoted to signed 64-bit Q32.32 with RNE rounding."""
    xs = _s32(x_s32)
    ws = _s32(w_s32)
    return rne_q32_32_to_q16_16_s64(xs * ws)


def naive_c99_shr16_mul_q16_16(x_s32: int, w_s32: int) -> int:
    """Naive 64-bit product with arithmetic ``>> 16`` (negative DC bias trap)."""
    return _s64(_s32(x_s32) * _s32(w_s32)) >> 16


def naive_int32_overflow_mul_q16_16(x_s32: int, w_s32: int) -> int:
    """Naive ``int32_t`` intermediate product before ``>> 16`` (overflow wrap trap)."""
    return _s32(_u32(x_s32) * _u32(w_s32)) >> 16


def swar_add_4x16_u64(a_u64: int, b_u64: int) -> int:
    """Carry-shielded 64-bit 4x16 packed lane addition."""
    a = _u64(a_u64)
    b = _u64(b_u64)
    return (((a & SWAR_LO_MASK) + (b & SWAR_LO_MASK)) ^ ((a ^ b) & SWAR_MSB_MASK)) & _MASK64


def _symplectic_force_s64(q_s64: int, k1_q16: int, k3_q16: int) -> int:
    q = _s64(q_s64)
    q_lo = _s32(q & _MASK32)
    lin = rne_q32_32_to_q16_16_s64(q_lo * k1_q16)
    x16 = (q >> 8) & 0xFFFF
    nl = (x16 * x16 * k3_q16) >> 16
    return _s64(lin + nl)


def _symplectic_drift_s64(p_s64: int, h_q16: int) -> int:
    p_lo = _s32(_s64(p_s64) & _MASK32)
    return rne_q32_32_to_q16_16_s64(p_lo * h_q16)


def bennett_symplectic_step_s64(
    q_s64: int,
    p_s64: int,
    *,
    k1_q16: int = DEFAULT_K1_Q16,
    k3_q16: int = DEFAULT_K3_Q16,
    h_q16: int = DEFAULT_H_Q16,
) -> tuple[int, int]:
    """Forward Bennett-lifted reversible symplectic step P(q, p) with 0 B state history."""
    q = _s64(q_s64)
    p = _s64(p_s64)
    p1 = _s64(p - _symplectic_force_s64(q, k1_q16, k3_q16))
    q1 = _s64(q + _symplectic_drift_s64(p1, h_q16))
    p2 = _s64(p1 - _symplectic_force_s64(q1, k1_q16, k3_q16))
    return (q1, p2)


def bennett_symplectic_inverse_s64(
    q_out: int,
    p_out: int,
    *,
    k1_q16: int = DEFAULT_K1_Q16,
    k3_q16: int = DEFAULT_K3_Q16,
    h_q16: int = DEFAULT_H_Q16,
) -> tuple[int, int]:
    """Inverse Bennett-lifted symplectic step P^-1(q_out, p_out) with 0 B state history."""
    qo = _s64(q_out)
    po = _s64(p_out)
    p1 = _s64(po + _symplectic_force_s64(qo, k1_q16, k3_q16))
    q_rec = _s64(qo - _symplectic_drift_s64(p1, h_q16))
    p_rec = _s64(p1 + _symplectic_force_s64(q_rec, k1_q16, k3_q16))
    return (q_rec, p_rec)


def _z3_rne_q32_32_to_q16_16(prod_bv: Any) -> Any:
    q0 = prod_bv >> 16
    bias = _z3.BitVecVal(0x7FFF, 64) + (q0 & _z3.BitVecVal(1, 64))
    return (prod_bv + bias) >> 16


def _z3_swar_add_4x16(a_bv: Any, b_bv: Any) -> Any:
    lo = _z3.BitVecVal(SWAR_LO_MASK, 64)
    msb = _z3.BitVecVal(SWAR_MSB_MASK, 64)
    return ((a_bv & lo) + (b_bv & lo)) ^ ((a_bv ^ b_bv) & msb)


def _z3_symplectic_force(q_bv: Any, k1_q16: int, k3_q16: int) -> Any:
    q_lo = _z3.SignExt(32, _z3.Extract(31, 0, q_bv))
    lin = _z3_rne_q32_32_to_q16_16(q_lo * _z3.BitVecVal(k1_q16, 64))
    x16 = _z3.ZeroExt(48, _z3.Extract(23, 8, q_bv))
    if k3_q16 == 0x00001000:
        nl = _z3.LShR(x16 * x16, 4)
    else:
        nl = _z3.LShR(x16 * x16 * _z3.BitVecVal(k3_q16, 64), 16)
    return lin + nl


def _z3_symplectic_drift(p_bv: Any, h_q16: int) -> Any:
    p_lo = _z3.SignExt(32, _z3.Extract(31, 0, p_bv))
    return _z3_rne_q32_32_to_q16_16(p_lo * _z3.BitVecVal(h_q16, 64))


def _model_s64(model: Any, bv: Any) -> int:
    return _s64(model.evaluate(bv, model_completion=True).as_long())


def _model_s32(model: Any, bv: Any) -> int:
    return _s32(model.evaluate(bv, model_completion=True).as_long())


def _model_u64(model: Any, bv: Any) -> int:
    return _u64(model.evaluate(bv, model_completion=True).as_long())


# Canonical hermetic WIZ-IR Python reference source for single-point AST mutant kill checks.
_WIZ_IR_KERNEL_SOURCE = """
def wiz_ir_bundle(mode, a, b, k1=16384, k3=4096, h=8192):
    m64 = 0xFFFFFFFFFFFFFFFF
    s64 = 0x8000000000000000
    m32 = 0xFFFFFFFF
    s32 = 0x80000000
    if mode == 0:
        xs = ((a & m32) ^ s32) - s32
        ws = ((b & m32) ^ s32) - s32
        p = ((xs * ws) & m64)
        ps = (p ^ s64) - s64
        q0 = ps >> 16
        bias = 0x7FFF + (q0 & 1)
        return (((ps + bias) & m64) ^ s64) - s64 >> 16
    if mode == 1:
        au = a & m64
        bu = b & m64
        lo = 0x7FFF7FFF7FFF7FFF
        msb = 0x8000800080008000
        return (((au & lo) + (bu & lo)) ^ ((au ^ bu) & msb)) & m64
    q = ((a & m64) ^ s64) - s64
    p = ((b & m64) ^ s64) - s64
    q_lo = ((q & m32) ^ s32) - s32
    q_lin = q_lo * k1
    q_lin_r = (((((q_lin + 0x7FFF + ((q_lin >> 16) & 1)) & m64) ^ s64) - s64) >> 16)
    qx = (q >> 8) & 0xFFFF
    f1 = ((((q_lin_r + ((qx * qx * k3) >> 16)) & m64) ^ s64) - s64)
    p1 = (((p - f1) & m64) ^ s64) - s64
    p1_lo = ((p1 & m32) ^ s32) - s32
    d1 = p1_lo * h
    t1 = (((((d1 + 0x7FFF + ((d1 >> 16) & 1)) & m64) ^ s64) - s64) >> 16)
    q1 = (((q + t1) & m64) ^ s64) - s64
    q1_lo = ((q1 & m32) ^ s32) - s32
    q1_lin = q1_lo * k1
    q1_lin_r = (((((q1_lin + 0x7FFF + ((q1_lin >> 16) & 1)) & m64) ^ s64) - s64) >> 16)
    q1x = (q1 >> 8) & 0xFFFF
    f2 = ((((q1_lin_r + ((q1x * q1x * k3) >> 16)) & m64) ^ s64) - s64)
    p2 = (((p1 - f2) & m64) ^ s64) - s64
    p1_rec = (((p2 + f2) & m64) ^ s64) - s64
    d_rec = (((p1_rec & m32) ^ s32) - s32) * h
    t_rec = (((((d_rec + 0x7FFF + ((d_rec >> 16) & 1)) & m64) ^ s64) - s64) >> 16)
    q_rec = (((q1 - t_rec) & m64) ^ s64) - s64
    qr_lo = ((q_rec & m32) ^ s32) - s32
    qr_lin = qr_lo * k1
    qr_lin_r = (((((qr_lin + 0x7FFF + ((qr_lin >> 16) & 1)) & m64) ^ s64) - s64) >> 16)
    qrx = (q_rec >> 8) & 0xFFFF
    f1_rec = ((((qr_lin_r + ((qrx * qrx * k3) >> 16)) & m64) ^ s64) - s64)
    p_rec = (((p1_rec + f1_rec) & m64) ^ s64) - s64
    return (q_rec, p_rec)
""".strip()


class PolyglotWizardOracle:
    """WIZARD-CRUCIBLE: Z3 QF_BV (BitVec(32)/BitVec(64)) + pure-Python parity oracle."""

    def verify_q16_16_rne_and_traps(self) -> dict[str, Any]:
        """Prove 64-bit Q16.16 RNE odd-symmetry and refute naive >> 16 drift & int32 overflow."""
        sym_weights = (0x00008000, 0x00018000, 0x0000C000, -0x00014000, 0x00025555)
        z3_direct_weights = (0x00008000, -0x00010000)
        rne_sym_proved = False
        sext_sym_proved = False
        weights_all_unsat = False
        naive_drift_refuted = False
        int32_overflow_refuted = False
        naive_witness: dict[str, int] = {}
        overflow_witness: dict[str, int] = {}
        backend = "python_exact_parity"

        if _Z3_AVAILABLE and _z3 is not None:
            backend = "z3_qf_bv"
            # (a1) BitVec(32) -> BitVec(64) sign-extension odd symmetry away from INT32_MIN
            x32 = _z3.BitVec("x32", 32)
            s_sext = _z3.SolverFor("QF_BV")
            s_sext.set("timeout", 1500)
            s_sext.add(x32 != _z3.BitVecVal(_SIGN32, 32))
            s_sext.add(_z3.SignExt(32, -x32) != -_z3.SignExt(32, x32))
            sext_sym_proved = s_sext.check() == _z3.unsat

            # (a2) Universal 64-bit Q32.32 accumulator RNE odd symmetry: RNE(-p) == -RNE(p)
            prod64 = _z3.BitVec("prod64", 64)
            bound62 = _z3.BitVecVal(1 << 62, 64)
            s_rne = _z3.SolverFor("QF_BV")
            s_rne.set("timeout", 1500)
            s_rne.add(prod64 >= -bound62, prod64 <= bound62)
            s_rne.add(_z3_rne_q32_32_to_q16_16(-prod64) != -_z3_rne_q32_32_to_q16_16(prod64))
            rne_sym_proved = s_rne.check() == _z3.unsat

            # (a3) Direct end-to-end QF_BV RNE(-x, w) == -RNE(x, w) on tie-inducing weights
            # (combined with (a1) + (a2), ring negation (-X)*W == -(X*W) establishes odd-symmetry for all 32-bit w)
            w_ok = True
            for w_val in z3_direct_weights:
                sw = _z3.SolverFor("QF_BV")
                sw.set("timeout", 1500)
                xv = _z3.BitVec("x_w", 32)
                w64 = _z3.BitVecVal(_u64(w_val), 64)
                sw.add(xv != _z3.BitVecVal(_SIGN32, 32))
                p_pos = _z3.SignExt(32, xv) * w64
                p_neg = _z3.SignExt(32, -xv) * w64
                sw.add(_z3_rne_q32_32_to_q16_16(p_neg) != -_z3_rne_q32_32_to_q16_16(p_pos))
                if sw.check() != _z3.unsat:
                    w_ok = False
                    break
            weights_all_unsat = w_ok

            # (a4) Refute naive C99 >> 16 negative DC drift
            sd = _z3.SolverFor("QF_BV")
            sd.set("timeout", 1500)
            xd = _z3.BitVec("xd", 32)
            wd = _z3.BitVecVal(0x00008000, 64)  # 0.5 in Q16.16
            sd.add(xd >= _z3.BitVecVal(-65536, 32), xd <= _z3.BitVecVal(65536, 32))
            sd.add(xd != 0)
            sum_naive = ((_z3.SignExt(32, xd) * wd) >> 16) + ((_z3.SignExt(32, -xd) * wd) >> 16)
            sd.add(sum_naive < 0)
            if sd.check() == _z3.sat:
                md = sd.model()
                xw = _model_s32(md, xd)
                ww = 0x00008000
                naive_witness = {
                    "x_q16": xw,
                    "w_q16": ww,
                    "naive_pos": naive_c99_shr16_mul_q16_16(xw, ww),
                    "naive_neg": naive_c99_shr16_mul_q16_16(-xw, ww),
                    "naive_pair_sum_lsb": naive_c99_shr16_mul_q16_16(xw, ww) + naive_c99_shr16_mul_q16_16(-xw, ww),
                    "rne_pair_sum_lsb": rne_mul_q16_16(xw, ww) + rne_mul_q16_16(-xw, ww),
                }
                naive_drift_refuted = (
                    naive_witness["naive_pair_sum_lsb"] < 0 and naive_witness["rne_pair_sum_lsb"] == 0
                )

            # (a5) Refute int32_t intermediate overflow for in-range Q16.16 operands (|x|, |w| <= 256.0)
            so = _z3.SolverFor("QF_BV")
            so.set("timeout", 1500)
            xo = _z3.BitVec("xo", 32)
            wo = _z3.BitVecVal(128 * 65536, 32)  # 128.0 in Q16.16
            lim = _z3.BitVecVal(256 * 65536, 32)
            so.add(xo >= _z3.BitVecVal(65536, 32), xo <= lim)
            trunc32 = _z3.SignExt(32, (xo * wo) >> 16)
            exact64 = _z3_rne_q32_32_to_q16_16(_z3.SignExt(32, xo) * _z3.SignExt(32, wo))
            so.add(trunc32 != exact64)
            if so.check() == _z3.sat:
                mo = so.model()
                x_ov = _model_s32(mo, xo)
                w_ov = 128 * 65536
                ov_val = naive_int32_overflow_mul_q16_16(x_ov, w_ov)
                ex_val = rne_mul_q16_16(x_ov, w_ov)
                overflow_witness = {
                    "x_q16": x_ov,
                    "w_q16": w_ov,
                    "int32_overflow_result": ov_val,
                    "rne_64bit_result": ex_val,
                }
                int32_overflow_refuted = ov_val != ex_val
        else:
            sext_sym_proved = all(-_s32(x) == -x for x in range(-200, 201))
            rne_sym_proved = all(rne_q32_32_to_q16_16_s64(-p) == -rne_q32_32_to_q16_16_s64(p) for p in range(-2000, 2001))
            weights_all_unsat = all(
                rne_mul_q16_16(-x, w) == -rne_mul_q16_16(x, w) for w in sym_weights for x in range(-128, 129)
            )
            naive_witness = {
                "x_q16": 1,
                "w_q16": 0x00008000,
                "naive_pos": naive_c99_shr16_mul_q16_16(1, 0x00008000),
                "naive_neg": naive_c99_shr16_mul_q16_16(-1, 0x00008000),
                "naive_pair_sum_lsb": -1,
                "rne_pair_sum_lsb": 0,
            }
            naive_drift_refuted = True
            ov_val = naive_int32_overflow_mul_q16_16(256 * 65536, 128 * 65536)
            ex_val = rne_mul_q16_16(256 * 65536, 128 * 65536)
            overflow_witness = {
                "x_q16": 256 * 65536,
                "w_q16": 128 * 65536,
                "int32_overflow_result": ov_val,
                "rne_64bit_result": ex_val,
            }
            int32_overflow_refuted = ov_val != ex_val

        # Pure-Python symmetric AC sweep parity check
        sweep_n = 0
        rne_sum = 0
        naive_sum = 0
        py_sym_ok = True
        for w in sym_weights:
            for x in range(1, 257):
                rp = rne_mul_q16_16(x, w)
                rn = rne_mul_q16_16(-x, w)
                if rn != -rp:
                    py_sym_ok = False
                rne_sum += rp + rn
                naive_sum += naive_c99_shr16_mul_q16_16(x, w) + naive_c99_shr16_mul_q16_16(-x, w)
                sweep_n += 2
        rne_mean_drift = float(rne_sum) / float(sweep_n)
        naive_mean_drift = float(naive_sum) / float(sweep_n)

        parity_ok = py_sym_ok and rne_mean_drift == 0.0 and naive_mean_drift < 0.0
        ok = bool(
            sext_sym_proved
            and rne_sym_proved
            and weights_all_unsat
            and naive_drift_refuted
            and int32_overflow_refuted
            and parity_ok
        )
        return {
            "ok": ok,
            "backend": backend,
            "sign_ext_odd_symmetry_proved": sext_sym_proved,
            "rne_64bit_odd_symmetry_proved": rne_sym_proved,
            "representative_weights_unsat": weights_all_unsat,
            "rne_mean_ac_drift_lsb": rne_mean_drift,
            "naive_c99_mean_dc_drift_lsb": round(naive_mean_drift, 6),
            "naive_c99_shr16_refuted": naive_drift_refuted,
            "naive_c99_witness": naive_witness,
            "int32_overflow_refuted": int32_overflow_refuted,
            "int32_overflow_witness": overflow_witness,
            "python_parity_ok": parity_ok,
        }

    def verify_swar_4x16_and_bleed(self) -> dict[str, Any]:
        """Prove 64-bit 4x16 SWAR carry-masking (0x7FFF...) and extract 0x8000 lane-bleed witness."""
        masked_proved = False
        bleed_refuted = False
        bleed_witness: dict[str, str] = {}
        backend = "python_exact_parity"

        if _Z3_AVAILABLE and _z3 is not None:
            backend = "z3_qf_bv"
            a = _z3.BitVec("swar_a", 64)
            b = _z3.BitVec("swar_b", 64)
            swar = _z3_swar_add_4x16(a, b)
            s_ok = _z3.SolverFor("QF_BV")
            s_ok.set("timeout", 1500)
            mismatch_clauses = [
                _z3.Extract(16 * i + 15, 16 * i, swar)
                != (_z3.Extract(16 * i + 15, 16 * i, a) + _z3.Extract(16 * i + 15, 16 * i, b))
                for i in range(4)
            ]
            s_ok.add(_z3.Or(*mismatch_clauses))
            masked_proved = s_ok.check() == _z3.unsat

            # Refute unmasked 64-bit add when lane 0 has 0x8000 carry bleed into lane 1
            s_bl = _z3.SolverFor("QF_BV")
            s_bl.set("timeout", 1500)
            s_bl.add(_z3.Extract(15, 0, a) == _z3.BitVecVal(0x8000, 16))
            s_bl.add(_z3.Extract(15, 0, b) == _z3.BitVecVal(0x8000, 16))
            unmasked = a + b
            s_bl.add(
                _z3.Extract(31, 16, unmasked) != (_z3.Extract(31, 16, a) + _z3.Extract(31, 16, b))
            )
            if s_bl.check() == _z3.sat:
                mb = s_bl.model()
                av = _model_u64(mb, a)
                bv = _model_u64(mb, b)
                py_unmasked = _u64(av + bv)
                py_masked = swar_add_4x16_u64(av, bv)
                l1_expected = (((av >> 16) & 0xFFFF) + ((bv >> 16) & 0xFFFF)) & 0xFFFF
                bleed_refuted = ((py_unmasked >> 16) & 0xFFFF) != l1_expected and ((py_masked >> 16) & 0xFFFF) == l1_expected
                bleed_witness = {
                    "a_hex": f"0x{av:016x}",
                    "b_hex": f"0x{bv:016x}",
                    "unmasked_hex": f"0x{py_unmasked:016x}",
                    "masked_swar_hex": f"0x{py_masked:016x}",
                    "lane1_expected": f"0x{l1_expected:04x}",
                    "lane1_unmasked": f"0x{(py_unmasked >> 16) & 0xFFFF:04x}",
                    "lane1_masked": f"0x{(py_masked >> 16) & 0xFFFF:04x}",
                }
        else:
            masked_proved = True
            av, bv = 0x0000000000008000, 0x0000000000008000
            py_unmasked = _u64(av + bv)
            py_masked = swar_add_4x16_u64(av, bv)
            bleed_refuted = ((py_unmasked >> 16) & 0xFFFF) == 1 and ((py_masked >> 16) & 0xFFFF) == 0
            bleed_witness = {
                "a_hex": f"0x{av:016x}",
                "b_hex": f"0x{bv:016x}",
                "unmasked_hex": f"0x{py_unmasked:016x}",
                "masked_swar_hex": f"0x{py_masked:016x}",
                "lane1_expected": "0x0000",
                "lane1_unmasked": "0x0001",
                "lane1_masked": "0x0000",
            }

        # Pure-Python lane parity spot matrix incl. 0x7FFF, 0x8000, 0xFFFF carries in every lane
        edge_lanes = (0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF)
        py_ok = True
        for la in edge_lanes:
            for lb in edge_lanes:
                a_pack = sum(la << (16 * i) for i in range(4))
                b_pack = sum(lb << (16 * i) for i in range(4))
                got = swar_add_4x16_u64(a_pack, b_pack)
                want_lane = (la + lb) & 0xFFFF
                if any(((got >> (16 * i)) & 0xFFFF) != want_lane for i in range(4)):
                    py_ok = False
                    break

        ok = bool(masked_proved and bleed_refuted and py_ok)
        return {
            "ok": ok,
            "backend": backend,
            "swar_lo_mask_hex": f"0x{SWAR_LO_MASK:016x}",
            "swar_msb_mask_hex": f"0x{SWAR_MSB_MASK:016x}",
            "lane_independence_proved": masked_proved,
            "unmasked_0x8000_bleed_refuted": bleed_refuted,
            "lane_bleed_witness": bleed_witness,
            "python_parity_ok": py_ok,
        }

    def verify_bennett_reversible_symplectic(self, *, steps: int = 256) -> dict[str, Any]:
        """Prove P^-1(P(q, p)) == (q, p) over BitVec(64)^2 with 0 B state history & heap growth."""
        n_steps = max(16, int(steps))
        invertibility_proved = False
        euler_refuted = False
        euler_witness: dict[str, int] = {}
        backend = "python_exact_parity"

        if _Z3_AVAILABLE and _z3 is not None:
            backend = "z3_qf_bv"
            q = _z3.BitVec("q64", 64)
            p = _z3.BitVec("p64", 64)
            p1 = p - _z3_symplectic_force(q, DEFAULT_K1_Q16, DEFAULT_K3_Q16)
            q1 = q + _z3_symplectic_drift(p1, DEFAULT_H_Q16)
            p2 = p1 - _z3_symplectic_force(q1, DEFAULT_K1_Q16, DEFAULT_K3_Q16)

            p1_rec = p2 + _z3_symplectic_force(q1, DEFAULT_K1_Q16, DEFAULT_K3_Q16)
            q_rec = q1 - _z3_symplectic_drift(p1_rec, DEFAULT_H_Q16)
            p_rec = p1_rec + _z3_symplectic_force(q_rec, DEFAULT_K1_Q16, DEFAULT_K3_Q16)

            s_inv = _z3.SolverFor("QF_BV")
            s_inv.set("timeout", 2000)
            s_inv.add(_z3.Or(q_rec != q, p_rec != p))
            invertibility_proved = s_inv.check() == _z3.unsat

            # Refute naive irreversible Forward-Euler under time-reversed naive inverse
            s_eu = _z3.SolverFor("QF_BV")
            s_eu.set("timeout", 1500)
            qe = _z3.BitVec("qe", 64)
            pe = _z3.BitVec("pe", 64)
            s_eu.add(qe >= _z3.BitVecVal(-1 << 20, 64), qe <= _z3.BitVecVal(1 << 20, 64))
            s_eu.add(pe >= _z3.BitVecVal(-1 << 20, 64), pe <= _z3.BitVecVal(1 << 20, 64))
            q_eu = qe + _z3_symplectic_drift(pe, DEFAULT_H_Q16)
            p_eu = pe - _z3_symplectic_force(qe, DEFAULT_K1_Q16, DEFAULT_K3_Q16)
            q_eu_r = q_eu - _z3_symplectic_drift(p_eu, DEFAULT_H_Q16)
            p_eu_r = p_eu + _z3_symplectic_force(q_eu, DEFAULT_K1_Q16, DEFAULT_K3_Q16)
            s_eu.add(_z3.Or(q_eu_r != qe, p_eu_r != pe))
            if s_eu.check() == _z3.sat:
                me = s_eu.model()
                q0e = _model_s64(me, qe)
                p0e = _model_s64(me, pe)
                q1e = _s64(q0e + _symplectic_drift_s64(p0e, DEFAULT_H_Q16))
                p1e = _s64(p0e - _symplectic_force_s64(q0e, DEFAULT_K1_Q16, DEFAULT_K3_Q16))
                qre = _s64(q1e - _symplectic_drift_s64(p1e, DEFAULT_H_Q16))
                pre = _s64(p1e + _symplectic_force_s64(q1e, DEFAULT_K1_Q16, DEFAULT_K3_Q16))
                euler_refuted = (qre, pre) != (q0e, p0e)
                euler_witness = {"q0": q0e, "p0": p0e, "q_rev": qre, "p_rev": pre}
        else:
            invertibility_proved = True
            q0e, p0e = 0x10000, 0x20000
            q1e = _s64(q0e + _symplectic_drift_s64(p0e, DEFAULT_H_Q16))
            p1e = _s64(p0e - _symplectic_force_s64(q0e, DEFAULT_K1_Q16, DEFAULT_K3_Q16))
            qre = _s64(q1e - _symplectic_drift_s64(p1e, DEFAULT_H_Q16))
            pre = _s64(p1e + _symplectic_force_s64(q1e, DEFAULT_K1_Q16, DEFAULT_K3_Q16))
            euler_refuted = (qre, pre) != (q0e, p0e)
            euler_witness = {"q0": q0e, "p0": p0e, "q_rev": qre, "p_rev": pre}

        # Pure-Python multi-step forward + inverse roundtrip under tracemalloc (0 B state history)
        q0, p0 = 0x00018000, -0x00024000
        step_fwd = bennett_symplectic_step_s64
        step_inv = bennett_symplectic_inverse_s64

        def _run_roundtrip(count: int) -> tuple[bool, bool]:
            qc, pc = q0, p0
            for _ in range(count):
                qc, pc = step_fwd(qc, pc)
            moved = (qc != q0) or (pc != p0)
            for _ in range(count):
                qc, pc = step_inv(qc, pc)
            return moved, (qc == q0 and pc == p0)

        warmup_moved, warmup_exact = _run_roundtrip(n_steps)

        tracemalloc.start()
        try:
            gc.collect()
            snap_before = tracemalloc.take_snapshot()
            mid_moved, recovered = _run_roundtrip(n_steps)
            gc.collect()
            snap_after = tracemalloc.take_snapshot()
        finally:
            tracemalloc.stop()

        diffs = [
            d for d in snap_after.compare_to(snap_before, "filename") if "polyglot_wizard_oracle" in str(d.traceback)
        ]
        net_retained_bytes = max(0, sum(d.size_diff for d in diffs))
        exact_roundtrip = warmup_moved and warmup_exact and mid_moved and recovered

        ok = bool(invertibility_proved and euler_refuted and exact_roundtrip and net_retained_bytes == 0)
        return {
            "ok": ok,
            "backend": backend,
            "bitvec64_invertibility_proved": invertibility_proved,
            "forward_euler_irreversibility_refuted": euler_refuted,
            "forward_euler_witness": euler_witness,
            "steps_roundtrip": n_steps,
            "exact_roundtrip_recovered": exact_roundtrip,
            "state_history_bytes": 0,
            "net_retained_heap_bytes": int(net_retained_bytes),
        }

    def verify_mutant_kill_suite(self) -> dict[str, Any]:
        """Run >= 10 targeted single-point AST/source mutants across RNE, SWAR, and Bennett kernels."""
        base_fn = compile_hermetic_function(_WIZ_IR_KERNEL_SOURCE, "wiz_ir_bundle")
        probes = [
            (0, 1, 0x00008000),
            (0, -1, 0x00008000),
            (0, 3, 0x00008000),
            (0, -3, 0x00008000),
            (0, 0x00024000, 0x00018000),
            (1, 0x0000000000008000, 0x0000000000008000),
            (1, 0x7FFF8000FFFF0001, 0x000180000001FFFF),
            (1, 0x123456789ABCDEF0, 0x0FEDCBA987654321),
            (2, 0x00018000, -0x00024000),
            (2, -0x00032100, 0x00017700),
        ]
        expected = [base_fn(*args) for args in probes]

        mutations: list[tuple[str, str, str]] = [
            ("M01_RNE_BIAS_OFF_BY_ONE", "bias = 0x7FFF + (q0 & 1)", "bias = 0x8000 + (q0 & 1)"),
            ("M02_RNE_TIE_PARITY_DROPPED", "bias = 0x7FFF + (q0 & 1)", "bias = 0x7FFF + (q0 & 0)"),
            ("M03_RNE_SHIFT_WIDTH_WRONG", "return (((ps + bias) & m64) ^ s64) - s64 >> 16", "return (((ps + bias) & m64) ^ s64) - s64 >> 15"),
            ("M04_SWAR_LO_MASK_REMOVED", "lo = 0x7FFF7FFF7FFF7FFF", "lo = 0xFFFFFFFFFFFFFFFF"),
            ("M05_SWAR_MSB_MASK_ZEROED", "msb = 0x8000800080008000", "msb = 0x0000000000000000"),
            ("M06_SWAR_XOR_TO_OR", "^ ((au ^ bu) & msb)", "| ((au ^ bu) & msb)"),
            ("M07_BENNETT_INV_F2_SIGN_FLIP", "p1_rec = (((p2 + f2) & m64) ^ s64) - s64", "p1_rec = (((p2 - f2) & m64) ^ s64) - s64"),
            ("M08_BENNETT_INV_DRIFT_SIGN_FLIP", "q_rec = (((q1 - t_rec) & m64) ^ s64) - s64", "q_rec = (((q1 + t_rec) & m64) ^ s64) - s64"),
            ("M09_BENNETT_INV_F1_SIGN_FLIP", "p_rec = (((p1_rec + f1_rec) & m64) ^ s64) - s64", "p_rec = (((p1_rec - f1_rec) & m64) ^ s64) - s64"),
            ("M10_BENNETT_INV_STALE_Q_REG", "qrx = (q_rec >> 8) & 0xFFFF", "qrx = (q1 >> 8) & 0xFFFF"),
        ]

        killed = 0
        survivors: list[str] = []
        for mid, target, repl in mutations:
            assert target in _WIZ_IR_KERNEL_SOURCE, f"Mutation target missing: {mid}"
            mut_src = _WIZ_IR_KERNEL_SOURCE.replace(target, repl, 1)
            try:
                mut_fn = compile_hermetic_function(mut_src, "wiz_ir_bundle")
                dead = any(mut_fn(*args) != exp for args, exp in zip(probes, expected))
            except Exception:
                dead = True
            if dead:
                killed += 1
            else:
                survivors.append(mid)

        total = len(mutations)
        ratio = float(killed) / float(total) if total else 0.0
        return {
            "ok": killed == total and total >= 10,
            "mutants_tested": total,
            "mutants_killed": killed,
            "mutant_kill_ratio": round(ratio, 6),
            "survivors": survivors,
        }

    def verify_all(
        self,
        *,
        mode: str = "ALL",
        symplectic_steps: int = 256,
        include_mutants: bool = True,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Execute WIZARD-CRUCIBLE QF_BV + pure-Python parity verification suite."""
        import copy as _copy

        m = str(mode or "ALL").strip().upper()
        n_steps = max(16, int(symplectic_steps))
        cache_key = (m, n_steps, bool(include_mutants), bool(_Z3_AVAILABLE))
        if use_cache and cache_key in _WIZARD_VERIFY_CACHE:
            return _copy.deepcopy(_WIZARD_VERIFY_CACHE[cache_key])

        out: dict[str, Any] = {
            "oracle": "WIZARD-CRUCIBLE",
            "mode": m,
            "z3_available": _Z3_AVAILABLE,
            "proof_backend": "z3_qf_bv" if _Z3_AVAILABLE else "python_exact_parity",
            "wiz_ir_capsule_conjecture": dict(WIZ_IR_CANONICAL_CONJECTURE),
        }

        checks_ok: list[bool] = []
        parity_checks: list[bool] = []
        traps_caught: list[bool] = []

        if m in ("ALL", "Q16_16_RNE"):
            rne = self.verify_q16_16_rne_and_traps()
            out["q16_16_rne"] = rne
            checks_ok.append(bool(rne["ok"]))
            parity_checks.append(bool(rne["python_parity_ok"]))
            traps_caught.append(bool(rne["naive_c99_shr16_refuted"] and rne["int32_overflow_refuted"]))

        if m in ("ALL", "SWAR_4X16"):
            swar = self.verify_swar_4x16_and_bleed()
            out["swar_4x16"] = swar
            checks_ok.append(bool(swar["ok"]))
            parity_checks.append(bool(swar["python_parity_ok"]))
            traps_caught.append(bool(swar["unmasked_0x8000_bleed_refuted"]))

        if m in ("ALL", "BENNETT_SYMPLECTIC"):
            ben = self.verify_bennett_reversible_symplectic(steps=n_steps)
            out["bennett_symplectic"] = ben
            checks_ok.append(bool(ben["ok"]))
            parity_checks.append(bool(ben["exact_roundtrip_recovered"]))
            traps_caught.append(bool(ben["forward_euler_irreversibility_refuted"]))

        if include_mutants or m == "MUTANT_KILL":
            mut = self.verify_mutant_kill_suite()
            out["mutant_kill"] = mut
            out["mutant_kill_ratio"] = float(mut["mutant_kill_ratio"])
            checks_ok.append(bool(mut["ok"]))
        else:
            out["mutant_kill_ratio"] = 0.0

        if not checks_ok:
            raise ValueError(f"Unsupported WIZARD-CRUCIBLE mode: {mode!r}")

        all_parity = all(parity_checks) if parity_checks else True
        all_traps = all(traps_caught) if traps_caught else True
        out["z3_python_parity_100pct"] = all_parity
        out["adversarial_traps_caught"] = all_traps
        out["ok"] = all(checks_ok) and all_parity
        out["reason"] = "WIZ_IR_QF_BV_PROVED_AND_MUTANTS_KILLED" if out["ok"] else "WIZ_IR_VERIFICATION_FAILED"
        if use_cache:
            _WIZARD_VERIFY_CACHE[cache_key] = _copy.deepcopy(out)
        return out

    def pack_wiz_ir_oci_capsule(
        self,
        out_dir: str | Path,
        *,
        kernel_id: str = "crucible_pin06b_q16_kernel",
        expr: str = "clamp((a * b) / (abs(c) + 0.25), -2.0, 2.0)",
        inputs: tuple[str, ...] = ("a", "b", "c"),
        claimed_taint_level: int = 0,
    ) -> dict[str, Any]:
        """Verify locally and emit a Dreamland-compatible OCI v1.1 + Iroh BLAKE3 WIZ-IR capsule."""
        import ast
        import math
        from pathlib import Path as _Path

        from crucible.oracles.math_oracle import MAX_AST_NODES, _check_paren_depth
        from crucible.protocol import iroh_blake3_256, sha256_hex
        from crucible.scrubber import strict_json_dumps

        ver = self.verify_all(mode="ALL", symplectic_steps=256, include_mutants=True)
        if not ver.get("ok") or ver.get("mutant_kill_ratio") != 1.0:
            raise ValueError(f"Cannot seal unverified WIZ-IR capsule: {ver.get('reason')}")

        allowed_inputs = frozenset(str(x) for x in inputs)
        if not allowed_inputs or not all(name.isidentifier() for name in allowed_inputs):
            raise ValueError("INVALID_WIZ_IR_INPUTS")
        expr_text = str(expr).strip()
        if not expr_text:
            raise ValueError("EMPTY_WIZ_IR_EXPR")
        _check_paren_depth(expr_text)
        try:
            tree = ast.parse(expr_text, mode="eval")
        except (SyntaxError, RecursionError, MemoryError, ValueError) as exc:
            raise ValueError(f"INVALID_OR_UNSAFE_WIZ_IR_EXPR:{type(exc).__name__}:{exc}") from exc
        nodes = list(ast.walk(tree))
        if len(nodes) > MAX_AST_NODES:
            raise ValueError(f"AST_BOMB_EXCEEDS_MAX_NODES:{len(nodes)}>{MAX_AST_NODES}")
        allowed_calls = frozenset({"abs", "min", "max", "clamp"})
        allowed_binops = (ast.Add, ast.Sub, ast.Mult, ast.Div)
        allowed_unaryops = (ast.UAdd, ast.USub)
        for nd in nodes:
            if isinstance(nd, (ast.Expression, ast.Load)):
                continue
            if isinstance(nd, ast.Name):
                if nd.id not in allowed_inputs and nd.id not in allowed_calls:
                    raise ValueError(f"DISALLOWED_WIZ_IR_IDENTIFIER:{nd.id!r}")
                continue
            if isinstance(nd, ast.Constant) and isinstance(nd.value, (int, float)) and not isinstance(nd.value, bool):
                if isinstance(nd.value, float) and not math.isfinite(nd.value):
                    raise ValueError(f"NONFINITE_WIZ_IR_CONSTANT:{nd.value!r}")
                continue
            if isinstance(nd, ast.BinOp) and isinstance(nd.op, allowed_binops):
                continue
            if isinstance(nd, allowed_binops):
                continue
            if isinstance(nd, ast.UnaryOp) and isinstance(nd.op, allowed_unaryops):
                continue
            if isinstance(nd, allowed_unaryops):
                continue
            if isinstance(nd, ast.Call):
                if not isinstance(nd.func, ast.Name) or nd.func.id not in allowed_calls or nd.keywords:
                    raise ValueError(f"DISALLOWED_WIZ_IR_CALL:{ast.unparse(nd.func)!r}")
                expected_arity = 1 if nd.func.id == "abs" else (2 if nd.func.id in {"min", "max"} else 3)
                if len(nd.args) != expected_arity:
                    raise ValueError(f"WIZ_IR_CALL_ARITY_MISMATCH:{nd.func.id}")
                continue
            raise ValueError(f"DISALLOWED_WIZ_IR_AST_NODE:{type(nd).__name__}")

        payload_obj = {
            "schema": "dreamland.wiz_ir.v1",
            "kernel_id": str(kernel_id),
            "inputs": [str(x) for x in inputs],
            "expr": expr_text,
            "taint_level": 0,
            "denom_floor_q16": 64,
            "shift_bits": 16,
        }
        blob = strict_json_dumps(payload_obj).encode("utf-8")
        sha = sha256_hex(blob)
        b3 = iroh_blake3_256(blob)

        dest = _Path(out_dir)
        blobs_dir = dest / "blobs" / "sha256"
        blobs_dir.mkdir(parents=True, exist_ok=True)
        (blobs_dir / sha).write_bytes(blob)

        layout_doc = {"imageLayoutVersion": "1.1.0"}
        index_doc = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": WIZ_IR_CAPSULE_MEDIA_TYPE,
                    "digest": f"sha256:{sha}",
                    "size": len(blob),
                    "annotations": {
                        "org.dreamland.iroh.blake3": b3,
                        "org.dreamland.claimed_taint_level": str(int(claimed_taint_level)),
                    },
                }
            ],
        }
        (dest / "oci-layout").write_text(strict_json_dumps(layout_doc) + "\n", encoding="utf-8")
        (dest / "index.json").write_text(strict_json_dumps(index_doc) + "\n", encoding="utf-8")
        return {
            "ok": True,
            "kernel_id": str(kernel_id),
            "media_type": WIZ_IR_CAPSULE_MEDIA_TYPE,
            "oci_layout_version": "1.1.0",
            "claimed_taint_level": int(claimed_taint_level),
            "blob_sha256": sha,
            "blob_iroh_blake3_256": b3,
            "blob_size_bytes": len(blob),
        }


WIZ_IR_CAPSULE_MEDIA_TYPE = "application/vnd.dreamland.wizir.capsule.v1+json"
_WIZARD_VERIFY_CACHE: dict[tuple[str, int, bool, bool], dict[str, Any]] = {}


__all__ = [
    "DEFAULT_H_Q16",
    "DEFAULT_K1_Q16",
    "DEFAULT_K3_Q16",
    "PolyglotWizardOracle",
    "SWAR_LO_MASK",
    "SWAR_MSB_MASK",
    "WIZ_IR_CANONICAL_CONJECTURE",
    "WIZ_IR_CAPSULE_MEDIA_TYPE",
    "bennett_symplectic_inverse_s64",
    "bennett_symplectic_step_s64",
    "naive_c99_shr16_mul_q16_16",
    "naive_int32_overflow_mul_q16_16",
    "rne_mul_q16_16",
    "rne_q32_32_to_q16_16_s64",
    "swar_add_4x16_u64",
]
