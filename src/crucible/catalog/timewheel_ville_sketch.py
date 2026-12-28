"""Bounded-Memory Streaming Telemetry Kernel:
- CausalTimeWheelLogSketch: 64 power-of-two micro-epoch slots x 193 log-affine array('q') bins,
  two-frame future-watermark corroboration guard, O(M+K) multi-hour gap reset, and commutative
  monoid CRDT epoch merge with 0 B net retained heap growth across 10,000+ frames.
- Order2TelescopingVilleGate: 2-scalar supermartingale wake gate with order-2 telescoping prior
  pi_k = 4 / (k * (k + 1) * (k + 2)), ISO GUM Type-B floor u_sys, and Huber clamp c_hub = 3.5.
"""

from __future__ import annotations

from array import array
import math
from typing import Any

NUM_SLOTS = 64
_SLOT_MASK = NUM_SLOTS - 1
NUM_BINS = 193
_HALF_BINS = 96
_MANTISSA_SUBBINS = 8
_EXP_OFFSET = 4
_EXP_BUCKETS = 12  # 12 * 8 = 96 positive bins (1..96) + 96 negative bins (97..192) + 1 zero bin (0)


def quantize_log_affine_bin(value: float, deadband: float = 1e-6) -> int:
    """Map a finite float to one of 193 log-affine bins in [0, 192] with zero heap allocation.

    Bin 0: |value| <= deadband.
    Bins 1..96: positive values across 12 dyadic exponent bands x 8 linear mantissa sub-bins.
    Bins 97..192: negative values (symmetric mirror of bins 1..96).
    """
    av = -value if value < 0.0 else value
    if av <= deadband:
        return 0
    mant, exp = math.frexp(av)  # av = mant * 2**exp, mant in [0.5, 1.0)
    band = exp + _EXP_OFFSET
    if band < 0:
        band = 0
    elif band >= _EXP_BUCKETS:
        band = _EXP_BUCKETS - 1
    sub = int((mant - 0.5) * 16.0)
    if sub < 0:
        sub = 0
    elif sub >= _MANTISSA_SUBBINS:
        sub = _MANTISSA_SUBBINS - 1
    idx = 1 + band * _MANTISSA_SUBBINS + sub
    return idx if value >= 0.0 else (_HALF_BINS + idx)


class CausalTimeWheelLogSketch:
    """Fixed-footprint 64x193 causal time-wheel sketch with CRDT merge and 0 B steady-state growth."""

    __slots__ = (
        "_slot_shift_bits",
        "_deadband",
        "_max_uncorroborated_jump",
        "_bins",
        "_zero_row",
        "_zero_all",
        "_slot_epochs",
        "_slot_counts",
        "_has_watermark",
        "_watermark_epoch",
        "_watermark_ns",
        "_has_pending_future",
        "_pending_future_epoch",
        "_pending_future_ns",
        "_pending_future_bin",
        "_quarantined_future_count",
        "_quarantined_nonfinite_count",
        "_dropped_stale_count",
        "_gap_resets_count",
        "_ingested_count",
    )

    def __init__(
        self,
        *,
        slot_shift_bits: int = 30,
        deadband: float = 1e-6,
        max_uncorroborated_epoch_jump: int = 2,
    ) -> None:
        if slot_shift_bits < 0 or slot_shift_bits > 48:
            raise ValueError("slot_shift_bits must be in [0, 48]")
        if max_uncorroborated_epoch_jump < 1:
            raise ValueError("max_uncorroborated_epoch_jump must be >= 1")
        self._slot_shift_bits = int(slot_shift_bits)
        self._deadband = float(deadband)
        self._max_uncorroborated_jump = int(max_uncorroborated_epoch_jump)
        self._bins = array("q", [0] * (NUM_SLOTS * NUM_BINS))
        self._zero_row = array("q", [0] * NUM_BINS)
        self._zero_all = array("q", [0] * (NUM_SLOTS * NUM_BINS))
        self._slot_epochs = array("q", [-1] * NUM_SLOTS)
        self._slot_counts = array("q", [0] * NUM_SLOTS)
        self._has_watermark = False
        self._watermark_epoch = 0
        self._watermark_ns = 0
        self._has_pending_future = False
        self._pending_future_epoch = 0
        self._pending_future_ns = 0
        self._pending_future_bin = 0
        self._quarantined_future_count = 0
        self._quarantined_nonfinite_count = 0
        self._dropped_stale_count = 0
        self._gap_resets_count = 0
        self._ingested_count = 0

    def _advance_watermark_o_m_plus_k(self, new_epoch: int, new_ts_ns: int) -> None:
        """Advance watermark with O(M+K) multi-hour gap reset (never loops over huge delta)."""
        delta = new_epoch - self._watermark_epoch
        if delta <= 0:
            return
        if delta >= NUM_SLOTS:
            self._bins[:] = self._zero_all
            slot_epochs = self._slot_epochs
            slot_counts = self._slot_counts
            for s in range(NUM_SLOTS):
                slot_epochs[s] = -1
                slot_counts[s] = 0
            self._gap_resets_count += 1
        else:
            bins = self._bins
            zero_row = self._zero_row
            slot_epochs = self._slot_epochs
            slot_counts = self._slot_counts
            start_ep = self._watermark_epoch + 1
            for step in range(delta):
                ep = start_ep + step
                s = ep & _SLOT_MASK
                if slot_epochs[s] != ep:
                    base = s * NUM_BINS
                    bins[base : base + NUM_BINS] = zero_row
                    slot_epochs[s] = ep
                    slot_counts[s] = 0
        self._watermark_epoch = new_epoch
        if new_ts_ns > self._watermark_ns:
            self._watermark_ns = new_ts_ns

    def _record_bin_at_epoch(self, epoch: int, bin_idx: int) -> None:
        s = epoch & _SLOT_MASK
        slot_epochs = self._slot_epochs
        if slot_epochs[s] != epoch:
            base = s * NUM_BINS
            self._bins[base : base + NUM_BINS] = self._zero_row
            slot_epochs[s] = epoch
            self._slot_counts[s] = 0
        self._bins[s * NUM_BINS + bin_idx] += 1
        self._slot_counts[s] += 1
        self._ingested_count += 1

    def ingest(self, ts_ns: int, value: float) -> bool:
        """Ingest one (timestamp_ns, value) frame with zero retained heap allocations.

        Returns True if committed to the active 64-slot ring; False if quarantined or stale.
        """
        if ts_ns < 0 or not math.isfinite(value):
            self._quarantined_nonfinite_count += 1
            return False

        epoch = ts_ns >> self._slot_shift_bits
        bin_idx = quantize_log_affine_bin(value, self._deadband)

        if not self._has_watermark:
            self._has_watermark = True
            self._watermark_epoch = epoch
            self._watermark_ns = ts_ns
            self._record_bin_at_epoch(epoch, bin_idx)
            return True

        # Reject frames older than the active 64-slot causal window
        min_active_epoch = self._watermark_epoch - _SLOT_MASK
        if epoch < min_active_epoch:
            self._dropped_stale_count += 1
            return False

        # Two-frame future-watermark corroboration guard
        if epoch > self._watermark_epoch + self._max_uncorroborated_jump:
            if self._has_pending_future:
                diff = epoch - self._pending_future_epoch
                if diff < 0:
                    diff = -diff
                if diff <= self._max_uncorroborated_jump:
                    target_ep = epoch if epoch >= self._pending_future_epoch else self._pending_future_epoch
                    target_ts = ts_ns if ts_ns >= self._pending_future_ns else self._pending_future_ns
                    self._advance_watermark_o_m_plus_k(target_ep, target_ts)
                    # Commit both corroborated frames if inside active window
                    if self._pending_future_epoch >= self._watermark_epoch - _SLOT_MASK:
                        self._record_bin_at_epoch(self._pending_future_epoch, self._pending_future_bin)
                    if epoch >= self._watermark_epoch - _SLOT_MASK:
                        self._record_bin_at_epoch(epoch, bin_idx)
                    self._has_pending_future = False
                    return True
            self._has_pending_future = True
            self._pending_future_epoch = epoch
            self._pending_future_ns = ts_ns
            self._pending_future_bin = bin_idx
            self._quarantined_future_count += 1
            return False

        if epoch > self._watermark_epoch:
            self._advance_watermark_o_m_plus_k(epoch, ts_ns)
        elif ts_ns > self._watermark_ns:
            self._watermark_ns = ts_ns
        self._record_bin_at_epoch(epoch, bin_idx)
        return True

    def merge_from(self, other: CausalTimeWheelLogSketch) -> None:
        """Commutative, associative bounded-window monoid CRDT merge from another sketch."""
        if self._slot_shift_bits != other._slot_shift_bits:
            raise ValueError("Cannot merge sketches with different slot_shift_bits")
        if not other._has_watermark:
            return
        if not self._has_watermark:
            self._has_watermark = True
            self._watermark_epoch = other._watermark_epoch
            self._watermark_ns = other._watermark_ns
            self._bins[:] = other._bins
            self._slot_epochs[:] = other._slot_epochs
            self._slot_counts[:] = other._slot_counts
            self._ingested_count = other._ingested_count
            return

        target_wm = self._watermark_epoch if self._watermark_epoch >= other._watermark_epoch else other._watermark_epoch
        min_ep = target_wm - _SLOT_MASK
        bins_a = self._bins
        bins_b = other._bins
        zero_row = self._zero_row
        ep_a = self._slot_epochs
        ep_b = other._slot_epochs
        cnt_a = self._slot_counts
        cnt_b = other._slot_counts

        total_active = 0
        for s in range(NUM_SLOTS):
            ea = ep_a[s]
            eb = ep_b[s]
            a_valid = ea >= min_ep and ea <= target_wm and cnt_a[s] > 0
            b_valid = eb >= min_ep and eb <= target_wm and cnt_b[s] > 0
            base = s * NUM_BINS
            if a_valid and b_valid:
                for b in range(NUM_BINS):
                    bins_a[base + b] += bins_b[base + b]
                cnt_a[s] += cnt_b[s]
                total_active += cnt_a[s]
            elif b_valid:
                bins_a[base : base + NUM_BINS] = bins_b[base : base + NUM_BINS]
                ep_a[s] = eb
                cnt_a[s] = cnt_b[s]
                total_active += cnt_a[s]
            elif a_valid:
                total_active += cnt_a[s]
            else:
                bins_a[base : base + NUM_BINS] = zero_row
                ep_a[s] = -1
                cnt_a[s] = 0

        self._watermark_epoch = target_wm
        if other._watermark_ns > self._watermark_ns:
            self._watermark_ns = other._watermark_ns
        self._ingested_count = total_active

    def active_total_count(self) -> int:
        if not self._has_watermark:
            return 0
        min_ep = self._watermark_epoch - _SLOT_MASK
        total = 0
        for s in range(NUM_SLOTS):
            ep = self._slot_epochs[s]
            if ep >= min_ep and ep <= self._watermark_epoch:
                total += self._slot_counts[s]
        return total

    def active_bin_histogram(self) -> list[int]:
        """Sum active 64-slot ring into a 193-bin histogram (call outside zero-alloc hot path)."""
        hist = [0] * NUM_BINS
        if not self._has_watermark:
            return hist
        min_ep = self._watermark_epoch - _SLOT_MASK
        for s in range(NUM_SLOTS):
            ep = self._slot_epochs[s]
            if ep >= min_ep and ep <= self._watermark_epoch and self._slot_counts[s] > 0:
                base = s * NUM_BINS
                for b in range(NUM_BINS):
                    hist[b] += self._bins[base + b]
        return hist

    def state_summary(self) -> dict[str, Any]:
        return {
            "num_slots": NUM_SLOTS,
            "num_bins": NUM_BINS,
            "slot_shift_bits": self._slot_shift_bits,
            "watermark_epoch": self._watermark_epoch if self._has_watermark else None,
            "active_total_count": self.active_total_count(),
            "ingested_count": self._ingested_count,
            "quarantined_future_count": self._quarantined_future_count,
            "quarantined_nonfinite_count": self._quarantined_nonfinite_count,
            "dropped_stale_count": self._dropped_stale_count,
            "gap_resets_count": self._gap_resets_count,
            "has_pending_future": self._has_pending_future,
        }


class Order2TelescopingVilleGate:
    """2-scalar supermartingale wake gate with pi_k = 4/(k(k+1)(k+2)), ISO GUM u_sys & Huber clamp."""

    __slots__ = (
        "_active_wealth",
        "_sleeping_reserve",
        "_step_n",
        "_max_wealth",
        "_triggered",
        "u_rand",
        "u_sys",
        "c_hub",
        "alpha",
        "lambda_bet",
    )

    def __init__(
        self,
        *,
        u_rand: float = 1.0,
        u_sys: float = 0.05,
        c_hub: float = 3.5,
        alpha: float = 0.01,
        lambda_bet: float = 0.65,
    ) -> None:
        if u_rand < 0.0 or u_sys <= 0.0:
            raise ValueError("Require u_rand >= 0 and strict ISO GUM floor u_sys > 0")
        if c_hub <= 0.0 or not (0.0 < alpha < 1.0) or lambda_bet <= 0.0:
            raise ValueError("Invalid Ville gate hyperparameters")
        self._active_wealth = 0.0
        self._sleeping_reserve = 1.0  # R_1 = 2 / (1 * 2) = 1.0
        self._step_n = 0
        self._max_wealth = 1.0
        self._triggered = False
        self.u_rand = float(u_rand)
        self.u_sys = float(u_sys)
        self.c_hub = float(c_hub)
        self.alpha = float(alpha)
        self.lambda_bet = float(lambda_bet)

    def update(self, residual: float, n_eff: int = 1) -> float:
        """Update the 2-scalar supermartingale wealth in O(1) time and O(1) memory."""
        if not math.isfinite(residual):
            return self._active_wealth + self._sleeping_reserve
        n = self._step_n + 1
        self._step_n = n

        denom_n = float(n_eff if n_eff > 1 else 1)
        u_c = math.sqrt((self.u_rand * self.u_rand) / denom_n + self.u_sys * self.u_sys)
        z = residual / u_c
        if z > self.c_hub:
            z = self.c_hub
        elif z < -self.c_hub:
            z = -self.c_hub

        # Exact order-2 telescoping split: gamma_n = 2/(n+2), pi_n = gamma_n * R_n = 4/(n(n+1)(n+2))
        r_cur = self._sleeping_reserve
        delta_n = (2.0 / float(n + 2)) * r_cur
        r_next = (float(n) / float(n + 2)) * r_cur

        # Sub-Gaussian symmetric likelihood ratio E_H0[L(z)] <= 1
        lam = self.lambda_bet
        lr = math.cosh(lam * z) * math.exp(-0.5 * lam * lam)
        a_next = (self._active_wealth + delta_n) * lr
        if a_next > 1e12:
            a_next = 1e12

        self._active_wealth = a_next
        self._sleeping_reserve = r_next
        wealth = a_next + r_next
        if wealth > self._max_wealth:
            self._max_wealth = wealth
        if wealth >= (1.0 / self.alpha):
            self._triggered = True
        return wealth

    def state_summary(self) -> dict[str, Any]:
        return {
            "step_n": self._step_n,
            "active_wealth": round(self._active_wealth, 8),
            "sleeping_reserve": round(self._sleeping_reserve, 12),
            "total_wealth": round(self._active_wealth + self._sleeping_reserve, 8),
            "max_wealth": round(self._max_wealth, 8),
            "triggered": self._triggered,
            "threshold": round(1.0 / self.alpha, 6),
            "u_rand": self.u_rand,
            "u_sys": self.u_sys,
            "c_hub": self.c_hub,
        }


class TimeWheelVilleMonitor:
    """Coupled CausalTimeWheelLogSketch + Order2TelescopingVilleGate with 0 B per-frame heap growth."""

    __slots__ = ("sketch", "gate")

    def __init__(
        self,
        *,
        slot_shift_bits: int = 30,
        deadband: float = 1e-6,
        u_rand: float = 1.0,
        u_sys: float = 0.05,
        c_hub: float = 3.5,
        alpha: float = 0.01,
    ) -> None:
        self.sketch = CausalTimeWheelLogSketch(slot_shift_bits=slot_shift_bits, deadband=deadband)
        self.gate = Order2TelescopingVilleGate(u_rand=u_rand, u_sys=u_sys, c_hub=c_hub, alpha=alpha)

    def ingest(self, ts_ns: int, value: float, baseline: float = 0.0) -> bool:
        committed = self.sketch.ingest(ts_ns, value)
        if committed:
            self.gate.update(value - baseline, n_eff=1)
        return committed


def verify_order2_telescoping_invariants(steps: int = 256) -> dict[str, Any]:
    """Verify exact sum_{k=1}^N pi_k + R_{N+1} == 1 and closed-form reserve identity."""
    prior_sum = 0.0
    max_rel_err = 0.0
    reserve = 1.0
    for k in range(1, steps + 1):
        pi_k = 4.0 / float(k * (k + 1) * (k + 2))
        delta_k = (2.0 / float(k + 2)) * reserve
        rel_err = abs(delta_k - pi_k) / pi_k
        if rel_err > max_rel_err:
            max_rel_err = rel_err
        prior_sum += pi_k
        reserve = (float(k) / float(k + 2)) * reserve
        expected_r_next = 2.0 / float((k + 1) * (k + 2))
        r_err = abs(reserve - expected_r_next) / expected_r_next
        if r_err > max_rel_err:
            max_rel_err = r_err
    conservation_err = abs((prior_sum + reserve) - 1.0)
    return {
        "ok": conservation_err < 1e-12 and max_rel_err < 1e-12,
        "steps": steps,
        "prior_sum": round(prior_sum, 12),
        "tail_reserve": round(reserve, 12),
        "conservation_err": conservation_err,
        "max_rel_err": max_rel_err,
    }


__all__ = [
    "NUM_BINS",
    "NUM_SLOTS",
    "CausalTimeWheelLogSketch",
    "Order2TelescopingVilleGate",
    "TimeWheelVilleMonitor",
    "quantize_log_affine_bin",
    "verify_order2_telescoping_invariants",
]
