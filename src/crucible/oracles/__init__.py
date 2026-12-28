"""Four-Domain Adversarial Falsification Oracles for Project Crucible v0.1.0."""

from __future__ import annotations

from crucible.oracles.arch_oracle import ArchCrucibleOracle, ArchEdge, ArchNode
from crucible.oracles.code_oracle import CodeCrucibleOracle
from crucible.oracles.math_oracle import MathCrucibleOracle
from crucible.oracles.meta_oracle import MetaCrucibleOracle

__all__ = [
    "ArchCrucibleOracle",
    "ArchEdge",
    "ArchNode",
    "CodeCrucibleOracle",
    "MathCrucibleOracle",
    "MetaCrucibleOracle",
]
