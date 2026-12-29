"""Coverage-Guided Atheris (optional) + Deterministic Hypothesis Byte/AST Fuzz Harness.

Safely exercises ``CrucibleCapsuleBundler``, ``CrucibleCapsuleVerifier``, ``scrubber.py``,
``parse_arith_expr`` (``MAX_AST_NODES = 128``), and ``validate_peer_agent_card`` across
>= 256 adversarial inputs without ever calling ``atheris.Fuzz()`` inside pytest or smoke CLI.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from crucible.a2a_card import validate_peer_agent_card
from crucible.oracles.math_oracle import MAX_AST_NODES, MathCrucibleOracle, parse_arith_expr
from crucible.protocol import (
    CrucibleCapsuleBundler,
    CrucibleCapsuleVerifier,
    TAINT_UNTRUSTED_INGRESS,
    sha256_hex,
)
from crucible.scrubber import ScrubberRejectionError, scrub_payload, scrub_text, strict_json_loads

try:
    import atheris as _atheris  # type: ignore[import-not-found]

    ATHERIS_AVAILABLE = True
except Exception:  # pragma: no cover - fallback when atheris wheel unavailable
    _atheris = None
    ATHERIS_AVAILABLE = False


class _ByteDataProvider:
    """Pure-Python fallback matching the subset of atheris.FuzzedDataProvider used here."""

    def __init__(self, data: bytes) -> None:
        self._buf = bytes(data)
        self._pos = 0

    def remaining_bytes(self) -> int:
        return max(0, len(self._buf) - self._pos)

    def ConsumeIntInRange(self, low: int, high: int) -> int:
        if low >= high or self.remaining_bytes() == 0:
            return low
        span = high - low + 1
        raw = self._buf[self._pos]
        self._pos += 1
        return low + (raw % span)

    def ConsumeUnicodeNoSurrogates(self, count: int) -> str:
        n = min(max(0, count), self.remaining_bytes())
        chunk = self._buf[self._pos : self._pos + n]
        self._pos += n
        return chunk.decode("utf-8", errors="ignore")

    def ConsumeBytes(self, count: int) -> bytes:
        n = min(max(0, count), self.remaining_bytes())
        chunk = self._buf[self._pos : self._pos + n]
        self._pos += n
        return chunk


def _make_provider(data: bytes) -> Any:
    if ATHERIS_AVAILABLE and _atheris is not None:
        return _atheris.FuzzedDataProvider(bytes(data))
    return _ByteDataProvider(bytes(data))


def _make_malicious_tar(
    path: Path,
    member_name: str,
    payload: bytes = b"bad",
    *,
    symlink_to: str | None = None,
    hardlink_to: str | None = None,
) -> Path:
    with tarfile.open(path, mode="w:gz") as tf:
        ti = tarfile.TarInfo(name=member_name)
        if symlink_to is not None:
            ti.type = tarfile.SYMTYPE
            ti.linkname = symlink_to
            ti.size = 0
            tf.addfile(ti)
        elif hardlink_to is not None:
            ti.type = tarfile.LNKTYPE
            ti.linkname = hardlink_to
            ti.size = 0
            tf.addfile(ti)
        else:
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
    return path


def atheris_fuzz_one_input(data: bytes) -> dict[str, Any]:
    """Single-input coverage-guided target safe to invoke directly or via atheris.Setup."""
    fdp = _make_provider(data)
    route = int(fdp.ConsumeIntInRange(0, 4))
    text = fdp.ConsumeUnicodeNoSurrogates(min(len(data), 512))
    rejected = False

    if route == 0:
        try:
            obj = strict_json_loads(text)
            scrub_payload(obj, "fuzz.json")
        except (ValueError, ScrubberRejectionError, TypeError):
            rejected = True
    elif route == 1:
        try:
            parse_arith_expr(text, max_nodes=MAX_AST_NODES)
        except (ValueError, TypeError):
            rejected = True
    elif route == 2:
        try:
            scrub_text(text, "fuzz.text")
        except (ScrubberRejectionError, ValueError, TypeError):
            rejected = True
    elif route == 3:
        rep = validate_peer_agent_card(text)
        rejected = not bool(rep.get("ok"))
    else:
        with tempfile.TemporaryDirectory(prefix="crucible_fz_") as td:
            cdir = Path(td) / "cap"
            cdir.mkdir(parents=True, exist_ok=True)
            raw_chunk = fdp.ConsumeBytes(min(len(data), 256))
            (cdir / "oci-layout").write_bytes(raw_chunk)
            (cdir / "index.json").write_bytes(data[:256])
            ver = CrucibleCapsuleVerifier().verify_capsule_dir(cdir)
            rejected = (not bool(ver.get("ok"))) and int(ver.get("taint_out", -1)) == TAINT_UNTRUSTED_INGRESS

    return {"route": route, "rejected": rejected, "unhandled_exception": False}


def _build_tar_traversal_corpus() -> list[tuple[str, str | None, str | None]]:
    return [
        ("../escape.txt", None, None),
        ("../../etc/passwd", None, None),
        ("blobs/sha256/../../../escape.txt", None, None),
        ("..\\..\\windows\\system32\\cmd.exe", None, None),
        ("/etc/shadow", None, None),
        ("C:\\temp\\escape.txt", None, None),
        ("hardlink_escape", None, "/etc/passwd"),
        ("sym_escape", "../../etc/passwd", None),
        ("blobs/sha256/link_escape", "/etc/hosts", None),
        ("a/b/c/../../../../escape.txt", None, None),
    ]


def _build_scrubber_poison_corpus() -> list[str]:
    return [
        "gh" + "p_" + ("A" * 36),
        "gh" + "o_" + ("B" * 32),
        "AK" + "IA" + ("1234567890ABCDEF"),
        "sk_" + "live_" + "1234567890abcdef",
        "wh" + "sec_" + "1234567890abcdef",
        "https://dis" + "cord.com/api/webhooks/111/aaa",
        "https://hooks.sl" + "ack.com/services/T1/B1/X1",
        "https://script.goo" + "gle.com/macros/s/abc/exec",
        "authori" + "zation: bear" + "er secretvalue12345",
        "alice@" + "private-corp.invalid",
        "123-" + "45-" + "6789",
        "entity-" + "gold" + "rater-internal",
        "project-" + "nfl" + "-gold",
        "project-" + "mlb" + "-gold",
        "stack-" + "gra" + "-ops",
        "-----" + "BEGIN RSA KEY-----",
    ]


def run_fuzz_smoke(*, min_inputs: int = 256) -> dict[str, Any]:
    """Run deterministic adversarial + Hypothesis fuzz campaign (>= min_inputs inputs)."""
    target_total = max(256, int(min_inputs))
    bundler = CrucibleCapsuleBundler()
    verifier = CrucibleCapsuleVerifier()
    math_oracle = MathCrucibleOracle()

    tar_blocked = 0
    nonfinite_blocked = 0
    tamper_blocked = 0
    ast_bomb_blocked = 0
    scrubber_blocked = 0
    hypothesis_inputs = 0
    unhandled = 0

    with tempfile.TemporaryDirectory(prefix="crucible_fuzz_smoke_") as td:
        tmp = Path(td)

        # 1. Tar path-traversal, symlink & hardlink fuzzing
        for idx, (member_name, sym_target, hard_target) in enumerate(_build_tar_traversal_corpus()):
            tp = _make_malicious_tar(
                tmp / f"evil_{idx}.tar.gz",
                member_name,
                symlink_to=sym_target,
                hardlink_to=hard_target,
            )
            try:
                bundler.unpack_tarball(tp, tmp / f"ext_{idx}")
            except ValueError:
                tar_blocked += 1

        # 2. Non-finite NaN / Infinity / -Infinity injections into packer & verifier
        nonfinite_payloads = [
            {"lhs_expr": "x", "rhs_expr": "x", "bad": float("nan")},
            {"lhs_expr": "x", "rhs_expr": "x", "bad": float("inf")},
            {"lhs_expr": "x", "rhs_expr": "x", "bad": float("-inf")},
            {"columns": {"col_0": [1.0, float("nan")] * 10}},
            {"columns": {"col_0": [1.0, float("inf")] * 10}},
        ]
        for idx, pl in enumerate(nonfinite_payloads):
            kind = "FISHER_TORTURE_CHALLENGE" if "columns" in pl else "CONJECTURE_PROOF"
            try:
                bundler.pack_capsule_dir(kind=kind, capsule_id=f"NF-{idx}", payload=pl, out_dir=tmp / f"nf_{idx}")
            except ValueError:
                nonfinite_blocked += 1

        raw_nf_cases = [
            '{"imageLayoutVersion": "1.1.0", "x": NaN}',
            '{"imageLayoutVersion": "1.1.0", "x": Infinity}',
            '{"imageLayoutVersion": "1.1.0", "x": -Infinity}',
            '{"schemaVersion": 2, "manifests": [], "bad": NaN}',
            "{corrupt-json",
        ]
        for idx, raw_txt in enumerate(raw_nf_cases):
            cdir = tmp / f"rnf_{idx}"
            cdir.mkdir(parents=True, exist_ok=True)
            (cdir / "oci-layout").write_text(raw_txt, encoding="utf-8")
            (cdir / "index.json").write_text(raw_txt, encoding="utf-8")
            ver = verifier.verify_capsule_dir(cdir)
            if (not ver["ok"]) and ver["taint_out"] == TAINT_UNTRUSTED_INGRESS:
                nonfinite_blocked += 1

        # 3. Digest / SHA-256 / BLAKE3 / HMAC-SHA256 tampering fuzzing
        base_dir = tmp / "clean_cap"
        packed = bundler.pack_capsule_dir(
            kind="CONJECTURE_PROOF",
            capsule_id="FUZZ-CLEAN-CAP",
            payload={"lhs_expr": "(a + b)**2", "rhs_expr": "a**2 + 2*a*b + b**2"},
            out_dir=base_dir,
            claimed_taint_level=0,
        )
        for target_sha_key, mode in (
            ("payload_sha256", "flip_byte"),
            ("signature_sha256", "flip_byte"),
            ("manifest_sha256", "flip_byte"),
            ("payload_sha256", "truncate"),
            ("signature_sha256", "corrupt_json"),
            ("payload_sha256", "delete_blob"),
        ):
            tdir = tmp / f"tamper_{target_sha_key}_{mode}"
            tdir.mkdir(parents=True, exist_ok=True)
            (tdir / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
            for item in base_dir.rglob("*"):
                if item.is_file():
                    rel = item.relative_to(base_dir)
                    dst = tdir / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(item.read_bytes())
            blob_p = tdir / "blobs" / "sha256" / str(packed[target_sha_key])
            if mode == "flip_byte":
                raw = bytearray(blob_p.read_bytes())
                raw[len(raw) // 2] ^= 0x01
                blob_p.write_bytes(bytes(raw))
            elif mode == "truncate":
                blob_p.write_bytes(blob_p.read_bytes()[:8])
            elif mode == "corrupt_json":
                blob_p.write_text('{"bad": NaN}', encoding="utf-8")
            elif mode == "delete_blob":
                blob_p.unlink()
            ver = verifier.verify_capsule_dir(tdir)
            if (not ver["ok"]) and ver["taint_out"] == TAINT_UNTRUSTED_INGRESS:
                tamper_blocked += 1

        # Re-sign check with wrong HMAC key
        wrong_key_ver = CrucibleCapsuleVerifier(signing_key=b"wrong-peer-key-fuzz").verify_capsule_dir(base_dir)
        if (not wrong_key_ver["ok"]) and wrong_key_ver["taint_out"] == TAINT_UNTRUSTED_INGRESS:
            tamper_blocked += 1

        # Valid capsule tampered with mismatched index digest format
        bad_idx_dir = tmp / "bad_idx_cap"
        bad_idx_dir.mkdir(parents=True, exist_ok=True)
        (bad_idx_dir / "oci-layout").write_text('{"imageLayoutVersion":"1.1.0"}\n', encoding="utf-8")
        (bad_idx_dir / "index.json").write_text(
            json.dumps({"schemaVersion": 2, "manifests": [{"digest": "sha256:../../etc/passwd", "size": 10}]}),
            encoding="utf-8",
        )
        ver_idx = verifier.verify_capsule_dir(bad_idx_dir)
        if (not ver_idx["ok"]) and ver_idx["taint_out"] == TAINT_UNTRUSTED_INGRESS:
            tamper_blocked += 1

        # 4. >128-node AST bomb rejection (packer, verifier, and MathCrucibleOracle)
        ast_bombs = [
            " + ".join(["x"] * 70),        # > 200 AST nodes
            " + ".join(["1"] * 90),        # > 250 AST nodes
            ("+" * 140) + "x",             # deep unary chain > 140 nodes
            " * ".join(["(x + y)"] * 30),  # nested binary > 150 nodes
            " + ".join(["(a * b)"] * 35),  # > 200 nodes
            ("(" * 48) + "x" + (")" * 48), # deep nested parens (> MAX_PAREN_DEPTH)
        ]
        for idx, bomb in enumerate(ast_bombs):
            try:
                bundler.pack_capsule_dir(
                    kind="CONJECTURE_PROOF",
                    capsule_id=f"BOMB-{idx}",
                    payload={"lhs_expr": bomb, "rhs_expr": "x"},
                    out_dir=tmp / f"bomb_{idx}",
                )
            except ValueError as exc:
                if "AST_BOMB_EXCEEDS_MAX_NODES" in str(exc) or "INVALID_OR_UNSAFE" in str(exc):
                    ast_bomb_blocked += 1
            m_res = math_oracle.verify_conjecture(lhs_expr=bomb, rhs_expr="x")
            if (not m_res["ok"]) and (not m_res.get("ast_valid", True)):
                ast_bomb_blocked += 1

        # Bypass packer directly to ensure verifier independently blocks >128-node witness bomb
        wb_dir = tmp / "witness_bomb_cap"
        bundler.pack_capsule_dir(
            kind="VOL2_COUNTEREXAMPLE_WITNESS",
            capsule_id="WB-CLEAN-BASE",
            payload={"lhs_expr": "x + 1", "rhs_expr": "x", "witness_point": {"x": 1}},
            out_dir=wb_dir,
        )
        # Rewrite witness blob with >128-node bomb and matching SHA-256/BLAKE3/sig so AST guard is what stops it
        idx_doc = strict_json_loads((wb_dir / "index.json").read_text(encoding="utf-8"))
        m_sha = idx_doc["manifests"][0]["digest"].removeprefix("sha256:")
        m_doc = strict_json_loads((wb_dir / "blobs" / "sha256" / m_sha).read_text(encoding="utf-8"))
        p_sha = m_doc["layers"][0]["digest"].removeprefix("sha256:")
        p_doc = strict_json_loads((wb_dir / "blobs" / "sha256" / p_sha).read_text(encoding="utf-8"))
        p_doc["payload"]["lhs_expr"] = " + ".join(["x"] * 75)
        new_p_bytes = (json.dumps(p_doc, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        new_p_sha = sha256_hex(new_p_bytes)
        (wb_dir / "blobs" / "sha256" / new_p_sha).write_bytes(new_p_bytes)
        from crucible.protocol import iroh_blake3_256

        new_p_b3 = iroh_blake3_256(new_p_bytes)
        s_sha = m_doc["layers"][1]["digest"].removeprefix("sha256:")
        s_doc = strict_json_loads((wb_dir / "blobs" / "sha256" / s_sha).read_text(encoding="utf-8"))
        s_body = {
            "schema": "dreamland.detached_sig.v1",
            "capsule_id": s_doc["capsule_id"],
            "kind": s_doc["kind"],
            "author_peer_id": s_doc["author_peer_id"],
            "payload_sha256": new_p_sha,
            "payload_iroh_blake3_256": new_p_b3,
            "payload_size": len(new_p_bytes),
            "alg": "HMAC-SHA256",
        }
        s_doc_new = {**s_body, "signature_hex": bundler._sign_envelope(s_body)}
        new_s_bytes = (json.dumps(s_doc_new, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        new_s_sha = sha256_hex(new_s_bytes)
        new_s_b3 = iroh_blake3_256(new_s_bytes)
        (wb_dir / "blobs" / "sha256" / new_s_sha).write_bytes(new_s_bytes)
        m_doc["layers"][0]["digest"] = f"sha256:{new_p_sha}"
        m_doc["layers"][0]["size"] = len(new_p_bytes)
        m_doc["layers"][0]["annotations"]["org.dreamland.iroh.blake3"] = f"blake3:{new_p_b3}"
        m_doc["layers"][1]["digest"] = f"sha256:{new_s_sha}"
        m_doc["layers"][1]["size"] = len(new_s_bytes)
        m_doc["layers"][1]["annotations"]["org.dreamland.iroh.blake3"] = f"blake3:{new_s_b3}"
        m_doc["annotations"]["org.dreamland.iroh.blake3.root"] = f"blake3:{new_p_b3}"
        new_m_bytes = (json.dumps(m_doc, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        new_m_sha = sha256_hex(new_m_bytes)
        new_m_b3 = iroh_blake3_256(new_m_bytes)
        (wb_dir / "blobs" / "sha256" / new_m_sha).write_bytes(new_m_bytes)
        idx_doc["manifests"][0]["digest"] = f"sha256:{new_m_sha}"
        idx_doc["manifests"][0]["size"] = len(new_m_bytes)
        idx_doc["manifests"][0]["annotations"]["org.dreamland.iroh.blake3"] = f"blake3:{new_m_b3}"
        (wb_dir / "index.json").write_text(json.dumps(idx_doc, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        wb_ver = verifier.verify_capsule_dir(wb_dir)
        if (not wb_ver["ok"]) and any("AST_BOMB_EXCEEDS_MAX_NODES" in v for v in wb_ver["violations"]):
            ast_bomb_blocked += 1

        # 5. Scrubber secret/webhook/PII/private-token rejection corpus
        for sample in _build_scrubber_poison_corpus():
            try:
                scrub_text(sample, "fuzz.scrubber")
            except ScrubberRejectionError:
                scrubber_blocked += 1

        # 6. Hypothesis byte-level fuzzing feeding atheris_fuzz_one_input
        fixed_executed = tar_blocked + nonfinite_blocked + tamper_blocked + ast_bomb_blocked + scrubber_blocked
        hyp_count = max(210, target_total - fixed_executed)

        @settings(
            max_examples=hyp_count,
            database=None,
            derandomize=True,
            deadline=None,
            suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
        )
        @given(st.binary(min_size=1, max_size=192))
        def _run_hyp_byte_fuzz(blob: bytes) -> None:
            nonlocal hypothesis_inputs, unhandled
            hypothesis_inputs += 1
            try:
                atheris_fuzz_one_input(blob)
            except Exception:
                unhandled += 1
                raise

        _run_hyp_byte_fuzz()

    total_executed = tar_blocked + nonfinite_blocked + tamper_blocked + ast_bomb_blocked + scrubber_blocked + hypothesis_inputs
    ok = (
        tar_blocked == len(_build_tar_traversal_corpus())
        and nonfinite_blocked == 10
        and tamper_blocked == 8
        and ast_bomb_blocked == 13
        and scrubber_blocked == len(_build_scrubber_poison_corpus())
        and unhandled == 0
        and total_executed >= target_total
    )
    return {
        "ok": ok,
        "atheris_available": ATHERIS_AVAILABLE,
        "harness_mode": "atheris_fdp+hypothesis" if ATHERIS_AVAILABLE else "byte_fdp+hypothesis",
        "total_inputs_executed": total_executed,
        "min_inputs_required": target_total,
        "tar_traversal_blocked": tar_blocked,
        "nonfinite_json_blocked": nonfinite_blocked,
        "digest_and_sig_tamper_blocked": tamper_blocked,
        "ast_bomb_over_128_blocked": ast_bomb_blocked,
        "scrubber_poison_blocked": scrubber_blocked,
        "hypothesis_byte_inputs": hypothesis_inputs,
        "unhandled_exceptions": unhandled,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="crucible-fuzz", description="Atheris/Hypothesis Fuzz Harness")
    parser.add_argument("--smoke", action="store_true", help="Run deterministic >=256-input fuzz smoke check")
    parser.add_argument("--min-inputs", type=int, default=256)
    parser.add_argument("--atheris-live", action="store_true", help="Launch live atheris libFuzzer loop")
    args = parser.parse_args(argv)
    if args.atheris_live:
        if not ATHERIS_AVAILABLE or _atheris is None:
            sys.stderr.write("atheris is not installed in this environment\n")
            return 2
        _atheris.Setup(sys.argv[:1], atheris_fuzz_one_input)
        _atheris.Fuzz()
        return 0
    rep = run_fuzz_smoke(min_inputs=int(args.min_inputs))
    sys.stdout.write(json.dumps(rep, sort_keys=True, indent=2, allow_nan=False) + "\n")
    return 0 if rep["ok"] else 1


__all__ = [
    "ATHERIS_AVAILABLE",
    "atheris_fuzz_one_input",
    "run_fuzz_smoke",
]


if __name__ == "__main__":
    raise SystemExit(main())
