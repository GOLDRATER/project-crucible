"""Project Crucible v0.1.0 — 6-Stage DiscoveryEnvelope, Hash-Chained ScarLedger,
and Tile 5.2 (PIN-06) OCI v1.1 + Spec-Exact Iroh BLAKE3 Epistemic Capsule Protocol.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import io
import os
import re
import struct
import tarfile
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, Sequence

from crucible.scrubber import (
    ScrubberRejectionError,
    assert_no_nan_or_inf,
    scrub_payload,
    scrub_text,
    strict_json_dumps,
    strict_json_loads,
)

# Tile 5.2 (PIN-06) OCI v1.1 wire-format media types (byte-for-byte compatible with Dreamland v17.1.0)
CAPSULE_MEDIA_TYPES: dict[str, str] = {
    "CONJECTURE_PROOF": "application/vnd.dreamland.conjecture.proof.v1+json",
    "FISHER_TORTURE_CHALLENGE": "application/vnd.dreamland.fisher.challenge.v1+json",
    "VOL2_COUNTEREXAMPLE_WITNESS": "application/vnd.dreamland.vol2.counterexample.v1+json",
}
_OCI_EMPTY_CONFIG_MEDIA = "application/vnd.oci.empty.v1+json"
_OCI_MANIFEST_MEDIA = "application/vnd.oci.image.manifest.v1+json"
_OCI_INDEX_MEDIA = "application/vnd.oci.image.index.v1+json"
_SIG_ENVELOPE_MEDIA = "application/vnd.dreamland.detached.sig.v1+json"
_DEFAULT_FED_HMAC_KEY = b"dreamland-v171-epistemic-capsule-hmac-key"

TAINT_TRUSTED_DEDUCTIVE = 0
TAINT_VERIFIED_EMPIRICAL = 1
TAINT_UNTRUSTED_INGRESS = 3


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ==============================================================================
# 1. Spec-Exact Pure-Python 256-Bit BLAKE3 (Iroh-Compatible Merkle Chunks)
# ==============================================================================

_B3_IV: tuple[int, ...] = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_B3_MSG_PERM: tuple[int, ...] = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_PARENT = 1 << 2
_B3_ROOT = 1 << 3
_B3_MASK32 = 0xFFFFFFFF


def _b3_rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _B3_MASK32)) & _B3_MASK32


def _b3_g(st: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    st[a] = (st[a] + st[b] + mx) & _B3_MASK32
    st[d] = _b3_rotr32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & _B3_MASK32
    st[b] = _b3_rotr32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b] + my) & _B3_MASK32
    st[d] = _b3_rotr32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & _B3_MASK32
    st[b] = _b3_rotr32(st[b] ^ st[c], 7)


def _b3_compress(
    cv: Sequence[int],
    block_words: Sequence[int],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    st = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & _B3_MASK32,
        (counter >> 32) & _B3_MASK32,
        block_len & _B3_MASK32,
        flags & _B3_MASK32,
    ]
    m = list(block_words)
    for r in range(7):
        _b3_g(st, 0, 4, 8, 12, m[0], m[1])
        _b3_g(st, 1, 5, 9, 13, m[2], m[3])
        _b3_g(st, 2, 6, 10, 14, m[4], m[5])
        _b3_g(st, 3, 7, 11, 15, m[6], m[7])
        _b3_g(st, 0, 5, 10, 15, m[8], m[9])
        _b3_g(st, 1, 6, 11, 12, m[10], m[11])
        _b3_g(st, 2, 7, 8, 13, m[12], m[13])
        _b3_g(st, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _B3_MSG_PERM]
    for i in range(8):
        st[i] ^= st[i + 8]
        st[i + 8] ^= cv[i]
    return st


def _b3_words_from_bytes(block: bytes) -> tuple[int, ...]:
    padded = block + b"\x00" * (64 - len(block)) if len(block) < 64 else block[:64]
    return struct.unpack("<16I", padded)


def _b3_chunk_output(chunk: bytes, chunk_counter: int) -> tuple[list[int], tuple[int, ...], int, int, int]:
    cv = list(_B3_IV)
    if not chunk:
        return cv, _b3_words_from_bytes(b""), chunk_counter, 0, _B3_CHUNK_START | _B3_CHUNK_END
    offset = 0
    total = len(chunk)
    blocks_compressed = 0
    while total - offset > 64:
        blk = chunk[offset : offset + 64]
        flags = _B3_CHUNK_START if blocks_compressed == 0 else 0
        cv = _b3_compress(cv, _b3_words_from_bytes(blk), chunk_counter, 64, flags)[:8]
        offset += 64
        blocks_compressed += 1
    tail = chunk[offset:]
    flags = _B3_CHUNK_END | (_B3_CHUNK_START if blocks_compressed == 0 else 0)
    return cv, _b3_words_from_bytes(tail), chunk_counter, len(tail), flags


def _b3_parent_cv(left_cv: Sequence[int], right_cv: Sequence[int]) -> list[int]:
    return _b3_compress(_B3_IV, tuple(left_cv) + tuple(right_cv), 0, 64, _B3_PARENT)[:8]


def iroh_blake3_256(data: bytes) -> str:
    """Compute spec-exact 256-bit BLAKE3 hex digest (b'' -> af1349b9...)."""
    raw = bytes(data)
    if len(raw) <= 1024:
        cv, bw, ctr, blen, flags = _b3_chunk_output(raw, 0)
        root_words = _b3_compress(cv, bw, ctr, blen, flags | _B3_ROOT)[:8]
        return struct.pack("<8I", *root_words).hex()

    cv_stack: list[list[int]] = []
    chunk_counter = 0
    offset = 0
    total = len(raw)
    while total - offset > 1024:
        chunk = raw[offset : offset + 1024]
        cv, bw, ctr, blen, flags = _b3_chunk_output(chunk, chunk_counter)
        new_cv = _b3_compress(cv, bw, ctr, blen, flags)[:8]
        chunk_counter += 1
        total_chunks = chunk_counter
        while (total_chunks & 1) == 0:
            new_cv = _b3_parent_cv(cv_stack.pop(), new_cv)
            total_chunks >>= 1
        cv_stack.append(new_cv)
        offset += 1024

    last_chunk = raw[offset:]
    cv, bw, ctr, blen, flags = _b3_chunk_output(last_chunk, chunk_counter)
    cur_cv = _b3_compress(cv, bw, ctr, blen, flags)[:8]
    while len(cv_stack) > 1:
        cur_cv = _b3_parent_cv(cv_stack.pop(), cur_cv)
    left_root = cv_stack.pop()
    root_words = _b3_compress(_B3_IV, tuple(left_root) + tuple(cur_cv), 0, 64, _B3_PARENT | _B3_ROOT)[:8]
    return struct.pack("<8I", *root_words).hex()


# ==============================================================================
# 2. Append-Only SHA-256 Hash-Chained ScarLedger
# ==============================================================================


class ScarLedger:
    """Append-only SHA-256 hash-chained ledger of refuted conjectures and failure witnesses."""

    GENESIS_HASH = "0" * 64

    def __init__(self, ledger_path: str | Path) -> None:
        self.ledger_path = Path(ledger_path)

    def read_entries(self) -> list[dict[str, Any]]:
        if not self.ledger_path.is_file():
            return []
        out: list[dict[str, Any]] = []
        for raw_line in self.ledger_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            out.append(strict_json_loads(line))
        return out

    def head_sha256(self) -> str:
        entries = self.read_entries()
        if not entries:
            return self.GENESIS_HASH
        return str(entries[-1].get("scar_sha256") or self.GENESIS_HASH)

    def append_scar(
        self,
        *,
        scar_id: str,
        domain: str,
        claim_summary: str,
        failure_stage: str,
        counterexample_witness: Mapping[str, Any] | None = None,
        newton_residual: str = "",
        recorded_at_utc: str | None = None,
    ) -> dict[str, Any]:
        prev_hash = self.head_sha256()
        body: dict[str, Any] = {
            "schema": "crucible.scar.v1",
            "scar_id": str(scar_id),
            "prev_scar_sha256": prev_hash,
            "domain": str(domain).upper(),
            "claim_summary": str(claim_summary),
            "failure_stage": str(failure_stage),
            "counterexample_witness": dict(counterexample_witness or {}),
            "newton_residual": str(newton_residual or ""),
            "recorded_at_utc": recorded_at_utc or _utc_now_iso(),
        }
        scrub_payload(body, f"scar:{scar_id}")
        digest = sha256_hex(strict_json_dumps(body).encode("utf-8"))
        entry = {**body, "scar_sha256": digest}
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        with self.ledger_path.open("a", encoding="utf-8") as fh:
            fh.write(strict_json_dumps(entry) + "\n")
        return entry

    def verify_chain(self) -> dict[str, Any]:
        entries = self.read_entries()
        expected_prev = self.GENESIS_HASH
        for idx, ent in enumerate(entries):
            if str(ent.get("prev_scar_sha256") or "") != expected_prev:
                return {"ok": False, "entries": len(entries), "broken_index": idx, "reason": "PREV_HASH_MISMATCH"}
            body = {k: v for k, v in ent.items() if k != "scar_sha256"}
            actual = sha256_hex(strict_json_dumps(body).encode("utf-8"))
            if actual != str(ent.get("scar_sha256") or ""):
                return {"ok": False, "entries": len(entries), "broken_index": idx, "reason": "ENTRY_HASH_MISMATCH"}
            expected_prev = actual
        return {
            "ok": True,
            "entries": len(entries),
            "head_sha256": expected_prev,
        }


# ==============================================================================
# 3. OCI v1.1 + Iroh BLAKE3 Epistemic Capsule Bundler & Zero-Trust Verifier
# ==============================================================================


class CrucibleCapsuleBundler:
    """Packs and unpacks OCI v1.1 + Iroh BLAKE3 capsules wire-compatible with Tile 5.2 peers."""

    def __init__(self, *, signing_key: bytes = _DEFAULT_FED_HMAC_KEY) -> None:
        self._hmac_key = bytes(signing_key)

    def _sign_envelope(self, envelope_body: Mapping[str, Any]) -> str:
        msg = strict_json_dumps(dict(envelope_body)).encode("utf-8")
        return hmac.new(self._hmac_key, msg, hashlib.sha256).hexdigest()

    def pack_capsule_dir(
        self,
        *,
        kind: str,
        capsule_id: str,
        payload: Mapping[str, Any],
        out_dir: str | Path,
        author_peer_id: str = "crucible-v020-node",
        claimed_taint_level: int = TAINT_UNTRUSTED_INGRESS,
    ) -> dict[str, Any]:
        """Emit an OCI v1.1 directory layout with SHA-256 + Iroh BLAKE3 + detached HMAC signature."""
        k_norm = str(kind or "").strip().upper()
        if k_norm not in CAPSULE_MEDIA_TYPES:
            raise ValueError(f"Unsupported capsule kind {kind!r}; expected one of {sorted(CAPSULE_MEDIA_TYPES)}")
        media_type = CAPSULE_MEDIA_TYPES[k_norm]

        payload_dict = dict(payload)
        if k_norm in ("CONJECTURE_PROOF", "VOL2_COUNTEREXAMPLE_WITNESS"):
            from crucible.oracles.math_oracle import MAX_AST_NODES, parse_arith_expr, parse_bool_expr

            for expr_key in ("lhs_expr", "rhs_expr"):
                if expr_key in payload_dict and payload_dict[expr_key] is not None:
                    parse_arith_expr(str(payload_dict[expr_key]), max_nodes=MAX_AST_NODES)
            if "precondition" in payload_dict and payload_dict["precondition"] is not None:
                parse_bool_expr(str(payload_dict["precondition"]), max_nodes=MAX_AST_NODES)

        body_doc: dict[str, Any] = {
            "schema": "dreamland.epistemic_capsule.v1",
            "capsule_id": str(capsule_id),
            "kind": k_norm,
            "media_type": media_type,
            "author_peer_id": str(author_peer_id),
            "claimed_taint_level": int(claimed_taint_level),
            "created_at_utc": _utc_now_iso(),
            "payload": payload_dict,
        }
        scrub_payload(body_doc, f"capsule:{capsule_id}")

        dest = Path(out_dir)
        blobs_dir = dest / "blobs" / "sha256"
        blobs_dir.mkdir(parents=True, exist_ok=True)

        # 1. Empty OCI v1.1 config blob
        cfg_bytes = b"{}"
        cfg_sha = sha256_hex(cfg_bytes)
        (blobs_dir / cfg_sha).write_bytes(cfg_bytes)

        # 2. Canonical payload blob
        payload_bytes = (strict_json_dumps(body_doc) + "\n").encode("utf-8")
        payload_sha = sha256_hex(payload_bytes)
        payload_b3 = iroh_blake3_256(payload_bytes)
        (blobs_dir / payload_sha).write_bytes(payload_bytes)

        # 3. Detached signature envelope
        sig_body = {
            "schema": "dreamland.detached_sig.v1",
            "capsule_id": str(capsule_id),
            "kind": k_norm,
            "author_peer_id": str(author_peer_id),
            "payload_sha256": payload_sha,
            "payload_iroh_blake3_256": payload_b3,
            "payload_size": len(payload_bytes),
            "alg": "HMAC-SHA256",
        }
        sig_doc = {**sig_body, "signature_hex": self._sign_envelope(sig_body)}
        sig_bytes = (strict_json_dumps(sig_doc) + "\n").encode("utf-8")
        sig_sha = sha256_hex(sig_bytes)
        sig_b3 = iroh_blake3_256(sig_bytes)
        (blobs_dir / sig_sha).write_bytes(sig_bytes)

        # 4. OCI v1.1 Artifact Manifest
        manifest_doc = {
            "schemaVersion": 2,
            "mediaType": _OCI_MANIFEST_MEDIA,
            "artifactType": media_type,
            "config": {
                "mediaType": _OCI_EMPTY_CONFIG_MEDIA,
                "digest": f"sha256:{cfg_sha}",
                "size": len(cfg_bytes),
            },
            "layers": [
                {
                    "mediaType": media_type,
                    "digest": f"sha256:{payload_sha}",
                    "size": len(payload_bytes),
                    "annotations": {
                        "org.dreamland.capsule.id": str(capsule_id),
                        "org.dreamland.capsule.kind": k_norm,
                        "org.dreamland.iroh.blake3": f"blake3:{payload_b3}",
                    },
                },
                {
                    "mediaType": _SIG_ENVELOPE_MEDIA,
                    "digest": f"sha256:{sig_sha}",
                    "size": len(sig_bytes),
                    "annotations": {
                        "org.dreamland.iroh.blake3": f"blake3:{sig_b3}",
                    },
                },
            ],
            "annotations": {
                "org.opencontainers.image.title": str(capsule_id),
                "org.dreamland.iroh.blake3.root": f"blake3:{payload_b3}",
                "org.dreamland.author": str(author_peer_id),
            },
        }
        manifest_bytes = (strict_json_dumps(manifest_doc) + "\n").encode("utf-8")
        manifest_sha = sha256_hex(manifest_bytes)
        manifest_b3 = iroh_blake3_256(manifest_bytes)
        (blobs_dir / manifest_sha).write_bytes(manifest_bytes)

        # 5. OCI v1.1 oci-layout + index.json
        (dest / "oci-layout").write_text(
            strict_json_dumps({"imageLayoutVersion": "1.1.0"}) + "\n", encoding="utf-8"
        )
        index_doc = {
            "schemaVersion": 2,
            "mediaType": _OCI_INDEX_MEDIA,
            "manifests": [
                {
                    "mediaType": _OCI_MANIFEST_MEDIA,
                    "artifactType": media_type,
                    "digest": f"sha256:{manifest_sha}",
                    "size": len(manifest_bytes),
                    "annotations": {
                        "org.dreamland.capsule.id": str(capsule_id),
                        "org.dreamland.capsule.kind": k_norm,
                        "org.dreamland.iroh.blake3": f"blake3:{manifest_b3}",
                    },
                }
            ],
        }
        (dest / "index.json").write_text(strict_json_dumps(index_doc) + "\n", encoding="utf-8")

        return {
            "ok": True,
            "capsule_id": str(capsule_id),
            "kind": k_norm,
            "media_type": media_type,
            "oci_layout_version": "1.1.0",
            "claimed_taint_level": int(claimed_taint_level),
            "manifest_sha256": manifest_sha,
            "manifest_iroh_blake3_256": manifest_b3,
            "payload_sha256": payload_sha,
            "payload_iroh_blake3_256": payload_b3,
            "signature_sha256": sig_sha,
            "payload_size_bytes": len(payload_bytes),
        }

    def pack_tarball(self, layout_dir: str | Path, tar_path: str | Path) -> dict[str, Any]:
        """Archive an OCI v1.1 capsule layout into a deterministic .tar.gz bundle."""
        src = Path(layout_dir)
        dst = Path(tar_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(dst, mode="w:gz", compresslevel=6) as tf:
            for item in sorted(src.rglob("*")):
                if item.is_file():
                    rel = item.relative_to(src).as_posix()
                    raw = item.read_bytes()
                    ti = tarfile.TarInfo(name=rel)
                    ti.size = len(raw)
                    ti.mtime = 0
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    tf.addfile(ti, io.BytesIO(raw))
        raw_tar = dst.read_bytes()
        return {
            "ok": True,
            "size_bytes": len(raw_tar),
            "sha256": sha256_hex(raw_tar),
            "iroh_blake3_256": iroh_blake3_256(raw_tar),
        }

    def unpack_tarball(
        self,
        tar_path: str | Path,
        extract_dir: str | Path,
        *,
        max_member_bytes: int = 4 * 1024 * 1024,
    ) -> Path:
        """Unpack a capsule .tar.gz with strict path-traversal, symlink, and size rejection."""
        dst = Path(extract_dir).resolve()
        dst.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tar_path, mode="r:gz") as tf:
            for member in tf.getmembers():
                raw_name = member.name or ""
                norm_name = raw_name.replace("\\", "/")
                parts = norm_name.split("/")
                if (
                    "\x00" in raw_name
                    or norm_name.startswith("/")
                    or (len(raw_name) >= 2 and raw_name[1] == ":" and raw_name[0].isalpha())
                    or ".." in parts
                ):
                    raise ValueError(f"Path traversal rejected in capsule tarball: {member.name!r}")
                if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                    raise ValueError(f"Unsafe non-regular tar member rejected: {member.name!r}")
                if not member.isfile():
                    continue
                if member.size < 0 or member.size > max_member_bytes:
                    raise ValueError(
                        f"Oversized tar member rejected in capsule tarball: {member.name!r} ({member.size} bytes)"
                    )
                target = (dst / norm_name).resolve()
                if not str(target).startswith(str(dst) + os.sep):
                    raise ValueError(f"Path traversal rejected in capsule tarball: {member.name!r}")
                target.parent.mkdir(parents=True, exist_ok=True)
                fh = tf.extractfile(member)
                if fh is not None:
                    data = fh.read(max_member_bytes + 1)
                    if len(data) > max_member_bytes:
                        raise ValueError(f"Oversized tar member rejected after read: {member.name!r}")
                    target.write_bytes(data)
        return dst


class CrucibleCapsuleVerifier:
    """Zero-trust peer capsule verifier quarantining all inbound artifacts at TaintLevel=3."""

    def __init__(self, *, signing_key: bytes = _DEFAULT_FED_HMAC_KEY) -> None:
        self._hmac_key = bytes(signing_key)

    def _verify_sig(self, sig_doc: Mapping[str, Any]) -> bool:
        sig_hex = str(sig_doc.get("signature_hex") or "")
        body = {k: v for k, v in sig_doc.items() if k != "signature_hex"}
        expected = hmac.new(self._hmac_key, strict_json_dumps(body).encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig_hex, expected)

    def verify_capsule_dir(
        self,
        capsule_dir: str | Path,
        *,
        scar_ledger: ScarLedger | None = None,
    ) -> dict[str, Any]:
        cdir = Path(capsule_dir)
        violations: list[str] = []
        layout_path = cdir / "oci-layout"
        index_path = cdir / "index.json"
        if not layout_path.is_file() or not index_path.is_file():
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": ["MISSING_OCI_LAYOUT_OR_INDEX"],
            }

        try:
            layout_doc = strict_json_loads(layout_path.read_text(encoding="utf-8"))
            if not isinstance(layout_doc, Mapping):
                raise ValueError("oci-layout must be JSON object")
            if layout_doc.get("imageLayoutVersion") != "1.1.0":
                violations.append("UNSUPPORTED_OCI_LAYOUT_VERSION")
            index_doc = strict_json_loads(index_path.read_text(encoding="utf-8"))
            if not isinstance(index_doc, Mapping):
                raise ValueError("index.json must be JSON object")
        except (ValueError, UnicodeDecodeError, TypeError, OSError) as exc:
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": [f"MALFORMED_OR_NONFINITE_JSON:{exc}"],
            }
        manifests = list(index_doc.get("manifests") or [])
        if not manifests:
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": ["EMPTY_OCI_INDEX"],
            }

        m_desc = manifests[0]
        if not isinstance(m_desc, Mapping):
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": ["INVALID_MANIFEST_DESCRIPTOR"],
            }
        m_sha_decl = str(m_desc.get("digest") or "").removeprefix("sha256:")
        m_b3_decl = str((m_desc.get("annotations") or {}).get("org.dreamland.iroh.blake3") or "").removeprefix("blake3:")
        if not re.fullmatch(r"[0-9a-f]{64}", m_sha_decl):
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": ["INVALID_MANIFEST_DIGEST_FORMAT"],
            }
        m_blob_path = cdir / "blobs" / "sha256" / m_sha_decl
        if not m_blob_path.is_file():
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": ["MISSING_MANIFEST_BLOB"],
            }
        m_bytes = m_blob_path.read_bytes()
        try:
            m_decl_size = int(m_desc.get("size", -1))
            manifest_doc = strict_json_loads(m_bytes)
            if not isinstance(manifest_doc, Mapping):
                raise ValueError("manifest must be JSON object")
        except (ValueError, UnicodeDecodeError, TypeError, OSError) as exc:
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": [f"MALFORMED_OR_NONFINITE_JSON:{exc}"],
            }
        oci_sha_ok = (sha256_hex(m_bytes) == m_sha_decl) and (len(m_bytes) == m_decl_size)
        iroh_b3_ok = (iroh_blake3_256(m_bytes) == m_b3_decl) if m_b3_decl else False
        if not oci_sha_ok:
            violations.append("OCI_MANIFEST_SHA256_MISMATCH")
        if not iroh_b3_ok:
            violations.append("IROH_MANIFEST_BLAKE3_MISMATCH")

        layers = list(manifest_doc.get("layers") or [])
        if len(layers) < 2 or not isinstance(layers[0], Mapping) or not isinstance(layers[1], Mapping):
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": ["MISSING_PAYLOAD_OR_SIGNATURE_LAYER"],
            }

        p_desc, s_desc = layers[0], layers[1]
        p_sha_decl = str(p_desc.get("digest") or "").removeprefix("sha256:")
        p_b3_decl = str((p_desc.get("annotations") or {}).get("org.dreamland.iroh.blake3") or "").removeprefix("blake3:")
        s_sha_decl = str(s_desc.get("digest") or "").removeprefix("sha256:")
        s_b3_decl = str((s_desc.get("annotations") or {}).get("org.dreamland.iroh.blake3") or "").removeprefix("blake3:")
        if not (re.fullmatch(r"[0-9a-f]{64}", p_sha_decl) and re.fullmatch(r"[0-9a-f]{64}", s_sha_decl)):
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": ["INVALID_LAYER_DIGEST_FORMAT"],
            }
        p_blob = cdir / "blobs" / "sha256" / p_sha_decl
        s_blob = cdir / "blobs" / "sha256" / s_sha_decl
        if not p_blob.is_file() or not s_blob.is_file():
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": ["MISSING_LAYER_BLOB"],
            }

        p_bytes = p_blob.read_bytes()
        s_bytes = s_blob.read_bytes()
        p_sha_actual = sha256_hex(p_bytes)
        p_b3_actual = iroh_blake3_256(p_bytes)
        s_sha_actual = sha256_hex(s_bytes)
        s_b3_actual = iroh_blake3_256(s_bytes)
        try:
            p_decl_size = int(p_desc.get("size", -1))
            s_decl_size = int(s_desc.get("size", -1))
            sig_doc = strict_json_loads(s_bytes)
            body_doc = strict_json_loads(p_bytes)
            if not isinstance(sig_doc, Mapping) or not isinstance(body_doc, Mapping):
                raise ValueError("signature and payload blobs must be JSON objects")
        except (ValueError, UnicodeDecodeError, TypeError, OSError) as exc:
            return {
                "ok": False,
                "admitted": False,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "violations": [f"MALFORMED_OR_NONFINITE_JSON:{exc}"],
            }
        if p_sha_actual != p_sha_decl or len(p_bytes) != p_decl_size:
            oci_sha_ok = False
            violations.append("OCI_PAYLOAD_SHA256_MISMATCH")
        if s_sha_actual != s_sha_decl or len(s_bytes) != s_decl_size:
            oci_sha_ok = False
            violations.append("OCI_SIG_SHA256_MISMATCH")
        if p_b3_actual != p_b3_decl:
            iroh_b3_ok = False
            violations.append("IROH_PAYLOAD_BLAKE3_MISMATCH")
        if s_b3_actual != s_b3_decl:
            iroh_b3_ok = False
            violations.append("IROH_SIG_BLAKE3_MISMATCH")

        sig_ok = (
            self._verify_sig(sig_doc)
            and str(sig_doc.get("payload_sha256") or "") == p_sha_actual
            and str(sig_doc.get("payload_iroh_blake3_256") or "") == p_b3_actual
        )
        if not sig_ok:
            violations.append("DETACHED_SIGNATURE_INVALID")

        capsule_id = str(body_doc.get("capsule_id") or "unknown")
        safe_cid = re.sub(r"[^a-z0-9._-]+", "_", capsule_id.lower()).strip("_") or "peer_cap"
        kind = str(body_doc.get("kind") or "").strip().upper()
        try:
            claimed_taint = int(body_doc.get("claimed_taint_level", TAINT_UNTRUSTED_INGRESS))
        except (TypeError, ValueError):
            claimed_taint = TAINT_UNTRUSTED_INGRESS
            violations.append("INVALID_CLAIMED_TAINT_LEVEL")
        quarantine_ns = f"sensory.raw.peer_capsule.{safe_cid}"

        scrubber_clean = True
        try:
            scrub_payload(body_doc, quarantine_ns)
            scrub_text(strict_json_dumps(body_doc), quarantine_ns)
        except (ScrubberRejectionError, ValueError, TypeError) as exc:
            scrubber_clean = False
            violations.append(f"CAPSULE_PII_OR_SECRET_BLOCKED:{exc}")

        if violations:
            return {
                "ok": False,
                "admitted": False,
                "capsule_id": capsule_id,
                "kind": kind,
                "claimed_taint_level": claimed_taint,
                "quarantine_namespace": quarantine_ns,
                "quarantined_at_taint3_first": True,
                "taint_in": TAINT_UNTRUSTED_INGRESS,
                "taint_out": TAINT_UNTRUSTED_INGRESS,
                "oci_sha256_verified": oci_sha_ok,
                "iroh_blake3_verified": iroh_b3_ok,
                "detached_sig_verified": sig_ok,
                "scrubber_and_pii_clean": scrubber_clean,
                "local_z3_proved": False,
                "mutant_kill_ratio": 0.0,
                "violations": violations,
            }

        payload = body_doc.get("payload") if isinstance(body_doc.get("payload"), Mapping) else {}
        local_z3_proved = False
        mutant_kill_ratio = 0.0
        verification_detail: dict[str, Any] = {}
        taint_out = TAINT_UNTRUSTED_INGRESS
        admitted = False

        if kind == "CONJECTURE_PROOF":
            from crucible.oracles.math_oracle import MathCrucibleOracle

            lhs_expr = str(payload.get("lhs_expr") or "").strip()
            rhs_expr = str(payload.get("rhs_expr") or "").strip()
            precond = str(payload.get("precondition") or "True").strip()
            domain = str(payload.get("domain") or "REAL").strip().upper()
            if not lhs_expr or not rhs_expr:
                violations.append("MISSING_CONJECTURE_EXPRS")
            else:
                res = MathCrucibleOracle().verify_conjecture(
                    lhs_expr=lhs_expr,
                    rhs_expr=rhs_expr,
                    precondition_expr=precond,
                    domain=domain,
                )
                verification_detail = res
                local_z3_proved = bool(res.get("proved"))
                mutant_kill_ratio = float(res.get("mutant_kill_ratio") or 0.0)
                if res.get("ok") and local_z3_proved and mutant_kill_ratio == 1.0:
                    admitted = True
                    taint_out = TAINT_TRUSTED_DEDUCTIVE
                else:
                    if claimed_taint == TAINT_TRUSTED_DEDUCTIVE:
                        violations.append("ZERO_TRUST_PEER_TAINT0_SPOOF_BLOCKED")
                    violations.append(f"CONJECTURE_FALSIFIED:{res.get('reason')}")
                    if scar_ledger is not None:
                        scar_ledger.append_scar(
                            scar_id=f"SCAR-PEER-{capsule_id}",
                            domain="MATH",
                            claim_summary=f"{lhs_expr} == {rhs_expr}",
                            failure_stage="STAGE_3",
                            counterexample_witness=res.get("counterexample_witness") or {},
                            newton_residual=str(res.get("newton_residual") or ""),
                        )

        elif kind == "VOL2_COUNTEREXAMPLE_WITNESS":
            from crucible.oracles.math_oracle import MAX_AST_NODES, eval_arith_fraction, parse_arith_expr

            lhs_expr = str(payload.get("lhs_expr") or "").strip()
            rhs_expr = str(payload.get("rhs_expr") or "").strip()
            w_pt = payload.get("witness_point")
            if not lhs_expr or not rhs_expr or not isinstance(w_pt, Mapping) or not w_pt:
                violations.append("MISSING_COUNTEREXAMPLE_WITNESS_FIELDS")
            else:
                try:
                    l_node = parse_arith_expr(lhs_expr, max_nodes=MAX_AST_NODES)
                    r_node = parse_arith_expr(rhs_expr, max_nodes=MAX_AST_NODES)
                    f_env = {str(k): Fraction(str(v)) for k, v in w_pt.items()}
                    lv = eval_arith_fraction(l_node, f_env)
                    rv = eval_arith_fraction(r_node, f_env)
                    refuted = lv != rv
                    verification_detail = {
                        "lhs_value": str(lv),
                        "rhs_value": str(rv),
                        "refutation_verified": refuted,
                    }
                    if refuted:
                        admitted = True
                        taint_out = TAINT_VERIFIED_EMPIRICAL
                    else:
                        violations.append("COUNTEREXAMPLE_WITNESS_FAILED_TO_REFUTE")
                except Exception as exc:
                    violations.append(f"COUNTEREXAMPLE_PARSE_OR_EVAL_REJECTED:{exc}")

        elif kind == "FISHER_TORTURE_CHALLENGE":
            cols = payload.get("columns")
            if not isinstance(cols, Mapping) or not cols:
                violations.append("MISSING_ANONYMIZED_COLUMNS")
            elif not all(re.match(r"^col_\d+$", str(k)) for k in cols.keys()):
                violations.append("NON_ANONYMIZED_CHALLENGE_COLUMNS")
            else:
                try:
                    row_n = len(next(iter(cols.values())))
                    if row_n < 16:
                        violations.append("INSUFFICIENT_CHALLENGE_ROWS")
                    else:
                        assert_no_nan_or_inf(dict(cols))
                        verification_detail = {"row_count": row_n, "col_count": len(cols)}
                        admitted = True
                        taint_out = TAINT_VERIFIED_EMPIRICAL
                except Exception as exc:
                    violations.append(f"INVALID_CHALLENGE_TABLE:{exc}")
        else:
            violations.append(f"UNSUPPORTED_CAPSULE_KIND:{kind}")

        return {
            "ok": admitted and len(violations) == 0,
            "admitted": admitted,
            "capsule_id": capsule_id,
            "kind": kind,
            "claimed_taint_level": claimed_taint,
            "quarantine_namespace": quarantine_ns,
            "quarantined_at_taint3_first": True,
            "taint_in": TAINT_UNTRUSTED_INGRESS,
            "taint_out": taint_out,
            "oci_sha256_verified": oci_sha_ok,
            "iroh_blake3_verified": iroh_b3_ok,
            "detached_sig_verified": sig_ok,
            "scrubber_and_pii_clean": scrubber_clean,
            "local_z3_proved": local_z3_proved,
            "mutant_kill_ratio": mutant_kill_ratio,
            "verification_detail": verification_detail,
            "violations": violations,
        }


# ==============================================================================
# 4. Six-Stage DiscoveryEnvelope (STAGE_0 .. STAGE_5)
# ==============================================================================


@dataclass
class DiscoveryEnvelope:
    """Six-stage zero-trust falsification pipeline from TaintLevel=3 ingress to seal or scar."""

    domain: str
    claim_id: str
    payload: dict[str, Any]
    stage_log: list[dict[str, Any]] = field(default_factory=list)

    def execute(
        self,
        *,
        scar_ledger: ScarLedger | None = None,
        out_capsule_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        dom = str(self.domain or "").strip().upper()
        self.stage_log = []

        # STAGE_0: Ingress quarantine (TaintLevel=3) + scrubber + BLAKE3 digest
        try:
            scrub_payload(self.payload, f"envelope:{self.claim_id}")
            ingress_bytes = strict_json_dumps(self.payload).encode("utf-8")
            ingress_b3 = iroh_blake3_256(ingress_bytes)
            ingress_sha = sha256_hex(ingress_bytes)
            self.stage_log.append(
                {
                    "stage": "STAGE_0",
                    "name": "INGRESS_QUARANTINE",
                    "passed": True,
                    "taint_level": TAINT_UNTRUSTED_INGRESS,
                    "blake3_256": ingress_b3,
                    "sha256": ingress_sha,
                }
            )
        except Exception as exc:
            self.stage_log.append(
                {"stage": "STAGE_0", "name": "INGRESS_QUARANTINE", "passed": False, "error": str(exc)}
            )
            return self._finalize(
                ok=False,
                taint_out=TAINT_UNTRUSTED_INGRESS,
                failure_stage="STAGE_0",
                detail={"error": str(exc)},
                scar_ledger=scar_ledger,
            )

        if dom == "MATH":
            from crucible.oracles.math_oracle import MathCrucibleOracle

            oracle = MathCrucibleOracle()
            res = oracle.verify_conjecture(
                lhs_expr=str(self.payload.get("lhs_expr") or ""),
                rhs_expr=str(self.payload.get("rhs_expr") or ""),
                precondition_expr=str(self.payload.get("precondition") or "True"),
                domain=str(self.payload.get("math_domain") or "INT"),
            )
            stage1_ok = bool(res.get("ast_valid"))
            self.stage_log.append(
                {
                    "stage": "STAGE_1",
                    "name": "STRUCTURAL_HYGIENE",
                    "passed": stage1_ok,
                    "symmetric_mdl_bits": res.get("symmetric_mdl_bits"),
                }
            )
            stage2_ok = stage1_ok and not bool(res.get("boundary_falsified"))
            self.stage_log.append(
                {
                    "stage": "STAGE_2",
                    "name": "ADVERSARIAL_FALSIFICATION",
                    "passed": stage2_ok,
                    "boundary_points_tested": res.get("boundary_points_tested", 0),
                    "counterexample_witness": res.get("counterexample_witness"),
                }
            )
            stage3_ok = stage2_ok and bool(res.get("proved"))
            self.stage_log.append(
                {
                    "stage": "STAGE_3",
                    "name": "DEDUCTIVE_PROOF",
                    "passed": stage3_ok,
                    "backend": res.get("proof_backend"),
                    "newton_residual": res.get("newton_residual"),
                }
            )
            stage4_ok = stage3_ok and float(res.get("mutant_kill_ratio") or 0.0) == 1.0
            self.stage_log.append(
                {
                    "stage": "STAGE_4",
                    "name": "AST_MUTATION_SURVIVAL",
                    "passed": stage4_ok,
                    "mutant_kill_ratio": res.get("mutant_kill_ratio", 0.0),
                }
            )
            if stage4_ok:
                capsule_meta = None
                if out_capsule_dir is not None:
                    capsule_meta = CrucibleCapsuleBundler().pack_capsule_dir(
                        kind="CONJECTURE_PROOF",
                        capsule_id=self.claim_id,
                        payload={
                            "lhs_expr": str(self.payload.get("lhs_expr") or ""),
                            "rhs_expr": str(self.payload.get("rhs_expr") or ""),
                        },
                        out_dir=out_capsule_dir,
                        claimed_taint_level=TAINT_TRUSTED_DEDUCTIVE,
                    )
                return self._finalize(
                    ok=True,
                    taint_out=TAINT_TRUSTED_DEDUCTIVE,
                    failure_stage=None,
                    detail=res,
                    capsule_meta=capsule_meta,
                )
            fail_stage = "STAGE_1" if not stage1_ok else ("STAGE_2" if not stage2_ok else ("STAGE_3" if not stage3_ok else "STAGE_4"))
            return self._finalize(
                ok=False,
                taint_out=TAINT_UNTRUSTED_INGRESS,
                failure_stage=fail_stage,
                detail=res,
                scar_ledger=scar_ledger,
                witness=res.get("counterexample_witness"),
                newton_residual=str(res.get("newton_residual") or ""),
            )

        if dom == "CODE":
            from crucible.oracles.code_oracle import CodeCrucibleOracle

            res = CodeCrucibleOracle().verify_candidate(
                reference_source=str(self.payload.get("reference_source") or ""),
                candidate_source=str(self.payload.get("candidate_source") or ""),
                fn_name=str(self.payload.get("fn_name") or ""),
                input_kind=str(self.payload.get("input_kind") or "int_list"),
                max_big_o_exponent=float(self.payload.get("max_big_o_exponent", 1.35)),
                max_retained_bytes=int(self.payload.get("max_retained_bytes", 1024)),
            )
            s1 = bool(res.get("compiled_ok"))
            s2 = s1 and bool(res.get("hypothesis_equivalent"))
            s3 = s2 and bool(res.get("pareto_scaling_ok")) and bool(res.get("tracemalloc_zero_growth_ok"))
            s4 = s3 and float(res.get("mutant_kill_ratio") or 0.0) == 1.0
            self.stage_log.extend(
                [
                    {"stage": "STAGE_1", "name": "STRUCTURAL_HYGIENE", "passed": s1},
                    {"stage": "STAGE_2", "name": "ADVERSARIAL_FALSIFICATION", "passed": s2},
                    {"stage": "STAGE_3", "name": "PARETO_SCALING_AND_HEAP", "passed": s3},
                    {"stage": "STAGE_4", "name": "AST_MUTATION_SURVIVAL", "passed": s4},
                ]
            )
            if s4:
                return self._finalize(ok=True, taint_out=TAINT_VERIFIED_EMPIRICAL, failure_stage=None, detail=res)
            fail_stage = "STAGE_1" if not s1 else ("STAGE_2" if not s2 else ("STAGE_3" if not s3 else "STAGE_4"))
            return self._finalize(
                ok=False,
                taint_out=TAINT_UNTRUSTED_INGRESS,
                failure_stage=fail_stage,
                detail=res,
                scar_ledger=scar_ledger,
                witness=res.get("falsifying_example"),
            )

        if dom == "ARCH":
            from crucible.oracles.arch_oracle import ArchCrucibleOracle

            oracle = ArchCrucibleOracle()
            res = oracle.verify_topology_dict(self.payload)
            s1 = bool(res.get("schema_valid", True))
            s2 = s1 and bool(res.get("safe"))
            s3 = s2 and bool(res.get("parity_ok"))
            s4 = s3
            self.stage_log.extend(
                [
                    {"stage": "STAGE_1", "name": "STRUCTURAL_HYGIENE", "passed": s1},
                    {"stage": "STAGE_2", "name": "ADVERSARIAL_FALSIFICATION", "passed": s2},
                    {"stage": "STAGE_3", "name": "Z3_PYTHON_PARITY_PROOF", "passed": s3},
                    {"stage": "STAGE_4", "name": "INVARIANT_CLOSURE", "passed": s4},
                ]
            )
            if s4:
                return self._finalize(ok=True, taint_out=TAINT_TRUSTED_DEDUCTIVE, failure_stage=None, detail=res)
            fail_stage = "STAGE_1" if not s1 else ("STAGE_2" if not s2 else "STAGE_3")
            return self._finalize(
                ok=False,
                taint_out=TAINT_UNTRUSTED_INGRESS,
                failure_stage=fail_stage,
                detail=res,
                scar_ledger=scar_ledger,
                witness={"violations": res.get("violations", [])},
            )

        if dom == "META":
            from crucible.oracles.meta_oracle import MetaCrucibleOracle

            res = MetaCrucibleOracle().audit_metric_degeneracy(
                values=self.payload.get("values") or [0.0, 0.25, 0.5, 0.75, 1.0, 1.25],
                lsb_step=float(self.payload.get("lsb_step", 0.01)),
                jitter_amplitude=float(self.payload.get("jitter_amplitude", 0.002)),
            )
            passed = bool(res.get("ok"))
            for st_id, st_name in (
                ("STAGE_1", "STRUCTURAL_HYGIENE"),
                ("STAGE_2", "LSB_JITTER_FALSIFICATION"),
                ("STAGE_3", "DEGENERACY_CHECK"),
                ("STAGE_4", "STABILITY_CLOSURE"),
            ):
                self.stage_log.append({"stage": st_id, "name": st_name, "passed": passed})
            return self._finalize(
                ok=passed,
                taint_out=TAINT_VERIFIED_EMPIRICAL if passed else TAINT_UNTRUSTED_INGRESS,
                failure_stage=None if passed else "STAGE_2",
                detail=res,
                scar_ledger=scar_ledger if not passed else None,
            )

        if dom in ("WIZARD", "POLYGLOT"):
            from crucible.oracles.polyglot_wizard_oracle import PolyglotWizardOracle

            mode = str(self.payload.get("mode") or "ALL").strip().upper()
            steps = int(self.payload.get("symplectic_steps", 256))
            res = PolyglotWizardOracle().verify_all(mode=mode, symplectic_steps=steps, include_mutants=True)
            s1 = bool(res.get("oracle") == "WIZARD-CRUCIBLE")
            s2 = s1 and bool(res.get("adversarial_traps_caught", False))
            s3 = s2 and bool(res.get("ok")) and bool(res.get("z3_python_parity_100pct"))
            s4 = s3 and float(res.get("mutant_kill_ratio") or 0.0) == 1.0
            self.stage_log.extend(
                [
                    {"stage": "STAGE_1", "name": "WIZ_IR_STRUCTURAL_HYGIENE", "passed": s1},
                    {"stage": "STAGE_2", "name": "ADVERSARIAL_DRIFT_AND_BLEED_TRAPS", "passed": s2},
                    {"stage": "STAGE_3", "name": "Z3_QF_BV_AND_PYTHON_PARITY_PROOF", "passed": s3},
                    {
                        "stage": "STAGE_4",
                        "name": "SINGLE_POINT_AST_MUTATION_SURVIVAL",
                        "passed": s4,
                        "mutant_kill_ratio": res.get("mutant_kill_ratio", 0.0),
                    },
                ]
            )
            if s4:
                capsule_meta = None
                if out_capsule_dir is not None:
                    cap_spec = res.get("wiz_ir_capsule_conjecture") or {}
                    capsule_meta = CrucibleCapsuleBundler().pack_capsule_dir(
                        kind="CONJECTURE_PROOF",
                        capsule_id=self.claim_id,
                        payload={
                            "lhs_expr": str(cap_spec.get("lhs_expr") or ""),
                            "rhs_expr": str(cap_spec.get("rhs_expr") or ""),
                            "wiz_ir_qf_bv_summary": {
                                "oracle": res.get("oracle"),
                                "proof_backend": res.get("proof_backend"),
                                "mutant_kill_ratio": res.get("mutant_kill_ratio"),
                                "z3_python_parity_100pct": res.get("z3_python_parity_100pct"),
                            },
                        },
                        out_dir=out_capsule_dir,
                        claimed_taint_level=TAINT_TRUSTED_DEDUCTIVE,
                    )
                return self._finalize(
                    ok=True,
                    taint_out=TAINT_TRUSTED_DEDUCTIVE,
                    failure_stage=None,
                    detail=res,
                    capsule_meta=capsule_meta,
                )
            fail_stage = "STAGE_1" if not s1 else ("STAGE_2" if not s2 else ("STAGE_3" if not s3 else "STAGE_4"))
            return self._finalize(
                ok=False,
                taint_out=TAINT_UNTRUSTED_INGRESS,
                failure_stage=fail_stage,
                detail=res,
                scar_ledger=scar_ledger,
                witness={"reason": res.get("reason", "WIZ_IR_VERIFICATION_FAILED")},
            )

        raise ValueError(f"Unsupported DiscoveryEnvelope domain: {self.domain!r}")

    def _finalize(
        self,
        *,
        ok: bool,
        taint_out: int,
        failure_stage: str | None,
        detail: Mapping[str, Any],
        scar_ledger: ScarLedger | None = None,
        capsule_meta: Mapping[str, Any] | None = None,
        witness: Mapping[str, Any] | None = None,
        newton_residual: str = "",
    ) -> dict[str, Any]:
        scar_entry = None
        if not ok and scar_ledger is not None:
            scar_entry = scar_ledger.append_scar(
                scar_id=f"SCAR-{self.claim_id}",
                domain=self.domain,
                claim_summary=str(self.claim_id),
                failure_stage=str(failure_stage or "STAGE_5"),
                counterexample_witness=witness if isinstance(witness, Mapping) else {},
                newton_residual=newton_residual,
            )
        self.stage_log.append(
            {
                "stage": "STAGE_5",
                "name": "SEAL_OR_SCAR",
                "passed": ok,
                "taint_out": taint_out,
                "capsule_sealed": capsule_meta is not None,
                "scar_logged": scar_entry is not None,
            }
        )
        return {
            "ok": ok,
            "claim_id": self.claim_id,
            "domain": str(self.domain).upper(),
            "taint_in": TAINT_UNTRUSTED_INGRESS,
            "taint_out": taint_out,
            "stages_executed": len(self.stage_log),
            "stage_log": list(self.stage_log),
            "detail": dict(detail),
            "capsule": dict(capsule_meta) if capsule_meta is not None else None,
            "scar_entry": scar_entry,
        }


__all__ = [
    "CAPSULE_MEDIA_TYPES",
    "CrucibleCapsuleBundler",
    "CrucibleCapsuleVerifier",
    "DiscoveryEnvelope",
    "ScarLedger",
    "TAINT_TRUSTED_DEDUCTIVE",
    "TAINT_UNTRUSTED_INGRESS",
    "TAINT_VERIFIED_EMPIRICAL",
    "iroh_blake3_256",
    "sha256_hex",
]
