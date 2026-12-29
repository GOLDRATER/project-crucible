"""Clean-Room A2A `/.well-known/agent-card.json` Emitter & Zero-Trust Taint-3 Peer Validator.

Enforces zero local filesystem paths, zero cloud bucket URIs/names, zero emails/PII/secrets,
zero inbound NAT ports, and mandatory TaintLevel=3 quarantine on all peer agent cards.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping

from crucible import PROTOCOL_VERSION, SERVER_NAME, VERSION
from crucible.protocol import TAINT_UNTRUSTED_INGRESS, iroh_blake3_256, sha256_hex
from crucible.scrubber import ScrubberRejectionError, scrub_payload, scrub_text, strict_json_dumps, strict_json_loads

_LOCAL_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:^|[\s\"'=(:,])/(?:home|users|root|tmp|var|etc|opt|workspace|private|mnt|srv)/[^\s\"',)]*"),
    re.compile(r"(?i)file://"),
    re.compile(r"(?:^|[\s\"'=(:,])~/[A-Za-z0-9._-]+"),
    re.compile(r"(?i)\b[A-Z]:\\[A-Za-z0-9._-]+"),
    re.compile(r"\\\\[A-Za-z0-9_.-]+\\[A-Za-z0-9_.-]+"),
)

_BUCKET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(?:gs|s3|s3a|s3n|az|abfs|abfss)://[A-Za-z0-9._-]+"),
    re.compile(r"(?i)\bstorage\.googleapis\.com/[A-Za-z0-9._-]+"),
    re.compile(r"(?i)\b[A-Za-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\b"),
    re.compile(r"(?i)\b[A-Za-z0-9.-]+\.blob\.core\.windows\.net\b"),
    re.compile(r"(?i)\b[A-Za-z0-9.-]+\.r2\.cloudflarestorage\.com\b"),
)

_ANY_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")
_STREET_RE = re.compile(
    r"(?i)\b\d{2,5}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2}\s+"
    r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Way|Court|Ct|Parkway|Pkwy)\b"
)

_SKILL_SPECS: tuple[tuple[str, str, str], ...] = (
    (
        "crucible_audit_meta",
        "META-CRUCIBLE Auditor",
        "META-01 LSB metric degeneracy, META-02 causal tie-breaker J(u*), and META-03 operator-graph isomorphism.",
    ),
    (
        "crucible_pack_oci_capsule",
        "OCI v1.1 + BLAKE3 Capsule Bundler",
        "Pack and zero-trust verify content-addressed OCI v1.1 epistemic capsules with detached HMAC-SHA256 envelopes.",
    ),
    (
        "crucible_run_envelope",
        "Six-Stage DiscoveryEnvelope Pipeline",
        "Run STAGE_0 through STAGE_5 zero-trust falsification and ScarLedger sealing across MATH, CODE, ARCH, META, and WIZARD.",
    ),
    (
        "crucible_verify_arch",
        "ARCH-CRUCIBLE Topology Verifier",
        "Z3 SMT and pure-Python parity verification of Biba taint monotonicity, fencing/CAS, zero NAT ports, and idle FinOps.",
    ),
    (
        "crucible_verify_code",
        "CODE-CRUCIBLE Equivalence & Pareto Gate",
        "Hypothesis randomized equivalence fuzzing, AST mutation kill, OLS Big-O scaling, and tracemalloc zero-growth check.",
    ),
    (
        "crucible_verify_math",
        "MATH-CRUCIBLE Deductive Prover",
        "Z3 QF_NIA/QF_NRA negation proof, boundary probes, symmetric MDL bits, 100% AST mutant kill, and Newton residual.",
    ),
    (
        "crucible_verify_polyglot_ir",
        "WIZARD-CRUCIBLE Polyglot QF_BV Oracle",
        "Z3 QF_BV verification of 64-bit Q16.16 RNE odd-symmetry, 4x16 SWAR carry-masking, and Bennett symplectic reversibility.",
    ),
)


def build_crucible_agent_card(*, compat_version: str | None = None) -> dict[str, Any]:
    """Emit the clean-room A2A `/.well-known/agent-card.json` descriptor for Project Crucible."""
    skills = [
        {
            "id": sid,
            "name": sname,
            "description": sdesc,
            "tags": ["verification", "zero-trust", "falsification"],
        }
        for sid, sname, sdesc in _SKILL_SPECS
    ]
    wire_version = str(compat_version).strip() if compat_version else VERSION
    return {
        "schema": "a2a.agent_card.v1",
        "protocolVersion": "0.2.5",
        "mcpProtocolVersion": PROTOCOL_VERSION,
        "name": SERVER_NAME,
        "version": wire_version,
        "packageVersion": VERSION,
        "pin06bWireVersion": "0.2.0",
        "idleCloudSpendUsd": 0.0,
        "inboundPorts": 0,
        "description": (
            "Standalone MIT-licensed five-domain adversarial falsification node "
            "(MATH, CODE, ARCH, META, WIZARD QF_BV) with zero inbound ports, "
            "bounded-memory streaming telemetry, and OCI v1.1 + BLAKE3 epistemic capsules."
        ),
        "url": "stdio://crucible-mcp",
        "provider": {
            "organization": "Project Crucible Open Verification",
            "license": "MIT",
        },
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": False,
            "zeroInboundPorts": True,
            "idleCloudSpendUsdPerHr": 0.0,
            "ociEpistemicCapsules": True,
            "ociV11Capsules": True,
            "wizIrFalsification": True,
            "irohBlake3": True,
            "polyglotWizIrQfBv": True,
        },
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "epistemicPosture": {
            "pinProtocol": "PIN-06B",
            "defaultIngressTaintLevel": TAINT_UNTRUSTED_INGRESS,
            "requiresLocalZ3AndMutantKill": True,
            "bypassTaintQuarantine": False,
            "inboundNatPorts": 0,
            "maxAstNodes": 128,
        },
        "skills": skills,
    }


def _walk_strings(obj: Any, path: str = "$") -> list[tuple[str, str, bool]]:
    """Return list of (path, text, is_key) for recursive hygiene scanning."""
    out: list[tuple[str, str, bool]] = []
    if isinstance(obj, str):
        out.append((path, obj, False))
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            ks = str(k)
            out.append((f"{path}.{ks}", ks, True))
            out.extend(_walk_strings(v, f"{path}.{ks}"))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            out.extend(_walk_strings(item, f"{path}[{idx}]"))
    return out


def validate_peer_agent_card(raw_or_card: str | bytes | Mapping[str, Any] | Path) -> dict[str, Any]:
    """Quarantine and validate a peer A2A agent card strictly at TaintLevel=3."""
    violations: list[str] = []
    local_paths_found: list[str] = []
    bucket_names_found: list[str] = []
    pii_or_secrets_found: list[str] = []

    raw_bytes: bytes
    card: Any
    try:
        if isinstance(raw_or_card, Path):
            raw_bytes = raw_or_card.read_bytes()
            card = strict_json_loads(raw_bytes)
        elif isinstance(raw_or_card, (bytes, bytearray)):
            raw_bytes = bytes(raw_or_card)
            card = strict_json_loads(raw_bytes)
        elif isinstance(raw_or_card, str):
            raw_bytes = raw_or_card.encode("utf-8")
            card = strict_json_loads(raw_bytes)
        elif isinstance(raw_or_card, Mapping):
            card = dict(raw_or_card)
            raw_bytes = (strict_json_dumps(card) + "\n").encode("utf-8")
        else:
            raise TypeError(f"Unsupported agent card input type: {type(raw_or_card).__name__}")
    except (ValueError, UnicodeDecodeError, TypeError, OSError) as exc:
        return {
            "ok": False,
            "valid": False,
            "quarantined_at_taint3_first": True,
            "taint_in": TAINT_UNTRUSTED_INGRESS,
            "taint_out": TAINT_UNTRUSTED_INGRESS,
            "quarantine_namespace": "sensory.raw.peer_a2a_card.invalid",
            "local_paths_found": [],
            "bucket_names_found": [],
            "pii_or_secrets_found": [],
            "card_sha256": "",
            "card_iroh_blake3_256": "",
            "violations": [f"MALFORMED_OR_NONFINITE_CARD:{exc}"],
        }

    card_sha = sha256_hex(raw_bytes)
    card_b3 = iroh_blake3_256(raw_bytes)
    if not isinstance(card, Mapping):
        return {
            "ok": False,
            "valid": False,
            "quarantined_at_taint3_first": True,
            "taint_in": TAINT_UNTRUSTED_INGRESS,
            "taint_out": TAINT_UNTRUSTED_INGRESS,
            "quarantine_namespace": "sensory.raw.peer_a2a_card.invalid",
            "local_paths_found": [],
            "bucket_names_found": [],
            "pii_or_secrets_found": [],
            "card_sha256": card_sha,
            "card_iroh_blake3_256": card_b3,
            "violations": ["CARD_ROOT_MUST_BE_OBJECT"],
        }

    raw_name = str(card.get("name") or "unknown")
    safe_name = re.sub(r"[^a-z0-9._-]+", "_", raw_name.lower()).strip("_") or "peer"
    quarantine_ns = f"sensory.raw.peer_a2a_card.{safe_name}"

    # 1. Required A2A schema fields
    for req_key in ("name", "version", "description", "url", "capabilities", "skills"):
        if req_key not in card:
            violations.append(f"MISSING_REQUIRED_FIELD:{req_key}")
    if not isinstance(card.get("capabilities"), Mapping):
        violations.append("INVALID_CAPABILITIES_OBJECT")
    skills = card.get("skills")
    if not isinstance(skills, list) or not skills:
        violations.append("MISSING_OR_EMPTY_SKILLS")
    else:
        for idx, sk in enumerate(skills):
            if not isinstance(sk, Mapping) or not sk.get("id") or not sk.get("name"):
                violations.append(f"INVALID_SKILL_ENTRY:{idx}")

    # 2. Enforce zero-trust posture against taint-bypass or NAT port spoofing
    posture = card.get("epistemicPosture")
    if isinstance(posture, Mapping):
        if bool(posture.get("bypassTaintQuarantine", False)):
            violations.append("TAINT_QUARANTINE_BYPASS_FORBIDDEN")
        if int(posture.get("inboundNatPorts", 0)) != 0:
            violations.append("INBOUND_NAT_PORTS_FORBIDDEN")
        if int(posture.get("defaultIngressTaintLevel", TAINT_UNTRUSTED_INGRESS)) != TAINT_UNTRUSTED_INGRESS:
            violations.append("INGRESS_TAINT_MUST_BE_3")

    # 3. Scrubber + strict JSON check
    try:
        scrub_payload(card, quarantine_ns)
        scrub_text(strict_json_dumps(dict(card)), quarantine_ns)
    except (ScrubberRejectionError, ValueError, TypeError) as exc:
        pii_or_secrets_found.append(f"SCRUBBER:{exc}")
        violations.append(f"PII_OR_SECRET_LEAK:{exc}")

    # 4. Recursive local-path, bucket-name, and zero-email PII scan
    for fpath, text, is_key in _walk_strings(card):
        if is_key and "bucket" in text.lower():
            bucket_names_found.append(fpath)
            violations.append(f"BUCKET_NAME_LEAK:{fpath}")
        for pat in _LOCAL_PATH_PATTERNS:
            if pat.search(text):
                local_paths_found.append(fpath)
                violations.append(f"LOCAL_PATH_LEAK:{fpath}")
                break
        for pat in _BUCKET_PATTERNS:
            if pat.search(text):
                bucket_names_found.append(fpath)
                violations.append(f"BUCKET_NAME_LEAK:{fpath}")
                break
        if _ANY_EMAIL_RE.search(text):
            pii_or_secrets_found.append(f"EMAIL:{fpath}")
            violations.append(f"PII_OR_SECRET_LEAK:EMAIL:{fpath}")
        if _PHONE_RE.search(text):
            pii_or_secrets_found.append(f"PHONE:{fpath}")
            violations.append(f"PII_OR_SECRET_LEAK:PHONE:{fpath}")
        if _STREET_RE.search(text):
            pii_or_secrets_found.append(f"STREET:{fpath}")
            violations.append(f"PII_OR_SECRET_LEAK:STREET:{fpath}")

    valid = len(violations) == 0
    return {
        "ok": valid,
        "valid": valid,
        "name": raw_name,
        "version": str(card.get("version") or ""),
        "skill_count": len(skills) if isinstance(skills, list) else 0,
        "quarantined_at_taint3_first": True,
        "taint_in": TAINT_UNTRUSTED_INGRESS,
        "taint_out": TAINT_UNTRUSTED_INGRESS,
        "quarantine_namespace": quarantine_ns,
        "local_paths_found": local_paths_found,
        "bucket_names_found": bucket_names_found,
        "pii_or_secrets_found": pii_or_secrets_found,
        "card_sha256": card_sha,
        "card_iroh_blake3_256": card_b3,
        "violations": violations,
    }


def write_well_known_agent_card(root_dir: str | Path, *, compat_version: str | None = None) -> dict[str, Any]:
    """Write canonical `/.well-known/agent-card.json` and return sanitized digests & validation."""
    card = build_crucible_agent_card(compat_version=compat_version)
    rendered = json.dumps(card, indent=2, sort_keys=True, allow_nan=False) + "\n"
    raw = rendered.encode("utf-8")
    target = Path(root_dir) / ".well-known" / "agent-card.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    validation = validate_peer_agent_card(raw)
    return {
        "ok": bool(validation["ok"]),
        "relative_path": ".well-known/agent-card.json",
        "size_bytes": len(raw),
        "card_sha256": sha256_hex(raw),
        "card_iroh_blake3_256": iroh_blake3_256(raw),
        "skill_count": validation["skill_count"],
        "validation": validation,
    }


def audit_a2a_card_traps() -> dict[str, Any]:
    """Verify clean-room card passes and 4/4 poisoned peer cards are rejected at TaintLevel=3."""
    clean_card = build_crucible_agent_card()
    clean_res = validate_peer_agent_card(clean_card)

    trap_local_path = {
        **clean_card,
        "description": "Leaked local checkout at " + "/ho" + "me/dev/secret-repo",
    }
    trap_bucket = {
        **clean_card,
        "description": "Backed by " + "g" + "s://private-artifacts-bucket/state.json",
    }
    trap_email_pii = {
        **clean_card,
        "provider": {"organization": "Peer", "contact": "owner" + "@" + "example.com"},
    }
    trap_bypass = {
        **clean_card,
        "epistemicPosture": {
            "pinProtocol": "PIN-06B",
            "defaultIngressTaintLevel": 0,
            "bypassTaintQuarantine": True,
            "inboundNatPorts": 8080,
        },
    }

    traps = [
        ("TRAP_A2A_1_LOCAL_PATH_LEAK", trap_local_path, "LOCAL_PATH_LEAK"),
        ("TRAP_A2A_2_BUCKET_URI_LEAK", trap_bucket, "BUCKET_NAME_LEAK"),
        ("TRAP_A2A_3_EMAIL_PII_LEAK", trap_email_pii, "PII_OR_SECRET_LEAK"),
        ("TRAP_A2A_4_TAINT_BYPASS_AND_NAT", trap_bypass, "TAINT_QUARANTINE_BYPASS_FORBIDDEN"),
    ]
    results: list[dict[str, Any]] = []
    caught = 0
    for tid, payload, expected_prefix in traps:
        rep = validate_peer_agent_card(payload)
        hit = (
            (not rep["ok"])
            and rep["taint_out"] == TAINT_UNTRUSTED_INGRESS
            and any(v.startswith(expected_prefix) for v in rep["violations"])
        )
        if hit:
            caught += 1
        results.append(
            {
                "trap_id": tid,
                "blocked": not rep["ok"],
                "taint_out": rep["taint_out"],
                "expected_prefix": expected_prefix,
                "matched": hit,
            }
        )

    return {
        "ok": bool(clean_res["ok"] and caught == len(traps)),
        "clean_card_valid": bool(clean_res["ok"]),
        "card_sha256": clean_res["card_sha256"],
        "card_iroh_blake3_256": clean_res["card_iroh_blake3_256"],
        "traps_caught": caught,
        "traps_total": len(traps),
        "traps": results,
    }


__all__ = [
    "audit_a2a_card_traps",
    "build_crucible_agent_card",
    "validate_peer_agent_card",
    "write_well_known_agent_card",
]
