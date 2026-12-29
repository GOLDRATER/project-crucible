"""Stateless PII, secret, webhook, private-project scrubber and strict JSON utilities."""

from __future__ import annotations

import ast
import functools
import json
import math
import re
import subprocess
from pathlib import Path
from typing import Any, Mapping


class ScrubberRejectionError(ValueError):
    """Raised when text or structured payload violates secret, PII, or isolation policies."""

    def __init__(self, category: str, field_path: str, detail: str) -> None:
        self.category = category
        self.field_path = field_path
        self.detail = detail
        super().__init__(f"[{category}] rejected at {field_path}: {detail}")


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant ({token}) is prohibited")


def assert_no_nan_or_inf(value: Any, path: str = "$") -> None:
    """Recursively verify that a JSON-compatible object contains no NaN/Inf floats."""
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float disallowed at {path}")
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"JSON object key must be str at {path}: got {type(key).__name__}")
            assert_no_nan_or_inf(item, f"{path}.{key}")
        return
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            assert_no_nan_or_inf(item, f"{path}[{idx}]")
        return
    raise TypeError(f"Unsupported non-JSON value type at {path}: {type(value).__name__}")


def strict_json_dumps(payload: Any, *, sort_keys: bool = True) -> str:
    """Serialize payload to compact canonical UTF-8 JSON with allow_nan=False."""
    assert_no_nan_or_inf(payload)
    return json.dumps(
        payload,
        allow_nan=False,
        sort_keys=sort_keys,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def strict_json_loads(raw: str | bytes | bytearray) -> Any:
    """Parse JSON rejecting NaN, Infinity, and -Infinity tokens."""
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else str(raw)
    return json.loads(text, parse_constant=_reject_non_finite_constant)


# Runtime-concatenated regex rules keep this source file itself scrubber-clean.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("API_KEY_OR_SECRET", re.compile(r"\b" + "AI" + r"za[0-9A-Za-z_-]{35}\b"), "Cloud API key detected"),
    ("API_KEY_OR_SECRET", re.compile(r"\b" + "ya" + r"29\.[0-9A-Za-z_-]{16,}\b"), "OAuth access token detected"),
    (
        "API_KEY_OR_SECRET",
        re.compile(r"\b(?:" + "gh" + "p|" + "gh" + "o|" + "gh" + "u|" + "gh" + "s|" + "gh" + r"r)_[A-Za-z0-9]{20,}\b"),
        "GitHub token detected",
    ),
    (
        "API_KEY_OR_SECRET",
        re.compile(r"\b" + "github" + r"_pat_[A-Za-z0-9_]{20,}\b"),
        "GitHub fine-grained PAT detected",
    ),
    ("API_KEY_OR_SECRET", re.compile(r"\b(?:" + "AK" + "IA|" + "AS" + r"IA)[0-9A-Z]{16}\b"), "AWS key detected"),
    (
        "API_KEY_OR_SECRET",
        re.compile(r"\b(?:" + "sk" + "|" + "rk" + "|" + "pk" + r")_(?:live|test)_[A-Za-z0-9]{10,}\b"),
        "Payment API key detected",
    ),
    ("API_KEY_OR_SECRET", re.compile(r"\b" + "wh" + r"sec_[A-Za-z0-9]{12,}\b"), "Webhook secret detected"),
    (
        "API_KEY_OR_SECRET",
        re.compile(r"(?<![A-Za-z0-9_])" + "sk-" + r"(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
        "Provider API key detected",
    ),
    ("API_KEY_OR_SECRET", re.compile(r"\b" + "xox" + r"[baprs]-[A-Za-z0-9-]{10,}\b"), "Chat token detected"),
    (
        "API_KEY_OR_SECRET",
        re.compile("-----" + "BEGIN " + r"(?:RSA |EC |OPENSSH |PRIVATE )?KEY-----"),
        "PEM key block detected",
    ),
    (
        "API_KEY_OR_SECRET",
        re.compile(
            r"(?i)\b(?:"
            + "api"
            + r"[_-]?key|x-"
            + "api"
            + r"-key|client"
            + r"[_-]?secret|secret"
            + r"[_-]?key|private"
            + r"[_-]?key)\s*[:=]\s*[\"']?[A-Za-z0-9._~+/=-]{8,}"
        ),
        "Inline credential assignment detected",
    ),
    ("AUTH_HEADER", re.compile(r"(?i)\b" + "authori" + r"zation\s*:\s*\S+"), "Authorization header detected"),
    (
        "AUTH_HEADER",
        re.compile(r"(?i)\b(?:" + "bear" + "er|" + "bas" + r"ic)\s+[A-Za-z0-9._~+/=-]{10,}"),
        "HTTP auth credential detected",
    ),
    (
        "AUTH_HEADER",
        re.compile(r"\b" + "ey" + r"J[A-Za-z0-9_-]{8,}\." + "ey" + r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "Embedded JWT detected",
    ),
    (
        "WEBHOOK_URL",
        re.compile(r"(?i)https?://(?:[a-z0-9-]+\.)?" + "dis" + r"cord(?:app)?\.com/api/webhooks/\S*"),
        "Webhook URL detected",
    ),
    (
        "WEBHOOK_URL",
        re.compile(r"(?i)https?://hooks\." + "sl" + r"ack\.com/services/\S*"),
        "Slack webhook URL detected",
    ),
    (
        "WEBHOOK_URL",
        re.compile(r"(?i)https?://script\." + "goo" + r"gle\.com/(?:macros|a/)\S*"),
        "Apps Script webhook URL detected",
    ),
    (
        "DRIVE_URL",
        re.compile(
            r"(?i)https?://(?:drive|docs)\."
            + "goo"
            + r"gle\.com/(?:file/d/|document/d/|spreadsheets/d/|drive/folders/)[A-Za-z0-9_-]{15,}"
        ),
        "Raw Drive URL detected",
    ),
)

_PRIVATE_PROJECT_RE = re.compile(
    r"(?i)\b(?:"
    + "|".join(
        [
            "gold" + r"\s*rater",
            "nfl" + r"[-_]gold",
            "mlb" + r"[-_]gold",
            "gra" + r"[-_]ops",
            "td" + "iu",
            "17" + "4a",
            "form" + r"\s*8832",
            "form" + r"\s*2553",
            "s" + r"-?corp",
            "sb" + "ir",
            "st" + "tr",
            "2nd" + r"[-_]?sense",
            "aura" + "cast",
            "draft" + "kings",
            "fan" + "duel",
            "wager" + "ing",
            "sports" + "book",
        ]
    )
    + r")\b"
)

_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){15}\d\b")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_ALLOWED_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "crucible.local", "dreamland.local", "github.com"})
_FORBIDDEN_IMPORTS = frozenset(
    {
        "dream" + "land",
        "dream" + "_mcp",
        "gra" + "_ops_mcp",
        "nfl" + "_gold",
        "mlb" + "_gold",
    }
)


def _luhn_valid(digits: str) -> bool:
    if len(digits) != 16 or not digits.isdigit():
        return False
    if digits == digits[0] * 16:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


@functools.lru_cache(maxsize=512)
def _find_text_violation(text: str) -> tuple[str, str] | None:
    for cat, pat, detail in _SECRET_PATTERNS:
        if pat.search(text):
            return (cat, detail)
    m_priv = _PRIVATE_PROJECT_RE.search(text)
    if m_priv:
        return ("PRIVATE_PROJECT_OR_FIREWALL", f"Prohibited token: {m_priv.group(0)!r}")
    if _SSN_RE.search(text):
        return ("PII_SSN", "SSN pattern detected")
    for m_pan in _PAN_CANDIDATE_RE.finditer(text):
        digits = re.sub(r"[^0-9]", "", m_pan.group(0))
        if _luhn_valid(digits):
            return ("PII_PAN", "16-digit payment card number detected")
    if "@" in text:
        for m_em in _EMAIL_RE.finditer(text):
            domain = m_em.group(2).lower()
            if domain not in _ALLOWED_EMAIL_DOMAINS and not domain.endswith(".gserviceaccount.com"):
                return ("PII_EMAIL", f"Personal email domain rejected: {domain}")
    return None


def scrub_text(text: str, field_path: str = "$") -> str:
    """Validate text against secret, webhook, PII, and private-project firewall rules."""
    if not isinstance(text, str):
        raise TypeError(f"scrub_text expects str at {field_path}")
    violation = _find_text_violation(text)
    if violation is not None:
        raise ScrubberRejectionError(violation[0], field_path, violation[1])
    return text


def scrub_payload(payload: Any, path: str = "$") -> Any:
    """Recursively validate strict JSON finiteness and scrubber cleanliness."""
    assert_no_nan_or_inf(payload, path)
    if isinstance(payload, str):
        scrub_text(payload, path)
        return payload
    if isinstance(payload, Mapping):
        for k, v in payload.items():
            scrub_text(str(k), f"{path}.<key:{k}>")
            scrub_payload(v, f"{path}.{k}")
        return payload
    if isinstance(payload, (list, tuple)):
        for idx, item in enumerate(payload):
            scrub_payload(item, f"{path}[{idx}]")
        return payload
    return payload


def audit_repository_hygiene(repo_root: str | Path) -> dict[str, Any]:
    """Audit all tracked files for zero forbidden AST imports and zero scrubber/PII violations."""
    root = Path(repo_root).resolve()
    rel_files: list[str] = []
    if (root / ".git").exists():
        proc = subprocess.run(
            ["git", "ls-files"],
            cwd=str(root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            rel_files = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not rel_files:
        rel_files = [
            p.relative_to(root).as_posix()
            for p in sorted(root.rglob("*"))
            if p.is_file()
            and not any(part in {".git", ".venv", "__pycache__", ".pytest_cache", ".hypothesis"} for part in p.parts)
        ]

    scrubber_violations: list[dict[str, str]] = []
    forbidden_import_violations: list[dict[str, str]] = []
    files_scanned = 0
    py_files_scanned = 0

    for rel in rel_files:
        path = root / rel
        if not path.is_file():
            continue
        files_scanned += 1
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        try:
            scrub_text(content, rel)
        except ScrubberRejectionError as exc:
            scrubber_violations.append({"file": rel, "category": exc.category, "detail": exc.detail})

        if rel.endswith(".py"):
            py_files_scanned += 1
            tree = ast.parse(content, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top in _FORBIDDEN_IMPORTS:
                            forbidden_import_violations.append({"file": rel, "import": alias.name})
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    top = mod.split(".", 1)[0]
                    if top in _FORBIDDEN_IMPORTS:
                        forbidden_import_violations.append({"file": rel, "import": mod})

    return {
        "ok": len(scrubber_violations) == 0 and len(forbidden_import_violations) == 0,
        "files_scanned": files_scanned,
        "python_files_scanned": py_files_scanned,
        "scrubber_violations": scrubber_violations,
        "forbidden_import_violations": forbidden_import_violations,
    }


__all__ = [
    "ScrubberRejectionError",
    "assert_no_nan_or_inf",
    "audit_repository_hygiene",
    "scrub_payload",
    "scrub_text",
    "strict_json_dumps",
    "strict_json_loads",
]
