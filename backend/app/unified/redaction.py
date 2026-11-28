"""Redaction applied to every finding and report.

For authorized security testing only.

Pattern list is intentionally conservative: anything that looks like a live credential, token,
cookie, private key or personal identifier is masked before persistence or PDF rendering.
"""
from __future__ import annotations

import re
from typing import Iterable

from .schema import AUTHORIZATION

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(authorization\s*:\s*)(bearer\s+)?[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-csrf-token\s*:\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(csrf_token[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9._%+\-]{12,}"), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\b(access[_-]?token|api[_-]?key|secret[_-]?key|client[_-]?secret)\b\s*[:=]\s*[\"']?[A-Za-z0-9._%+\-]{12,}"),
     r"\1=[REDACTED]"),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----.*?-----END (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----",
                re.S), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b"),
     "[REDACTED_UUID]"),
    (re.compile(r"\b(?:\+?\d{1,3}[-. ]?)?\(?\d{3}\)?[-. ]?\d{3}[-. ]?\d{4}\b"), "[REDACTED_PHONE]"),
    (re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
]


def redact(text: str) -> str:
    if not text:
        return text
    out = str(text)
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_all(values: Iterable[str]) -> list[str]:
    return [redact(v) for v in values]


def redaction_hits(text: str) -> int:
    """Count residual secrets still present after redaction (must be zero)."""
    hits = 0
    for pattern, _ in _PATTERNS:
        # skip the structural header patterns: they would match the redacted label
        if pattern.pattern.startswith("(?i)(") and "REDACTED" in pattern.pattern:
            continue
        hits += len(pattern.findall(text))
    return hits


def assert_clean(text: str) -> bool:
    return redaction_hits(redact(text)) == 0


__all__ = ["redact", "redact_all", "redaction_hits", "assert_clean", "AUTHORIZATION"]
