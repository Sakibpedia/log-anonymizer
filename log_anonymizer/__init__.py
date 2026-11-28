"""Redact credentials and personal data from API logs before sharing them."""

from __future__ import annotations

import re

__version__ = "0.1.0"

_PATTERNS = (
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),
    ("IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("PHONE", re.compile(r"(?<!\d)(?:\+?88)?01[3-9]\d{8}(?!\d)")),
    ("AUTH", re.compile(r"(?i)\b(authorization|bearer)\b[^\n]{0,10}")),
    ("KEY", re.compile(r"\b(?:sk-|ghp_|AKIA)[A-Za-z0-9_-]{12,}")),
    ("HEX", re.compile(r"\b[0-9a-f]{32,}\b", re.I)),
)


def redact(text: str) -> str:
    for label, pattern in _PATTERNS:
        text = pattern.sub(f"[{label}_REDACTED]", text)
    return text


def findings(text: str) -> list[str]:
    return [label for label, pattern in _PATTERNS if pattern.search(text)]
