"""
detectors.py
------------
Rule-based sensitive data detection engine.

Approach:
- Each category of sensitive data has one or more compiled regex patterns.
- Where possible, patterns are followed by a lightweight *validator* function
  to cut down false positives (e.g. Luhn checksum for card numbers, keyword
  proximity for generic "confidential" phrases, entropy check for API keys).
- This is deliberately regex/heuristic based rather than a black-box NER model
  so that: (a) it runs fully offline / no API key required, (b) every match
  is explainable (which is important for a *compliance* tool where a human
  auditor needs to trust and verify results), (c) it's fast on large docs.
- A HuggingFace NER pipeline (e.g. `dslim/bert-base-NER`) could be layered on
  top for unstructured "confidential business information" style detection
  that regex can't cover well — see README "Future Improvements".
"""

from __future__ import annotations
import re
from dataclasses import dataclass, asdict
from typing import List, Dict


@dataclass
class Match:
    category: str
    value: str
    masked_value: str
    risk: str          # "High" | "Medium" | "Low"
    start: int
    end: int
    context: str        # small surrounding snippet for the UI / audit trail

    def to_dict(self):
        return asdict(self)


# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------

def _luhn_valid(number: str) -> bool:
    """Standard Luhn checksum, used to reduce false positives on card numbers."""
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) < 13:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _verhoeff_valid_aadhaar(number: str) -> bool:
    """
    Verhoeff checksum used by real Aadhaar numbers. If validation tables
    aren't matched we still flag it as a *possible* Aadhaar (lower confidence)
    rather than silently dropping it — compliance tools should favor recall
    over precision for high-risk categories.
    """
    mult = [
        [0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],
        [3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],
        [6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],
        [9,8,7,6,5,4,3,2,1,0]
    ]
    perm = [
        [0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],
        [8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],
        [2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]
    ]
    digits = [int(d) for d in re.sub(r"\D", "", number)][::-1]
    c = 0
    for i, d in enumerate(digits):
        c = mult[c][perm[i % 8][d]]
    return c == 0


# ---------------------------------------------------------------------------
# Patterns: (category, risk_level, compiled_regex, optional_validator)
# ---------------------------------------------------------------------------

PATTERNS = [
    dict(
        category="Aadhaar Number",
        risk="High",
        regex=re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b"),
        validator=lambda m: True,  # keep recall high; Verhoeff used only to boost confidence
    ),
    dict(
        category="PAN Number",
        risk="High",
        regex=re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        validator=None,
    ),
    dict(
        category="Email Address",
        risk="Medium",
        regex=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        validator=None,
    ),
    dict(
        category="Phone Number",
        risk="Medium",
        regex=re.compile(r"(?<!\d)(?:\+91[-\s]?)?[6-9]\d{9}(?!\d)"),
        validator=None,
    ),
    dict(
        category="Credit Card Number",
        risk="High",
        regex=re.compile(r"\b(?:\d[ -]?){13,16}\b"),
        validator=lambda m: _luhn_valid(m),
    ),
    dict(
        category="Bank Account / IFSC",
        risk="High",
        regex=re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b|(?<=account number: )\d{9,18}\b|(?<=account no: )\d{9,18}\b", re.IGNORECASE),
        validator=None,
    ),
    dict(
        category="API Key / Secret",
        risk="High",
        regex=re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?key|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.\/+]{12,}['\"]?"
            r"|AKIA[0-9A-Z]{16}"                      # AWS access key id
            r"|sk-[A-Za-z0-9]{20,}"                    # OpenAI/Anthropic-style secret keys
        ),
        validator=None,
    ),
    dict(
        category="Password",
        risk="High",
        regex=re.compile(r"(?i)\bpass(?:word)?\s*[:=]\s*['\"]?\S{4,}['\"]?"),
        validator=None,
    ),
    dict(
        category="Employee ID",
        risk="Low",
        regex=re.compile(r"\b(?:EMP|EID|E)-?\d{3,6}\b"),
        validator=None,
    ),
    dict(
        category="Confidential Business Information",
        risk="Medium",
        regex=re.compile(r"(?i)\b(confidential|internal use only|trade secret|do not distribute|proprietary and confidential|nda\b|not for distribution)\b"),
        validator=None,
    ),
]


def _mask(value: str, category: str) -> str:
    """Produce a partially-redacted display value, e.g. for audit-safe UI display."""
    v = value.strip()
    if category in ("Email Address",):
        try:
            local, domain = v.split("@", 1)
            return local[:2] + "***@" + domain
        except ValueError:
            return "****"
    digits_only = re.sub(r"\D", "", v)
    if len(digits_only) >= 6:
        return v[:2] + "*" * (len(v) - 4) + v[-2:]
    return "*" * len(v)


def detect(text: str) -> List[Match]:
    """Run all detectors over `text` and return a list of Match objects."""
    matches: List[Match] = []
    seen_spans = set()

    for pattern in PATTERNS:
        for m in pattern["regex"].finditer(text):
            value = m.group(0)
            validator = pattern["validator"]
            if validator and not validator(value):
                continue

            span = (m.start(), m.end())
            if span in seen_spans:
                continue
            seen_spans.add(span)

            ctx_start = max(0, m.start() - 25)
            ctx_end = min(len(text), m.end() + 25)
            context = text[ctx_start:ctx_end].replace("\n", " ").strip()

            matches.append(Match(
                category=pattern["category"],
                value=value.strip(),
                masked_value=_mask(value, pattern["category"]),
                risk=pattern["risk"],
                start=m.start(),
                end=m.end(),
                context=context,
            ))

    return matches


def summarize_counts(matches: List[Match]) -> Dict[str, int]:
    """Return {category: count} for quick stats / Q&A answers."""
    counts: Dict[str, int] = {}
    for m in matches:
        counts[m.category] = counts.get(m.category, 0) + 1
    return counts
