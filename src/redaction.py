"""
redaction.py
------------
Bonus feature: produce a redacted version of the document text, replacing
each detected sensitive value with a masked placeholder, e.g.
    "email me at jo***@example.com" -> "email me at [REDACTED:Email Address]"

This operates on the original text + match spans, replacing from the end of
the string backwards so earlier offsets remain valid during replacement.
"""

from __future__ import annotations
from typing import List
from .detectors import Match


def redact(text: str, matches: List[Match], mode: str = "mask") -> str:
    """
    mode="mask"   -> replace with partially masked value (e.g. jo***@example.com)
    mode="label"  -> replace with [REDACTED:<Category>]
    """
    ordered = sorted(matches, key=lambda m: m.start, reverse=True)
    redacted = text
    for m in ordered:
        replacement = m.masked_value if mode == "mask" else f"[REDACTED:{m.category}]"
        redacted = redacted[:m.start] + replacement + redacted[m.end:]
    return redacted
