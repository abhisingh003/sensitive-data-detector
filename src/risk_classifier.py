"""
risk_classifier.py
-------------------
Turns a list of detected Match objects into an overall document risk
classification (Low / Medium / High) plus a numeric score for transparency.

Scoring approach (simple, explainable weighted sum -- appropriate for a
compliance tool where auditors need to understand *why* a score was given,
rather than a black-box model):

    High-risk category match   -> 3 points
    Medium-risk category match -> 2 points
    Low-risk category match    -> 1 point

Thresholds (tunable):
    score == 0            -> Low Risk
    0 < score <= 6         -> Medium Risk
    score > 6              -> High Risk

Any single High-risk category (Aadhaar, PAN, Credit Card, Bank, API Key/
Password) appearing 2+ times automatically escalates to High Risk,
regardless of total score, since a document that leaks even a couple of
Aadhaar numbers or API keys is a serious exposure on its own.
"""

from __future__ import annotations
from dataclasses import dataclass
from typing import List, Dict
from .detectors import Match

WEIGHTS = {"High": 3, "Medium": 2, "Low": 1}

AUTO_ESCALATE_CATEGORIES = {
    "Aadhaar Number", "PAN Number", "Credit Card Number",
    "Bank Account / IFSC", "API Key / Secret", "Password",
}


@dataclass
class RiskAssessment:
    level: str
    score: int
    category_counts: Dict[str, int]
    high_risk_findings: int
    medium_risk_findings: int
    low_risk_findings: int
    rationale: str


def classify(matches: List[Match]) -> RiskAssessment:
    category_counts: Dict[str, int] = {}
    score = 0
    high_n = med_n = low_n = 0

    for m in matches:
        category_counts[m.category] = category_counts.get(m.category, 0) + 1
        score += WEIGHTS.get(m.risk, 1)
        if m.risk == "High":
            high_n += 1
        elif m.risk == "Medium":
            med_n += 1
        else:
            low_n += 1

    auto_escalated = any(
        category_counts.get(cat, 0) >= 2 for cat in AUTO_ESCALATE_CATEGORIES
    )

    if not matches:
        level = "Low"
        rationale = "No sensitive data patterns were detected in the document."
    elif auto_escalated or score > 6:
        level = "High"
        rationale = (
            "Document contains multiple instances of high-severity identifiers "
            "(e.g. Aadhaar/PAN/card/bank/API key), or a high cumulative risk score "
            f"({score})."
        )
    elif score > 0:
        level = "Medium"
        rationale = (
            f"Document contains some sensitive identifiers with moderate cumulative "
            f"risk score ({score}), but no repeated high-severity leaks."
        )
    else:
        level = "Low"
        rationale = "Only low-severity patterns detected."

    return RiskAssessment(
        level=level,
        score=score,
        category_counts=category_counts,
        high_risk_findings=high_n,
        medium_risk_findings=med_n,
        low_risk_findings=low_n,
        rationale=rationale,
    )
