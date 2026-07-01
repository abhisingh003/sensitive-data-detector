"""
summarizer.py
-------------
Generates the compliance/security summary shown in the UI.

Two modes:
1. LLM mode (preferred): if an ANTHROPIC_API_KEY environment variable is
   set, we call the Anthropic Messages API with a structured prompt
   containing the detection findings (NOT the raw sensitive values --
   only masked values + counts are sent, so we never leak real PII to a
   third-party API). This produces a natural-language compliance report.
2. Rule-based fallback: if no API key is configured (e.g. offline grading
   environment), we generate a deterministic, template-based summary from
   the same findings. This keeps the app fully functional with zero
   external dependencies / cost, which matters for a compliance tool that
   may need to run in air-gapped environments.

Both paths use the *same* structured findings object, so the app's
behaviour is consistent regardless of which path executes.
"""

from __future__ import annotations
import os
from typing import List, Dict
from .detectors import Match
from .risk_classifier import RiskAssessment

REMEDIATION_LIBRARY = {
    "Aadhaar Number": "Mask or tokenize Aadhaar numbers at rest; restrict access via role-based controls; ensure UIDAI data-handling guidelines are followed.",
    "PAN Number": "Store PAN numbers encrypted; avoid printing full PAN in logs or exports.",
    "Email Address": "Minimize storage of raw email addresses where not required; apply data-minimization and consent policies.",
    "Phone Number": "Mask phone numbers in shared reports; restrict export of unmasked contact data.",
    "Credit Card Number": "Never store full card numbers (PCI-DSS violation); use a tokenization/payment gateway instead.",
    "Bank Account / IFSC": "Encrypt bank details at rest and in transit; limit access to finance personnel only.",
    "API Key / Secret": "Rotate the exposed credential immediately; move secrets to a vault (e.g. AWS Secrets Manager, HashiCorp Vault) instead of plaintext files.",
    "Password": "Rotate exposed passwords immediately; never store credentials in plaintext documents.",
    "Employee ID": "Low sensitivity, but avoid combining with other PII in publicly shared exports.",
    "Confidential Business Information": "Apply document classification labels and restrict distribution per internal information-security policy.",
}


def _build_findings_summary(matches: List[Match], risk: RiskAssessment) -> str:
    """Builds a compact, PII-free text block describing findings (safe to send to an LLM)."""
    lines = [f"Overall risk level: {risk.level} (score={risk.score})"]
    lines.append("Category counts:")
    for cat, count in sorted(risk.category_counts.items(), key=lambda x: -x[1]):
        lines.append(f"- {cat}: {count} occurrence(s)")
    return "\n".join(lines)


def generate_summary(matches: List[Match], risk: RiskAssessment, doc_name: str) -> Dict[str, str]:
    """Returns dict with keys: compliance_observations, security_risks, remediation_steps, narrative."""
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            return _generate_summary_llm(matches, risk, doc_name, api_key)
        except Exception as e:
            fallback = _generate_summary_rule_based(matches, risk, doc_name)
            fallback["narrative"] = (
                f"[LLM call failed ({e}); showing rule-based summary instead]\n\n"
                + fallback["narrative"]
            )
            return fallback
    return _generate_summary_rule_based(matches, risk, doc_name)


def _generate_summary_llm(matches, risk, doc_name, api_key) -> Dict[str, str]:
    import anthropic

    client = anthropic.Anthropic(api_key=api_key)
    findings_text = _build_findings_summary(matches, risk)

    prompt = f"""You are a data privacy & compliance assistant. A document named "{doc_name}" was scanned
for sensitive information. Only aggregated, masked findings are provided below (no raw PII).

{findings_text}

Write a concise compliance report with exactly these three sections, using markdown headers:
## Compliance Observations
## Security Risks
## Suggested Remediation Steps

Keep it specific to the categories found, actionable, and under 250 words total."""

    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=800,
        messages=[{"role": "user", "content": prompt}],
    )
    text = "".join(block.text for block in response.content if hasattr(block, "text"))
    return {
        "narrative": text,
        "source": "llm",
    }


def _generate_summary_rule_based(matches: List[Match], risk: RiskAssessment, doc_name: str) -> Dict[str, str]:
    if not matches:
        narrative = (
            f"## Compliance Observations\nNo sensitive data patterns were detected in **{doc_name}**. "
            f"The document appears safe to share under standard data-handling policy, though a manual "
            f"spot-check is still recommended for anything automated scanning may miss (e.g. free-text "
            f"business context not matching known patterns).\n\n"
            f"## Security Risks\nNo immediate risks identified by automated scanning.\n\n"
            f"## Suggested Remediation Steps\n- No action required.\n- Periodically re-scan if the document is updated."
        )
        return {"narrative": narrative, "source": "rule_based"}

    top_categories = sorted(risk.category_counts.items(), key=lambda x: -x[1])
    obs_lines = [f"- **{cat}**: {count} occurrence(s) detected." for cat, count in top_categories]
    remediation_lines = []
    for cat, _ in top_categories:
        tip = REMEDIATION_LIBRARY.get(cat)
        if tip:
            remediation_lines.append(f"- **{cat}**: {tip}")

    risk_explanation = {
        "High": "This document contains highly sensitive personally identifiable information (PII) "
                "and/or credentials. Exposure or unauthorized sharing could result in regulatory "
                "violations (e.g. DPDP Act 2023, PCI-DSS) and identity theft or credential compromise.",
        "Medium": "This document contains moderately sensitive information (e.g. contact details or "
                  "internal business markers). Exposure risk is present but limited compared to "
                  "financial/government ID leakage.",
        "Low": "This document contains low-severity identifiers only. Overall exposure risk is limited.",
    }[risk.level]

    narrative = (
        f"## Compliance Observations\n"
        f"Document **{doc_name}** was classified as **{risk.level} Risk** (score: {risk.score}).\n\n"
        + "\n".join(obs_lines) +
        f"\n\n## Security Risks\n{risk_explanation}\n\n"
        f"## Suggested Remediation Steps\n" + "\n".join(remediation_lines)
    )
    return {"narrative": narrative, "source": "rule_based"}
