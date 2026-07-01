"""
qa_engine.py
------------
Lets a user ask natural-language questions about the scanned document.

Design:
- A small set of *intent handlers* deal with common, high-value questions
  deterministically and accurately by querying the structured findings
  directly (e.g. "how many emails" -> exact count from detector output).
  This avoids LLM hallucination for factual/numeric questions -- important
  in a compliance context where a wrong count is worse than no answer.
- Anything that doesn't match a known intent falls through to:
    (a) an LLM call (if ANTHROPIC_API_KEY is set) with the findings +
        a short excerpt of the (locally masked) document as context, or
    (b) a simple keyword/TF-IDF style retrieval fallback that pulls the
        most relevant sentences from the document as a best-effort answer.
- This hybrid ("structured intents first, retrieval/LLM second") is a
  lightweight version of a RAG pipeline appropriate for a single-document,
  single-session tool -- a full vector DB (FAISS/Chroma) would be overkill
  here but is noted in the README as a natural extension for multi-document
  support.
"""

from __future__ import annotations
import os
import re
from typing import List, Dict
from .detectors import Match
from .risk_classifier import RiskAssessment
from .redaction import redact


def answer_question(question: str, text: str, matches: List[Match],
                     risk: RiskAssessment, doc_name: str) -> str:
    q = question.lower().strip()

    # --- Intent: list all sensitive data ---
    if any(p in q for p in ["what sensitive data", "list sensitive", "what pii", "sensitive information exists"]):
        if not matches:
            return "No sensitive data was detected in this document."
        counts: Dict[str, int] = {}
        for m in matches:
            counts[m.category] = counts.get(m.category, 0) + 1
        lines = [f"- **{cat}**: {n} occurrence(s)" for cat, n in sorted(counts.items(), key=lambda x: -x[1])]
        return "The following sensitive data types were detected:\n" + "\n".join(lines)

    # --- Intent: count of a specific category (e.g. "how many emails") ---
    category_aliases = {
        "email": "Email Address", "e-mail": "Email Address",
        "phone": "Phone Number", "mobile": "Phone Number",
        "aadhaar": "Aadhaar Number", "aadhar": "Aadhaar Number",
        "pan": "PAN Number",
        "credit card": "Credit Card Number", "card number": "Credit Card Number",
        "bank": "Bank Account / IFSC", "ifsc": "Bank Account / IFSC",
        "api key": "API Key / Secret", "secret": "API Key / Secret",
        "password": "Password",
        "employee id": "Employee ID", "emp id": "Employee ID",
        "confidential": "Confidential Business Information",
    }
    if "how many" in q or "count" in q or "number of" in q:
        for alias, category in category_aliases.items():
            if alias in q:
                count = sum(1 for m in matches if m.category == category)
                return f"There are **{count}** occurrence(s) of **{category}** in this document."

    # --- Intent: summarize ---
    if "summarize" in q or "summary" in q:
        return _quick_summary(matches, risk, doc_name)

    # --- Intent: compliance risks ---
    if "compliance" in q or "risk" in q:
        return (
            f"Overall risk level: **{risk.level}** (score: {risk.score}).\n\n"
            f"{risk.rationale}\n\n"
            f"High-severity findings: {risk.high_risk_findings}, "
            f"Medium: {risk.medium_risk_findings}, Low: {risk.low_risk_findings}."
        )

    # --- Fallback: LLM or keyword retrieval ---
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            return _answer_with_llm(question, matches, risk, doc_name, api_key)
        except Exception as e:
            return _answer_with_retrieval(question, text, matches) + f"\n\n_(LLM fallback unavailable: {e})_"
    return _answer_with_retrieval(question, text, matches)


def _quick_summary(matches, risk, doc_name) -> str:
    if not matches:
        return f"**{doc_name}** contains no detected sensitive data. Overall risk: Low."
    counts: Dict[str, int] = {}
    for m in matches:
        counts[m.category] = counts.get(m.category, 0) + 1
    top = sorted(counts.items(), key=lambda x: -x[1])[:3]
    top_str = ", ".join(f"{c} {cat}(s)" for cat, c in top)
    return (
        f"**{doc_name}** was classified as **{risk.level} Risk** (score {risk.score}). "
        f"It contains {len(matches)} sensitive data instance(s) across {len(counts)} categories, "
        f"most notably: {top_str}."
    )


def _answer_with_llm(question, matches, risk, doc_name, api_key) -> str:
    import anthropic
    client = anthropic.Anthropic(api_key=api_key)

    counts: Dict[str, int] = {}
    for m in matches:
        counts[m.category] = counts.get(m.category, 0) + 1
    findings = "\n".join(f"- {cat}: {n}" for cat, n in counts.items()) or "No sensitive data found."

    prompt = f"""You are a compliance assistant answering questions about a scanned document named
"{doc_name}". You only have access to aggregated, masked findings (no raw PII):

Risk level: {risk.level} (score {risk.score})
Findings:
{findings}

User question: {question}

Answer concisely and only using the information above. If the question can't be answered from
these findings, say so clearly rather than guessing."""

    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=400,
        messages=[{"role": "user", "content": prompt}],
    )
    return "".join(block.text for block in response.content if hasattr(block, "text"))


def _answer_with_retrieval(question: str, text: str, matches: List[Match]) -> str:
    """Very lightweight keyword-overlap retrieval fallback (no external deps)."""
    sentences = re.split(r"(?<=[.!?])\s+|\n+", text)
    q_words = set(re.findall(r"\w+", question.lower())) - {
        "what", "is", "the", "are", "does", "do", "how", "many", "in", "this", "document", "a", "an"
    }
    if not q_words:
        return "Could you rephrase your question with a bit more detail?"

    scored = []
    for s in sentences:
        s_words = set(re.findall(r"\w+", s.lower()))
        overlap = len(q_words & s_words)
        if overlap > 0:
            scored.append((overlap, s.strip()))

    scored.sort(key=lambda x: -x[0])
    top = [s for _, s in scored[:3] if s]

    if not top:
        return (
            "I couldn't find a directly relevant passage for that question in the document. "
            "Try asking about specific sensitive data categories, counts, or the overall risk summary "
            "(set ANTHROPIC_API_KEY for more flexible free-form Q&A)."
        )
    return "Based on the document, the most relevant passage(s) I found:\n\n" + "\n\n".join(f"> {t}" for t in top)
