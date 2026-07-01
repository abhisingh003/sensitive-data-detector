"""
app.py
------
Streamlit UI for the Sensitive Data Detection & Compliance Assistant.

Run with:  streamlit run app.py
"""

import os
import sys
import pandas as pd
import streamlit as st

sys.path.insert(0, os.path.dirname(__file__))

from src.file_parser import parse_document
from src.detectors import detect, summarize_counts
from src.risk_classifier import classify
from src.summarizer import generate_summary
from src.qa_engine import answer_question
from src.redaction import redact

st.set_page_config(page_title="Sensitive Data & Compliance Assistant", page_icon="🛡️", layout="wide")

RISK_COLORS = {"Low": "#2ecc71", "Medium": "#f39c12", "High": "#e74c3c"}

# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
with st.sidebar:
    st.title("🛡️ Compliance Assistant")
    st.caption("Sensitive Data Detection & Compliance Assistant")

    api_key_input = st.text_input(
        "Anthropic API key (optional)",
        type="password",
        help="If provided, AI-generated summaries and free-form Q&A use Claude. "
             "Otherwise the app uses a fully offline rule-based fallback."
    )
    if api_key_input:
        os.environ["ANTHROPIC_API_KEY"] = api_key_input

    st.divider()
    st.markdown("**Detected categories:**")
    st.markdown(
        "- Aadhaar / PAN Numbers\n"
        "- Email / Phone\n"
        "- Credit Card / Bank / IFSC\n"
        "- API Keys / Passwords\n"
        "- Employee IDs\n"
        "- Confidential business markers"
    )
    st.divider()
    redact_mode = st.radio("Redaction display mode", ["mask", "label"], horizontal=True)

# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------
if "docs" not in st.session_state:
    st.session_state.docs = {}   # filename -> dict(text, matches, risk, summary)
if "chat_history" not in st.session_state:
    st.session_state.chat_history = []

# ---------------------------------------------------------------------------
# Upload
# ---------------------------------------------------------------------------
st.header("1. Upload Document(s)")
uploaded_files = st.file_uploader(
    "Upload PDF, TXT, or CSV file(s)", type=["pdf", "txt", "csv"], accept_multiple_files=True
)

if uploaded_files:
    for uf in uploaded_files:
        if uf.name in st.session_state.docs:
            continue
        with st.spinner(f"Parsing and scanning {uf.name}..."):
            parsed = parse_document(file_bytes=uf.read(), filename=uf.name)
            matches = detect(parsed.text)
            risk = classify(matches)
            summary = generate_summary(matches, risk, parsed.filename)
            st.session_state.docs[uf.name] = dict(
                parsed=parsed, matches=matches, risk=risk, summary=summary
            )
    st.success(f"Scanned {len(uploaded_files)} file(s).")

if not st.session_state.docs:
    st.info("Upload one or more documents to begin. Try the sample files in `sample_data/` if you don't have one handy.")
    st.stop()

doc_names = list(st.session_state.docs.keys())
selected_doc = st.selectbox("2. Select a document to inspect", doc_names)
d = st.session_state.docs[selected_doc]
parsed, matches, risk, summary = d["parsed"], d["matches"], d["risk"], d["summary"]

# ---------------------------------------------------------------------------
# Overview metrics
# ---------------------------------------------------------------------------
st.header("2. Risk Overview")
c1, c2, c3, c4 = st.columns(4)
c1.metric("Overall Risk", risk.level)
c2.metric("Risk Score", risk.score)
c3.metric("Total Findings", len(matches))
c4.metric("Categories Found", len(risk.category_counts))

st.markdown(
    f"<div style='padding:10px;border-radius:8px;background-color:{RISK_COLORS[risk.level]}22;"
    f"border-left:6px solid {RISK_COLORS[risk.level]}'>"
    f"<b>{risk.level} Risk</b> — {risk.rationale}</div>",
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Findings table
# ---------------------------------------------------------------------------
st.header("3. Detected Sensitive Data")
if matches:
    df = pd.DataFrame([{
        "Category": m.category,
        "Risk": m.risk,
        "Masked Value": m.masked_value,
        "Context": m.context,
    } for m in matches])
    st.dataframe(df, use_container_width=True, hide_index=True)

    counts = summarize_counts(matches)
    st.bar_chart(pd.Series(counts, name="Count"))
else:
    st.success("No sensitive data patterns detected.")

# ---------------------------------------------------------------------------
# AI-generated compliance summary
# ---------------------------------------------------------------------------
st.header("4. Compliance & Security Summary")
st.caption(f"Source: {'Claude (LLM)' if summary.get('source') == 'llm' else 'Rule-based (offline)'}")
st.markdown(summary["narrative"])

# ---------------------------------------------------------------------------
# Redaction / masking preview (bonus)
# ---------------------------------------------------------------------------
with st.expander("5. Redacted document preview (bonus: data masking)"):
    redacted_text = redact(parsed.text, matches, mode=redact_mode)
    st.text_area("Redacted text", redacted_text, height=300)
    st.download_button(
        "Download redacted text", redacted_text,
        file_name=f"redacted_{selected_doc}.txt"
    )

# ---------------------------------------------------------------------------
# Q&A
# ---------------------------------------------------------------------------
st.header("6. Ask Questions About This Document")
example_qs = [
    "What sensitive data exists in the document?",
    "How many email addresses are present?",
    "Summarize this document.",
    "What compliance risks are identified?",
]
cols = st.columns(len(example_qs))
picked = None
for col, eq in zip(cols, example_qs):
    if col.button(eq, use_container_width=True):
        picked = eq

user_q = st.chat_input("Ask a question about this document...")
question = picked or user_q

for role, msg in st.session_state.chat_history:
    with st.chat_message(role):
        st.markdown(msg)

if question:
    st.session_state.chat_history.append(("user", question))
    with st.chat_message("user"):
        st.markdown(question)
    with st.chat_message("assistant"):
        with st.spinner("Thinking..."):
            ans = answer_question(question, parsed.text, matches, risk, selected_doc)
        st.markdown(ans)
    st.session_state.chat_history.append(("assistant", ans))
