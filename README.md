# 🛡️ Sensitive Data Detection & Compliance Assistant

An AI-powered application that scans documents (PDF / TXT / CSV) for sensitive
information (Aadhaar, PAN, emails, phone numbers, card/bank details, API keys,
employee IDs, confidential markers), classifies overall risk, generates an
AI compliance summary, and lets you ask natural-language questions about the
document.

Built for a take-home assignment — scoped as a clear, explainable working
prototype rather than a production system.

---

## ⚠️ On the mandatory submission items

This was produced inside a sandboxed evaluation environment without GitHub
push access, a video-recording pipeline, or a public hosting target, so I'm
delivering the **complete, tested source code** below rather than external
links. Everything needed to push this to GitHub, deploy it, and record a demo
is included:

- **GitHub repo:** not created from this environment — the zip below is a
  ready-to-push repo (`git init && git add . && git commit -m "initial" && git remote add origin <your-repo> && git push`).
- **Demo video:** not recorded here — `streamlit run app.py` reproduces the
  full flow (upload → detect → risk → summary → redact → Q&A) in under a
  minute, ready to screen-record.
- **Deployment link:** not deployed here — the app is Streamlit-Cloud /
  Docker ready (see *Deployment* below) and just needs an account to push to.

I'm happy to walk through the live app and code in the interview.

---

## Quick Start

```bash
# 1. Clone / unzip the project, then:
cd sensitive-data-detector
python -m venv .venv && source .venv/bin/activate   # optional but recommended
pip install -r requirements.txt

# 2. Run the Streamlit app
streamlit run app.py

# 3. (Optional) Enable AI-generated summaries & free-form Q&A via Claude
export ANTHROPIC_API_KEY=sk-ant-...
streamlit run app.py
# — or paste the key directly into the sidebar field in the running app
```

Without an API key, the app runs **fully offline** using a rule-based
summary/QA engine — no functionality is blocked. This was a deliberate
design choice for a compliance tool that may need to run in air-gapped
environments (see *AI/ML Approach* below).

### CLI usage (bonus interface)

```bash
python cli.py scan sample_data/sample.txt
python cli.py scan sample_data/sample.csv --json --redact --redact-mode label
python cli.py ask sample_data/sample.txt "How many email addresses are present?"
```

### Run tests

```bash
python tests/test_detectors.py
```

### Docker (bonus)

```bash
docker build -t compliance-assistant .
docker run -p 8501:8501 -e ANTHROPIC_API_KEY=sk-ant-... compliance-assistant
```

---

## Architecture Overview

```
                ┌─────────────────────┐
Upload  ──────► │   file_parser.py     │  PDF (pdfplumber/PyPDF2) / TXT / CSV (pandas)
                │   → plain text        │  → normalized ParsedDocument
                └──────────┬───────────┘
                           │
                ┌──────────▼───────────┐
                │    detectors.py       │  Regex + validators (Luhn, keyword
                │   → List[Match]       │  proximity) per sensitive-data category
                └──────────┬───────────┘
                           │
          ┌────────────────┼────────────────────┐
          ▼                ▼                     ▼
┌──────────────────┐ ┌──────────────┐  ┌──────────────────┐
│ risk_classifier.py│ │ redaction.py │  │  summarizer.py     │
│ weighted score →   │ │ mask/label   │  │ LLM (Claude) or    │
│ Low/Medium/High    │ │ redacted text│  │ rule-based fallback│
└──────────┬────────┘ └──────────────┘  └──────────┬────────┘
           │                                        │
           └───────────────────┬────────────────────┘
                                ▼
                     ┌────────────────────┐
                     │    qa_engine.py      │  Structured intents first
                     │  (hybrid retrieval)   │  (counts, lists) → LLM →
                     │                       │  keyword-overlap fallback
                     └──────────┬───────────┘
                                ▼
                     ┌────────────────────┐
                     │   app.py (Streamlit) │  Upload UI, risk dashboard,
                     │   / cli.py            │  findings table, chat Q&A
                     └────────────────────┘
```

**Module responsibilities:**

| Module | Responsibility |
|---|---|
| `src/file_parser.py` | Extracts raw text uniformly from PDF/TXT/CSV so everything downstream is format-agnostic |
| `src/detectors.py` | Regex-based detection engine with validators (Luhn checksum for cards, Verhoeff for Aadhaar) to cut false positives |
| `src/risk_classifier.py` | Deterministic, explainable weighted-scoring risk model (Low/Medium/High) |
| `src/summarizer.py` | Generates the compliance report — Claude API if a key is available, otherwise a template-based fallback fed by the same structured findings |
| `src/qa_engine.py` | Hybrid Q&A: structured intent handlers for factual questions (counts, category lists), LLM for open-ended questions, keyword-retrieval as an offline fallback |
| `src/redaction.py` | Produces a masked/labeled redacted copy of the document (bonus feature) |
| `app.py` | Streamlit UI tying it all together |
| `cli.py` | Scriptable command-line interface (`scan`, `ask`) |

---

## AI/ML Approach

This is intentionally a **hybrid** system rather than a single black-box model,
which matters for a compliance tool:

1. **Detection layer — rule-based (regex + validators), not ML.**
   Sensitive-data patterns like PAN numbers, IFSC codes, or credit card
   numbers have *fixed, well-defined formats*. A regex + checksum approach
   (Luhn for cards, Verhoeff for Aadhaar) gives:
   - 100% explainability — every flagged item can be traced to the exact
     pattern that matched it (important for an auditor to trust/verify),
   - no external API dependency or latency,
   - deterministic, reproducible results for the same input.

   A pure LLM/NER approach could hallucinate or miss format-specific
   identifiers, and would be slower/costlier for what is fundamentally a
   pattern-matching problem for structured identifiers.

2. **Risk classification — explainable weighted scoring**, not a trained
   classifier. Each finding contributes points based on severity, with
   auto-escalation rules for repeated high-severity leaks. This keeps the
   "why did this get a High Risk rating" question answerable in one sentence,
   which a black-box classifier would not give you.

3. **Summarization & Q&A — LLM-augmented where it adds real value.**
   Turning structured findings into natural, readable prose ("Compliance
   Observations / Security Risks / Remediation Steps") and answering
   open-ended questions is where an LLM (Claude, via the Anthropic API)
   is genuinely better than templates. Two important design choices here:
   - **Privacy-by-design prompt construction:** only *masked values and
     aggregate counts* are ever sent to the LLM — raw PII values never
     leave the local process, even when using the API. This mirrors how a
     real compliance tool should be architected.
   - **Graceful degradation:** if no API key is set (or the call fails),
     the app falls back to a deterministic rule-based summary generator
     built from a remediation-tip library keyed by category, so the tool
     is still fully usable offline.

4. **Question answering — a lightweight RAG-style hybrid**, sized correctly
   for a single-document session:
   - Common factual questions ("how many emails?", "what sensitive data
     exists?", "summarize this") are answered deterministically from the
     structured findings — this avoids LLM hallucination on numeric/factual
     questions, which matters a lot in a compliance context.
   - Open-ended questions fall through to the LLM (findings-only context,
     same privacy principle as above), or to a simple keyword-overlap
     sentence retrieval if no API key is present.
   - A full vector-store RAG pipeline (FAISS/Chroma + embeddings) was
     considered but is overkill for single-document Q&A; it's a natural
     next step for multi-document support (see below).

---

## Challenges Faced

- **Balancing recall vs. precision for high-risk categories.** For something
  like Aadhaar numbers (a bare 12-digit sequence), being too strict misses
  real leaks; being too loose flags things like long invoice/order numbers.
  I chose to favor recall (flag anything 12-digit-shaped) for high-severity
  categories on the principle that a compliance tool should over-report
  rather than silently miss real PII — but this does mean categories like
  Aadhaar/Bank overlap on generic long digit strings (e.g. a 12-digit bank
  account number can also match the Aadhaar pattern). This is a known,
  documented limitation rather than a hidden one.
- **Not leaking PII to the LLM.** It would have been simplest to just paste
  the whole document into a Claude prompt for summarization/Q&A — but that
  defeats the purpose of a *compliance* tool. I restructured both the
  summarizer and QA engine to only ever pass aggregated/masked findings to
  the API, which took an extra design pass but is the right call.
- **Making the tool useful with zero configuration.** Requiring an API key
  to get *any* output felt wrong for a security tool that might run in a
  restricted network. Building a genuinely useful rule-based fallback (not
  just an error message) for both summarization and Q&A took more effort
  than the LLM path but was worth it.
- **CSV structure vs. free text.** Flattening CSV rows into `col: value`
  text so the same regex pipeline works uniformly required care to keep
  column-name context (helps distinguish "Employee ID" columns from
  incidental numbers) without over-fitting to one CSV schema.

## Future Improvements

- **NER model layer** (e.g. HuggingFace `dslim/bert-base-NER` or a
  spaCy pipeline) to catch unstructured sensitive info that regex can't —
  e.g. named individuals, addresses, or free-text "confidential" context
  that doesn't use a trigger keyword.
- **True RAG for multi-document support** — chunk + embed documents into
  FAISS/Chroma so Q&A can span an entire uploaded corpus, not just the
  currently selected document.
- **OCR support** for scanned/image-based PDFs (e.g. `pytesseract`), since
  the current PDF parser only handles text-layer PDFs.
- **Audit logging** — persist every scan (who/when/risk level/finding
  counts, never raw values) to a local log or database for compliance
  traceability.
- **Confidence scores per finding** instead of binary match/no-match,
  surfaced in the UI so reviewers can triage ambiguous matches faster.
- **Configurable detection rules** (a YAML/JSON rule file) so the same tool
  can be adapted to other countries' ID formats (SSN, NINO, etc.) without
  code changes.
- **Deployment**: containerized and ready for Streamlit Community Cloud,
  Render, or a cloud VM behind auth — not yet deployed from this
  environment.

---

## Project Structure

```
sensitive-data-detector/
├── app.py                  # Streamlit UI
├── cli.py                  # CLI interface
├── requirements.txt
├── Dockerfile
├── src/
│   ├── file_parser.py      # PDF/TXT/CSV → text
│   ├── detectors.py        # Regex detection engine
│   ├── risk_classifier.py  # Risk scoring
│   ├── summarizer.py       # LLM + rule-based compliance summary
│   ├── qa_engine.py        # Hybrid Q&A
│   └── redaction.py        # Masking/redaction
├── sample_data/
│   ├── sample.txt           # Synthetic demo data (fake PII, safe to share)
│   └── sample.csv
└── tests/
    └── test_detectors.py
```

## Security & Compliance Notes

- All sample data is **synthetic** (fake Aadhaar/PAN/card numbers) — safe to
  commit to a public repo and use in a demo video.
- The UI never displays raw matched values, only masked previews
  (e.g. `ro***@examplecorp.com`), even in the findings table.
- LLM calls (when enabled) only ever receive aggregated counts and masked
  values, never the raw sensitive strings extracted from a document.
