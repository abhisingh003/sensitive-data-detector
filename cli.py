"""
cli.py
------
Command-line interface for the Sensitive Data Detection & Compliance Assistant.
Useful for quick scans / scripting / CI pipelines without the Streamlit UI.

Usage:
    python cli.py scan path/to/file.pdf
    python cli.py scan path/to/file.csv --redact --redact-mode label
    python cli.py ask path/to/file.txt "How many emails are present?"
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from src.file_parser import parse_document
from src.detectors import detect
from src.risk_classifier import classify
from src.summarizer import generate_summary
from src.qa_engine import answer_question
from src.redaction import redact


def cmd_scan(args):
    parsed = parse_document(file_path=args.path)
    matches = detect(parsed.text)
    risk = classify(matches)
    summary = generate_summary(matches, risk, parsed.filename)

    print(f"\n=== Scan Report: {parsed.filename} ===")
    print(f"Risk Level: {risk.level}  (score: {risk.score})")
    print(f"Rationale: {risk.rationale}\n")

    print("Findings:")
    if not matches:
        print("  (none)")
    for m in matches:
        print(f"  - [{m.risk:6}] {m.category:32} {m.masked_value:20} | ...{m.context}...")

    print("\n--- Compliance Summary ---")
    print(summary["narrative"])

    if args.json:
        out = {
            "filename": parsed.filename,
            "risk": risk.level,
            "score": risk.score,
            "findings": [m.to_dict() for m in matches],
            "summary": summary["narrative"],
        }
        print("\n--- JSON ---")
        print(json.dumps(out, indent=2))

    if args.redact:
        redacted_text = redact(parsed.text, matches, mode=args.redact_mode)
        out_path = f"redacted_{os.path.basename(args.path)}.txt"
        with open(out_path, "w") as f:
            f.write(redacted_text)
        print(f"\nRedacted document written to {out_path}")


def cmd_ask(args):
    parsed = parse_document(file_path=args.path)
    matches = detect(parsed.text)
    risk = classify(matches)
    answer = answer_question(args.question, parsed.text, matches, risk, parsed.filename)
    print(answer)


def main():
    parser = argparse.ArgumentParser(description="Sensitive Data Detection & Compliance Assistant CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a document and print a compliance report")
    p_scan.add_argument("path")
    p_scan.add_argument("--json", action="store_true", help="Also print machine-readable JSON output")
    p_scan.add_argument("--redact", action="store_true", help="Write a redacted copy of the document")
    p_scan.add_argument("--redact-mode", choices=["mask", "label"], default="mask")
    p_scan.set_defaults(func=cmd_scan)

    p_ask = sub.add_parser("ask", help="Ask a question about a document")
    p_ask.add_argument("path")
    p_ask.add_argument("question")
    p_ask.set_defaults(func=cmd_ask)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
