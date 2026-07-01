"""
file_parser.py
--------------
Handles extraction of raw text from uploaded documents (PDF, TXT, CSV).

Design notes:
- Each parser returns a plain string of text, plus lightweight metadata
  (page/row counts) so downstream modules don't need to know the source format.
- PDF parsing uses pdfplumber (falls back to PyPDF2 if pdfplumber unavailable)
  because pdfplumber tends to preserve layout/whitespace better, which helps
  regex-based detectors (e.g. spaced-out Aadhaar numbers).
- CSV parsing is done with pandas, then flattened into text so the same
  detection pipeline works uniformly across formats. Column names are kept
  in the flattened text so "Employee_ID: E10234" style detection still works.
"""

from __future__ import annotations
import io
import os
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ParsedDocument:
    filename: str
    file_type: str
    text: str
    metadata: dict = field(default_factory=dict)


def parse_document(file_path: Optional[str] = None,
                    file_bytes: Optional[bytes] = None,
                    filename: Optional[str] = None) -> ParsedDocument:
    """
    Parse a document from either a file_path on disk, or raw file_bytes
    (used by the Streamlit uploader, which gives an in-memory buffer).
    """
    if file_path is None and file_bytes is None:
        raise ValueError("Provide either file_path or file_bytes")

    name = filename or (os.path.basename(file_path) if file_path else "uploaded_file")
    ext = os.path.splitext(name)[1].lower()

    if file_bytes is None:
        with open(file_path, "rb") as f:
            file_bytes = f.read()

    if ext == ".pdf":
        return _parse_pdf(file_bytes, name)
    elif ext == ".txt" or ext == ".log" or ext == ".md":
        return _parse_txt(file_bytes, name)
    elif ext == ".csv":
        return _parse_csv(file_bytes, name)
    else:
        raise ValueError(f"Unsupported file type: {ext}. Supported: .pdf, .txt, .csv")


def _parse_txt(file_bytes: bytes, name: str) -> ParsedDocument:
    text = file_bytes.decode("utf-8", errors="replace")
    return ParsedDocument(
        filename=name,
        file_type="txt",
        text=text,
        metadata={"char_count": len(text), "line_count": text.count("\n") + 1},
    )


def _parse_csv(file_bytes: bytes, name: str) -> ParsedDocument:
    import pandas as pd

    df = pd.read_csv(io.BytesIO(file_bytes), dtype=str, keep_default_na=False)

    # Flatten to "col: value" lines per row so detectors see labelled context,
    # which improves precision for things like employee IDs / bank fields.
    lines = []
    lines.append("Columns: " + ", ".join(df.columns.astype(str)))
    for idx, row in df.iterrows():
        row_parts = [f"{col}: {val}" for col, val in zip(df.columns, row.values) if str(val).strip()]
        lines.append(" | ".join(row_parts))

    text = "\n".join(lines)
    return ParsedDocument(
        filename=name,
        file_type="csv",
        text=text,
        metadata={"rows": len(df), "columns": list(df.columns)},
    )


def _parse_pdf(file_bytes: bytes, name: str) -> ParsedDocument:
    text_parts = []
    page_count = 0
    try:
        import pdfplumber
        with pdfplumber.open(io.BytesIO(file_bytes)) as pdf:
            page_count = len(pdf.pages)
            for page in pdf.pages:
                page_text = page.extract_text() or ""
                text_parts.append(page_text)
    except Exception:
        # Fallback to PyPDF2 if pdfplumber fails or isn't installed
        from PyPDF2 import PdfReader
        reader = PdfReader(io.BytesIO(file_bytes))
        page_count = len(reader.pages)
        for page in reader.pages:
            text_parts.append(page.extract_text() or "")

    text = "\n".join(text_parts)
    return ParsedDocument(
        filename=name,
        file_type="pdf",
        text=text,
        metadata={"page_count": page_count, "char_count": len(text)},
    )
