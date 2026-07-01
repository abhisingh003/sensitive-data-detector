import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from src.detectors import detect
from src.risk_classifier import classify


SAMPLE_TEXT = """
Employee ID: EMP-10234
Email: rohan.sharma@examplecorp.com
Phone: 9876543210
Aadhaar Number: 2345 6789 1234
PAN Number: ABCDE1234F
api_key: sk-ExampleFakeKey1234567890abcdef
Credit card used in sandbox: 4111 1111 1111 1111
This document is confidential and proprietary.
"""


def test_email_detection():
    matches = detect(SAMPLE_TEXT)
    emails = [m for m in matches if m.category == "Email Address"]
    assert len(emails) == 1
    assert emails[0].value == "rohan.sharma@examplecorp.com"


def test_pan_detection():
    matches = detect(SAMPLE_TEXT)
    pans = [m for m in matches if m.category == "PAN Number"]
    assert len(pans) == 1


def test_credit_card_luhn_filters_invalid():
    text_valid = "Card: 4111 1111 1111 1111"   # valid test Luhn number
    text_invalid = "Card: 1234 5678 9012 3456"  # invalid Luhn
    assert any(m.category == "Credit Card Number" for m in detect(text_valid))
    assert not any(m.category == "Credit Card Number" for m in detect(text_invalid))


def test_api_key_detection():
    matches = detect(SAMPLE_TEXT)
    assert any(m.category == "API Key / Secret" for m in matches)


def test_risk_classification_high():
    matches = detect(SAMPLE_TEXT)
    risk = classify(matches)
    assert risk.level in ("Medium", "High")  # depends on repeated high-risk categories


def test_no_sensitive_data_is_low_risk():
    matches = detect("This is a perfectly ordinary sentence with nothing sensitive in it.")
    risk = classify(matches)
    assert risk.level == "Low"
    assert risk.score == 0


if __name__ == "__main__":
    test_email_detection()
    test_pan_detection()
    test_credit_card_luhn_filters_invalid()
    test_api_key_detection()
    test_risk_classification_high()
    test_no_sensitive_data_is_low_risk()
    print("All tests passed.")
