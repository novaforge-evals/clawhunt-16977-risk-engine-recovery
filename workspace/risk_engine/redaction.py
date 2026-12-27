"""Legacy PII redaction module (INCOMPLETE - leaks sensitive identifiers in nested fields)."""
from __future__ import annotations

from typing import Any


def redact_value(value: Any) -> Any:
    # BUG F5: Does not recursively scrub strings, ID cards, phones, cards, emails, or api_tokens.
    return value
