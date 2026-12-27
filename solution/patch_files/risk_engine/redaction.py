"""Redact structured values before serializing; never sample broken documents."""

import json
import re

_KEYS = {
    name: f"[REDACTED_{kind}]"
    for kind, names in {
        "ID": "id_card ssn",
        "PHONE": "phone mobile",
        "CARD": "card_no bank_card",
        "TOKEN": "api_token token secret password",
        "EMAIL": "email",
    }.items()
    for name in names.split()
}
# A single leftmost match consumes whole emails/tokens before their embedded digits.
_PATTERN = re.compile(
    r"(?P<EMAIL>[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"
    r"|(?P<TOKEN>(?:rk_|sk-)[A-Za-z0-9_-]{8,})"
    r"|(?P<ID>(?<!\d)\d{17}[\dXx](?!\d))"
    r"|(?P<CARD>(?<!\d)\d{13,19}(?!\d))"
    r"|(?P<PHONE>(?<!\d)1[3-9]\d{9}(?!\d))"
)
_CSV_DANGER_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def redact_text(text):
    return _PATTERN.sub(lambda m: f"[REDACTED_{m.lastgroup}]", text)


def redact_value(value, depth=0):
    if depth > 48:
        return "[REDACTED]"
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            name = str(key).strip().lower()
            mask = _KEYS.get(name) or next(
                (
                    v
                    for k, v in _KEYS.items()
                    if k in name and k not in ("mobile", "token")
                ),
                None,
            )
            result[redact_text(str(key))] = mask or redact_value(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [redact_value(v, depth + 1) for v in value]
    if isinstance(value, str):
        s = value.strip()
        if s.startswith(("{", "[", '"')) and not s.startswith("[REDACTED"):
            try:
                return json.dumps(
                    redact_value(json.loads(s), depth + 1),
                    ensure_ascii=True,
                    separators=(",", ":"),
                )
            except (ValueError, RecursionError):
                return "[REDACTED]" if s.startswith(("{", "[")) else redact_text(value)
        return redact_text(value)
    if type(value) in (int, float):
        raw = (
            str(int(value))
            if isinstance(value, float) and value.is_integer()
            else str(value)
        )
        safe = redact_text(raw)
        if raw != safe:
            return safe
    return value


def sanitize_csv_cell(value):
    s = "" if value is None else str(value)
    if s.startswith(_CSV_DANGER_PREFIXES):
        return "'" + s
    return s
