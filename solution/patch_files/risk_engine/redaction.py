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
_MAX_DEPTH = 48


def _reject_constant(value):
    raise ValueError("Non-finite JSON constant")


def decode_json(text):
    value = json.loads(text, parse_constant=_reject_constant)
    # Also reject overflow (1e999) and escaped unpaired surrogates.
    json.dumps(value, allow_nan=False, ensure_ascii=False).encode()
    return value


def key_mask(key):
    key = key.strip()
    for _ in range(_MAX_DEPTH):
        if not key.startswith('"'):
            break
        try:
            key = decode_json(key).strip()
        except (ValueError, RecursionError):
            return None
    if key.startswith('"'):
        return "[REDACTED]"
    if key.startswith(("{", "[")):
        return None
    if key.lower() in _KEYS:
        return _KEYS[key.lower()]
    # Split camelCase and acronym boundaries before folding case.
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", key)
    tokens = re.findall(r"[a-z0-9]+", name.lower())
    if not tokens:
        return None
    return _KEYS.get("_".join(tokens[-2:])) or _KEYS.get(tokens[-1])


def redact_text(text):
    return _PATTERN.sub(lambda m: f"[REDACTED_{m.lastgroup}]", text)


def redact_value(value, depth=0):
    if depth > _MAX_DEPTH:
        return "[REDACTED]"
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            safe_key = redact_value(str(key), depth + 1)
            if key == "payload_json":
                try:
                    payload = decode_json(item) if isinstance(item, str) else None
                    if not isinstance(payload, dict):
                        raise ValueError("Expected JSON object")
                    result[safe_key] = json.dumps(
                        redact_value(payload, depth + 1), separators=(",", ":")
                    )
                except (ValueError, RecursionError):
                    result[safe_key] = "[REDACTED]"
            else:
                result[safe_key] = key_mask(str(key)) or redact_value(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [redact_value(v, depth + 1) for v in value]
    if isinstance(value, str):
        s = value.strip()
        if s.startswith(("{", "[", '"')) and not s.startswith("[REDACTED"):
            try:
                return json.dumps(
                    redact_value(decode_json(s), depth + 1),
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
