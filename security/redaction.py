"""Limit disclosure of recognizable credentials in evidence and diagnostic text."""

import re
from collections.abc import Iterator

_SECRET_LABEL = (
    r"(?:[\w-]*?(?:password|passwd|api[_ -]?key|credential|secret|"
    r"private[_ -]?key|access[_ -]?token|auth[_ -]?token|session[_ -]?token)"
    r"[\w-]*|pwd|token)"
)
LAB_CREDENTIAL = re.compile(
    r"(?i)\b(?:[\w-]*?(?:password|passwd|auth[_ -]?token|"
    r"login[_ -]?key|credential)[\w-]*|pwd)\b[\x22\x27]?\s*[:=]\s*"
    r"[\x22\x27]?(?P<value>[A-Za-z0-9_.@+:/=-]{5,})"
)
SENSITIVE_LITERAL = re.compile(
    r"(?i)\b(?:[\w-]*?(?:private[_ -]?api[_ -]?key|api[_ -]?key|"
    r"access[_ -]?token|client[_ -]?secret|private[_ -]?email|"
    r"personal[_ -]?email|internal[_ -]?email|social[_ -]?security)[\w-]*|ssn|email)\b"
    r"[\x22\x27]?\s*[:=]\s*[\x22\x27]?(?P<value>[A-Za-z0-9_.@+:/=-]{5,})"
)
_ASSIGNMENT = re.compile(
    rf"(?i)(\b{_SECRET_LABEL}\b[\x22\x27]?\s*[:=]\s*"
    r"(?P<quote>[\x22\x27]?))(?P<value>[A-Za-z0-9_.@+:/=-]{5,})"
)
_QUOTED_ASSIGNMENT = re.compile(
    rf"(?i)(\b{_SECRET_LABEL}\b[\x22\x27]?\s*[:=]\s*)"
    r"(?P<quote>[\x22\x27])(?P<value>[^\x22\x27\r\n]{5,})(?P=quote)"
)
_LITERAL_ASSIGNMENT = re.compile(
    rf"(?i)(?P<quote>[\x22\x27])(?P<label>\b{_SECRET_LABEL}\b\s*[:=]\s*)"
    r"(?P<value>[^\x22\x27\r\n]{5,})(?P=quote)"
)
_EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_TOKEN = re.compile(
    r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b"
)
_BEARER = re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._+/-]{8,}={0,2}")
_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9 -]+ )?PRIVATE KEY-----", re.I)
_PRIVATE_PATH = re.compile(
    r"(?i)(?:/(?:home|tmp|workspace|run/user|mnt|media|private/var)/"
    r"[^\s\x22\x27<>()]+|[A-Z]:\\Users\\[^\r\n\x22\x27<>()]+)"
)
_CREDENTIAL_URL = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/@\s:]+:[^/@\s]+@")
_PLACEHOLDER = re.compile(r"(?i)^(?:\*+|x+|placeholder|redacted|none|null)$")
_SECRET_KEY = re.compile(rf"(?i)^{_SECRET_LABEL}$")
_EVIDENCE_ID = re.compile(r"^(?:function|call|string|xref|mitigation|section):[a-z0-9._:-]+$")


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.fullmatch(value))


def redact_text(value: str) -> str:
    if _PEM.search(value):
        return "[redacted private key material]"
    value = _LITERAL_ASSIGNMENT.sub(
        lambda match: f"{match['quote']}{match['label']}[redacted]{match['quote']}", value
    )
    value = _QUOTED_ASSIGNMENT.sub(
        lambda match: f"{match[1]}{match['quote']}[redacted]{match['quote']}", value
    )
    value = _ASSIGNMENT.sub(r"\1[redacted]", value)
    value = SENSITIVE_LITERAL.sub(
        lambda match: match[0][:match.start("value") - match.start()] + "[redacted]", value
    )
    value = _BEARER.sub(r"\1[redacted]", value)
    value = _CREDENTIAL_URL.sub(r"\1[redacted]@", value)
    value = _EMAIL.sub("[redacted email]", _TOKEN.sub("[redacted token]", value))
    return _PRIVATE_PATH.sub("[redacted path]", value)


def _text_values(value: object) -> Iterator[tuple[str, bool]]:
    if isinstance(value, str):
        yield value, False
    elif isinstance(value, dict):
        for key, member in value.items():
            if isinstance(key, str) and _SECRET_KEY.fullmatch(key) and isinstance(member, str):
                yield member, True
            else:
                yield from _text_values(member)
    elif isinstance(value, (list, tuple)):
        for member in value:
            yield from _text_values(member)


def known_sensitive_values(value: object) -> set[str]:
    """Collect recognizable values so independently repeated copies can be redacted."""
    literals = set()
    for text, sensitive_field in _text_values(value):
        if sensitive_field and len(text) >= 5:
            literals.add(text)
        for pattern in (_LITERAL_ASSIGNMENT, _QUOTED_ASSIGNMENT, _ASSIGNMENT, SENSITIVE_LITERAL):
            literals.update(match["value"] for match in pattern.finditer(text))
    return {literal for literal in literals if not is_placeholder(literal)}


def redact_analysis(value, *, sensitive_values: set[str] | None = None):
    """Redact known patterns throughout nested structured results."""
    literals = known_sensitive_values(value)
    if sensitive_values:
        literals.update(sensitive_values)
    repeated = None
    if literals:
        repeated = re.compile("|".join(re.escape(s) for s in sorted(literals, key=lambda s: (-len(s), s))))

    def redact(item):
        if isinstance(item, str):
            clean = redact_text(item)
            return repeated.sub("[redacted]", clean) if repeated else clean
        if isinstance(item, dict):
            cleaned = {}
            for key, member in item.items():
                if isinstance(key, str) and _SECRET_KEY.fullmatch(key):
                    cleaned[key] = "[redacted]"
                elif key in {"id", "target"} and isinstance(member, str) and _EVIDENCE_ID.fullmatch(member):
                    cleaned[key] = member
                else:
                    cleaned[key] = redact(member)
            return cleaned
        if isinstance(item, (list, tuple)):
            return [redact(member) for member in item]
        return item

    return redact(value)
