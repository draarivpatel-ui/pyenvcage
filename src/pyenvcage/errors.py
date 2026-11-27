"""Stable typed error surface for pyenvcage."""

from __future__ import annotations

import unicodedata
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Optional, Tuple

ERR_ENVCAGE_INVALID_INPUT = "ERR_ENVCAGE_INVALID_INPUT"
ERR_ENVCAGE_SCHEMA = "ERR_ENVCAGE_SCHEMA"
ERR_ENVCAGE_VALIDATION = "ERR_ENVCAGE_VALIDATION"
ERR_ENVCAGE_MISSING = "ERR_ENVCAGE_MISSING"
ERR_ENVCAGE_TYPE = "ERR_ENVCAGE_TYPE"
ERR_ENVCAGE_LENGTH = "ERR_ENVCAGE_LENGTH"
ERR_ENVCAGE_PATTERN = "ERR_ENVCAGE_PATTERN"
ERR_ENVCAGE_RANGE = "ERR_ENVCAGE_RANGE"
ERR_ENVCAGE_URL = "ERR_ENVCAGE_URL"
ERR_ENVCAGE_JSON = "ERR_ENVCAGE_JSON"
ERR_ENVCAGE_CSV = "ERR_ENVCAGE_CSV"
ERR_ENVCAGE_DURATION = "ERR_ENVCAGE_DURATION"
ERR_ENVCAGE_SECRET = "ERR_ENVCAGE_SECRET"
ERR_ENVCAGE_NULL_BYTE = "ERR_ENVCAGE_NULL_BYTE"
ERR_ENVCAGE_CONTROL_CHARACTER = "ERR_ENVCAGE_CONTROL_CHARACTER"
ERR_ENVCAGE_LIMIT_EXCEEDED = "ERR_ENVCAGE_LIMIT_EXCEEDED"
ERR_ENVCAGE_PROTOTYPE_KEY = "ERR_ENVCAGE_PROTOTYPE_KEY"
ERR_ENVCAGE_DOTENV_SYNTAX = "ERR_ENVCAGE_DOTENV_SYNTAX"
ERR_ENVCAGE_DUPLICATE_KEY = "ERR_ENVCAGE_DUPLICATE_KEY"
ERR_ENVCAGE_FILE = "ERR_ENVCAGE_FILE"
ERR_ENVCAGE_UNKNOWN_KEY = "ERR_ENVCAGE_UNKNOWN_KEY"

ERROR_CODES: Tuple[str, ...] = (
    ERR_ENVCAGE_INVALID_INPUT,
    ERR_ENVCAGE_SCHEMA,
    ERR_ENVCAGE_VALIDATION,
    ERR_ENVCAGE_MISSING,
    ERR_ENVCAGE_TYPE,
    ERR_ENVCAGE_LENGTH,
    ERR_ENVCAGE_PATTERN,
    ERR_ENVCAGE_RANGE,
    ERR_ENVCAGE_URL,
    ERR_ENVCAGE_JSON,
    ERR_ENVCAGE_CSV,
    ERR_ENVCAGE_DURATION,
    ERR_ENVCAGE_SECRET,
    ERR_ENVCAGE_NULL_BYTE,
    ERR_ENVCAGE_CONTROL_CHARACTER,
    ERR_ENVCAGE_LIMIT_EXCEEDED,
    ERR_ENVCAGE_PROTOTYPE_KEY,
    ERR_ENVCAGE_DOTENV_SYNTAX,
    ERR_ENVCAGE_DUPLICATE_KEY,
    ERR_ENVCAGE_FILE,
    ERR_ENVCAGE_UNKNOWN_KEY,
)


def _clean_text(value: Any, fallback: str, limit: int = 500) -> str:
    if not isinstance(value, str):
        return fallback
    output = []
    for char in value[:limit]:
        code = ord(char)
        if code < 0x20 or 0x7F <= code <= 0x9F or unicodedata.category(char) in ("Cf", "Cs"):
            output.append(" ")
        else:
            output.append(char)
    cleaned = "".join(output).strip()
    return cleaned if cleaned else fallback


def _clean_key(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    return _clean_text(value, "", 256) or None


def clean_issue(issue: Any) -> Mapping[str, Any]:
    """Return one immutable, structurally valid issue object.

    Malformed caller supplied entries are normalized instead of raising a
    secondary error while the primary validation error is being built.
    """
    source = issue if isinstance(issue, Mapping) else {}
    clean = {
        "key": _clean_key(source.get("key")),
        "code": _clean_text(source.get("code"), ERR_ENVCAGE_VALIDATION, 128),
        "reason": _clean_text(source.get("reason"), "validation failed", 500),
    }
    line = source.get("line")
    if isinstance(line, int) and not isinstance(line, bool):
        clean["line"] = line
    return MappingProxyType(clean)


class EnvCageError(Exception):
    """Raised for every expected pyenvcage failure.

    Attributes:
        code: stable machine readable error code.
        reason: short human readable reason.
        issues: immutable tuple of immutable issue mappings.
        line: optional dotenv line number.
        key: optional environment or dotenv key name.
    """

    __slots__ = ("code", "reason", "issues", "line", "key")

    def __init__(
        self,
        code: str,
        reason: str,
        details: Optional[Mapping[str, Any]] = None,
        *,
        issues: Optional[Iterable[Any]] = None,
        line: Optional[int] = None,
        key: Optional[str] = None,
    ) -> None:
        detail_map = details if isinstance(details, Mapping) else {}
        detail_issues = detail_map.get("issues") if issues is None else issues
        if not isinstance(detail_issues, (list, tuple)):
            detail_issues = []
        clean_issues = tuple(clean_issue(issue) for issue in detail_issues)

        detail_line = detail_map.get("line") if line is None else line
        if not isinstance(detail_line, int) or isinstance(detail_line, bool):
            detail_line = None
        detail_key = detail_map.get("key") if key is None else key

        self.code = _clean_text(code, ERR_ENVCAGE_VALIDATION, 128)
        self.reason = _clean_text(reason, "validation failed", 1000)
        self.issues = clean_issues
        self.line = detail_line
        self.key = _clean_key(detail_key)
        super().__init__("{}: {}".format(self.code, self.reason))

    def __str__(self) -> str:
        return "{}: {}".format(self.code, self.reason)

    def to_dict(self) -> Mapping[str, Any]:
        return MappingProxyType(
            {
                "name": self.__class__.__name__,
                "code": self.code,
                "reason": self.reason,
                "message": str(self),
                "issues": tuple(dict(issue) for issue in self.issues),
            }
        )


class ValidationFailure(Exception):
    """Internal single field failure, converted to an issue by define_env."""

    __slots__ = ("code", "reason")

    def __init__(self, code: str, reason: str) -> None:
        self.code = code
        self.reason = reason
        super().__init__(reason)


def invalid(code: str, reason: str) -> None:
    raise ValidationFailure(code, reason)


def fail(
    code: str,
    reason: str,
    *,
    issues: Optional[Iterable[Any]] = None,
    line: Optional[int] = None,
    key: Optional[str] = None,
) -> None:
    raise EnvCageError(code, reason, issues=issues, line=line, key=key)


__all__ = [
    "ERROR_CODES",
    "ERR_ENVCAGE_CONTROL_CHARACTER",
    "ERR_ENVCAGE_CSV",
    "ERR_ENVCAGE_DOTENV_SYNTAX",
    "ERR_ENVCAGE_DURATION",
    "ERR_ENVCAGE_DUPLICATE_KEY",
    "ERR_ENVCAGE_FILE",
    "ERR_ENVCAGE_INVALID_INPUT",
    "ERR_ENVCAGE_JSON",
    "ERR_ENVCAGE_LENGTH",
    "ERR_ENVCAGE_LIMIT_EXCEEDED",
    "ERR_ENVCAGE_MISSING",
    "ERR_ENVCAGE_NULL_BYTE",
    "ERR_ENVCAGE_PATTERN",
    "ERR_ENVCAGE_PROTOTYPE_KEY",
    "ERR_ENVCAGE_RANGE",
    "ERR_ENVCAGE_SCHEMA",
    "ERR_ENVCAGE_SECRET",
    "ERR_ENVCAGE_TYPE",
    "ERR_ENVCAGE_UNKNOWN_KEY",
    "ERR_ENVCAGE_URL",
    "ERR_ENVCAGE_VALIDATION",
    "EnvCageError",
    "ValidationFailure",
    "clean_issue",
    "fail",
    "invalid",
]
