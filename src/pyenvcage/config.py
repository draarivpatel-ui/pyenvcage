"""Environment schema validation and immutable configuration objects."""

from __future__ import annotations

import os
import re
import unicodedata
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Dict, Iterable, Iterator, Optional, Tuple

from .errors import (
    ERR_ENVCAGE_CONTROL_CHARACTER,
    ERR_ENVCAGE_INVALID_INPUT,
    ERR_ENVCAGE_LIMIT_EXCEEDED,
    ERR_ENVCAGE_MISSING,
    ERR_ENVCAGE_NULL_BYTE,
    ERR_ENVCAGE_PROTOTYPE_KEY,
    ERR_ENVCAGE_SCHEMA,
    ERR_ENVCAGE_TYPE,
    ERR_ENVCAGE_UNKNOWN_KEY,
    ERR_ENVCAGE_VALIDATION,
    EnvCageError,
    ValidationFailure,
    fail,
    invalid,
)
from .secrets import REDACTED, SecretStr, is_secret_value, secret_value_of
from .validators import is_validator

ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
RESERVED_KEYS = frozenset(("__proto__", "constructor", "prototype"))
MAX_SCHEMA_KEY_LENGTH = 256
DEFAULT_MAX_VALUE_LENGTH = 8192


def _is_c0_or_c1_control(char: str) -> bool:
    code = ord(char)
    return 0x00 <= code <= 0x08 or code in (0x0B, 0x0C) or 0x0E <= code <= 0x1F or 0x7F <= code <= 0x9F


def _is_line_or_tab_control(char: str) -> bool:
    return char in ("\t", "\r", "\n", "\u2028", "\u2029")


def contains_forbidden_control(text: str) -> bool:
    for char in text:
        if _is_c0_or_c1_control(char) or unicodedata.category(char) in ("Cf", "Cs"):
            return True
    return False


def validate_raw_transport(raw: Any, validator: Any, max_value_length: int) -> str:
    if not isinstance(raw, str):
        invalid(ERR_ENVCAGE_TYPE, "environment value must be a string")
    if len(raw) > max_value_length:
        invalid(ERR_ENVCAGE_LIMIT_EXCEEDED, "environment value exceeds max_value_length")
    if "\x00" in raw:
        invalid(ERR_ENVCAGE_NULL_BYTE, "environment value contains a null byte")
    if contains_forbidden_control(raw):
        invalid(ERR_ENVCAGE_CONTROL_CHARACTER, "environment value contains a forbidden control character")
    if not validator.multiline and any(_is_line_or_tab_control(char) for char in raw):
        invalid(ERR_ENVCAGE_CONTROL_CHARACTER, "environment value contains line or tab control characters")
    return raw


def deep_freeze(value: Any) -> Any:
    """Return an immutable deep copy of JSON shaped and container values."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: deep_freeze(child) for key, child in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(deep_freeze(child) for child in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(deep_freeze(child) for child in value)
    if isinstance(value, bytearray):
        return bytes(value)
    return value


def _repr_string(value: str, secrets: Tuple[SecretStr, ...]) -> str:
    output = value
    raw_secrets = []
    for secret in secrets:
        raw = secret_value_of(secret)
        if raw:
            raw_secrets.append(raw)
    for raw in sorted(set(raw_secrets), key=len, reverse=True):
        output = output.replace(raw, REDACTED)
    return repr(output)


def _repr_value(value: Any, secrets: Tuple[SecretStr, ...]) -> str:
    if isinstance(value, str):
        return _repr_string(value, secrets)
    if is_secret_value(value):
        return REDACTED
    if isinstance(value, Mapping):
        body = ", ".join(
            "{}: {}".format(_repr_value(key, secrets), _repr_value(child, secrets))
            for key, child in value.items()
        )
        return "{" + body + "}"
    if isinstance(value, (list, tuple)):
        body = ", ".join(_repr_value(child, secrets) for child in value)
        if isinstance(value, tuple) and len(value) == 1:
            body += ","
        return "(" + body + ")" if isinstance(value, tuple) else "[" + body + "]"
    return repr(value)


class EnvConfig(Mapping):
    """Immutable mapping returned by :func:`define_env`."""

    __slots__ = ("_data", "_secret_values", "__weakref__")

    def __init__(self, values: Mapping[str, Any], secret_values: Iterable[SecretStr]) -> None:
        frozen = {key: deep_freeze(value) for key, value in values.items()}
        object.__setattr__(self, "_data", MappingProxyType(frozen))
        unique_secrets = []
        seen_ids = set()
        for secret in secret_values:
            if is_secret_value(secret) and id(secret) not in seen_ids:
                seen_ids.add(id(secret))
                unique_secrets.append(secret)
        object.__setattr__(self, "_secret_values", tuple(unique_secrets))

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("EnvConfig is immutable")

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __repr__(self) -> str:
        secrets = self._secret_values
        body = ", ".join(
            "{}: {}".format(repr(key), _repr_value(self._data[key], secrets)) for key in self._data
        )
        return "EnvConfig({" + body + "})"

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, Mapping):
            return dict(self.items()) == dict(other.items())
        return NotImplemented

    def registered_secrets(self) -> Tuple[SecretStr, ...]:
        """Return secret wrappers registered for redaction, not raw strings."""
        return self._secret_values


def _assert_schema_key(key: Any) -> str:
    if not isinstance(key, str) or not key or len(key) > MAX_SCHEMA_KEY_LENGTH or ENV_KEY_RE.match(key) is None:
        fail(ERR_ENVCAGE_SCHEMA, "schema keys must be valid environment variable names")
    if key in RESERVED_KEYS:
        fail(ERR_ENVCAGE_PROTOTYPE_KEY, "schema key is a reserved prototype key", key=key)
    return key


def _parse_default_value(validator: Any, max_value_length: int) -> Any:
    value = validator.default_value
    if isinstance(value, str):
        validate_raw_transport(value, validator, max_value_length)
        return validator.parse(value)
    return validator.parse_output(value)


def _issue_from_failure(key: str, failure: ValidationFailure) -> Dict[str, Any]:
    return {
        "key": key,
        "code": failure.code or ERR_ENVCAGE_VALIDATION,
        "reason": failure.reason or "validation failed",
    }


def _validation_message(issues: Iterable[Mapping[str, Any]]) -> str:
    materialized = list(issues)
    shown = [
        "{}: {}".format(issue.get("key"), issue.get("reason", "validation failed"))
        for issue in materialized[:20]
    ]
    remainder = len(materialized) - len(shown)
    suffix = "; and {} more".format(remainder) if remainder > 0 else ""
    return "environment validation failed with {} issue(s): {}{}".format(
        len(materialized), "; ".join(shown), suffix
    )


def _validate_define_inputs(schema: Any, source: Any, strict: Any, max_value_length: Any) -> Tuple[int, bool]:
    if not isinstance(schema, Mapping):
        fail(ERR_ENVCAGE_SCHEMA, "schema must be a mapping")
    for key in schema.keys():
        if key in RESERVED_KEYS:
            fail(ERR_ENVCAGE_PROTOTYPE_KEY, "schema key is a reserved prototype key", key=key if isinstance(key, str) else None)
    if source is None:
        return _validate_define_inputs(schema, os.environ, strict, max_value_length)
    if not isinstance(source, Mapping):
        fail(ERR_ENVCAGE_INVALID_INPUT, "source must be a mapping such as os.environ")
    if not isinstance(strict, bool):
        fail(ERR_ENVCAGE_INVALID_INPUT, "strict must be a boolean")
    if isinstance(max_value_length, bool) or not isinstance(max_value_length, int) or max_value_length < 1:
        fail(ERR_ENVCAGE_INVALID_INPUT, "max_value_length must be a positive integer")
    return max_value_length, strict


def define_env(
    schema: Mapping[str, Any],
    source: Optional[Mapping[str, Any]] = None,
    *,
    strict: bool = False,
    max_value_length: int = DEFAULT_MAX_VALUE_LENGTH,
) -> EnvConfig:
    """Validate environment variables and return an immutable mapping.

    Every field failure is aggregated into one :class:`EnvCageError`. Reasons
    are fixed policy text and never include the rejected raw value.
    """
    actual_source = os.environ if source is None else source
    max_value_length, strict = _validate_define_inputs(schema, actual_source, strict, max_value_length)

    values: Dict[str, Any] = {}
    issues = []
    secrets = []

    schema_keys = []
    for key in schema.keys():
        clean_key = _assert_schema_key(key)
        validator = schema[key]
        if not is_validator(validator):
            fail(ERR_ENVCAGE_SCHEMA, "schema values must be pyenvcage validators")
        schema_keys.append((clean_key, validator))

    if strict:
        schema_names = {key for key, _validator in schema_keys}
        string_extras = sorted(
            key for key in actual_source.keys() if isinstance(key, str) and key not in schema_names
        )
        for key in string_extras:
            issues.append({"key": key, "code": ERR_ENVCAGE_UNKNOWN_KEY, "reason": "environment variable is not declared in the schema"})
        if any(not isinstance(key, str) for key in actual_source.keys()):
            fail(ERR_ENVCAGE_INVALID_INPUT, "source keys must be strings")

    for key, validator in schema_keys:
        try:
            present = key in actual_source
            raw = actual_source[key] if present else None
        except Exception:
            issues.append({"key": key, "code": ERR_ENVCAGE_TYPE, "reason": "environment value could not be read"})
            continue

        if not present:
            if validator.has_default:
                try:
                    parsed_default = _parse_default_value(validator, max_value_length)
                    values[key] = parsed_default
                    if validator.secret and is_secret_value(parsed_default):
                        secrets.append(parsed_default)
                except ValidationFailure as exc:
                    issues.append(
                        {
                            "key": key,
                            "code": exc.code,
                            "reason": "invalid default: " + (exc.reason or "validation failed"),
                        }
                    )
            elif validator.required:
                issues.append({"key": key, "code": ERR_ENVCAGE_MISSING, "reason": "required environment variable is missing"})
            continue

        try:
            validate_raw_transport(raw, validator, max_value_length)
            parsed = validator.parse(raw)
            values[key] = parsed
            if validator.secret and is_secret_value(parsed):
                secrets.append(parsed)
        except ValidationFailure as exc:
            issues.append(_issue_from_failure(key, exc))

    if issues:
        raise EnvCageError(
            ERR_ENVCAGE_VALIDATION,
            _validation_message(issues),
            issues=issues,
        )
    return EnvConfig(values, secrets)


__all__ = [
    "DEFAULT_MAX_VALUE_LENGTH",
    "ENV_KEY_RE",
    "RESERVED_KEYS",
    "EnvConfig",
    "deep_freeze",
    "define_env",
]
