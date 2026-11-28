"""Strict schema validators for environment values."""

from __future__ import annotations

import json
import math
import re
import unicodedata
from collections.abc import Iterable as IterableABC
from typing import Any, Callable, FrozenSet, Iterable, Optional, Pattern, Sequence, Tuple
from urllib.parse import urlsplit

from .errors import (
    ERR_ENVCAGE_CSV,
    ERR_ENVCAGE_DURATION,
    ERR_ENVCAGE_JSON,
    ERR_ENVCAGE_LENGTH,
    ERR_ENVCAGE_PATTERN,
    ERR_ENVCAGE_RANGE,
    ERR_ENVCAGE_SCHEMA,
    ERR_ENVCAGE_SECRET,
    ERR_ENVCAGE_TYPE,
    ERR_ENVCAGE_URL,
    fail,
    invalid,
)
from .secrets import SecretStr, is_secret_value, secret_value_of

_INT64_MIN = -(2 ** 63)
_INT64_MAX = 2 ** 63 - 1
_SAFE_MS_MAX = 2 ** 63 - 1
_RESERVED_JSON_KEYS = frozenset(("__proto__", "constructor", "prototype"))

ParseFunc = Callable[[str], Any]
ParseOutputFunc = Callable[[Any], Any]


class Validator:
    """Immutable validator produced by the ``t`` factory object."""

    __slots__ = (
        "kind",
        "required",
        "secret",
        "multiline",
        "_parse",
        "_parse_output",
        "_has_default",
        "_default_value",
    )

    def __init__(
        self,
        kind: str,
        parse: ParseFunc,
        *,
        secret: bool = False,
        multiline: bool = False,
        parse_output: Optional[ParseOutputFunc] = None,
        required: bool = True,
        has_default: bool = False,
        default_value: Any = None,
    ) -> None:
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "required", required)
        object.__setattr__(self, "secret", secret)
        object.__setattr__(self, "multiline", multiline)
        object.__setattr__(self, "_parse", parse)
        object.__setattr__(self, "_parse_output", parse_output)
        object.__setattr__(self, "_has_default", has_default)
        object.__setattr__(self, "_default_value", default_value)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("validators are immutable")

    def __repr__(self) -> str:
        return "<pyenvcage.validator kind={!r}>".format(self.kind)

    def _clone(self, **changes: Any) -> "Validator":
        values = {
            "kind": self.kind,
            "parse": self._parse,
            "secret": self.secret,
            "multiline": self.multiline,
            "parse_output": self._parse_output,
            "required": self.required,
            "has_default": self._has_default,
            "default_value": self._default_value,
        }
        values.update(changes)
        return Validator(
            values["kind"],
            values["parse"],
            secret=values["secret"],
            multiline=values["multiline"],
            parse_output=values["parse_output"],
            required=values["required"],
            has_default=values["has_default"],
            default_value=values["default_value"],
        )

    def optional(self) -> "Validator":
        """Return a copy that does not require the variable to be present."""
        return self._clone(required=False)

    def default(self, value: Any) -> "Validator":
        """Return a copy using ``value`` when the variable is absent."""
        return self._clone(has_default=True, default_value=value)

    def parse(self, raw: str) -> Any:
        return self._parse(raw)

    def parse_output(self, value: Any) -> Any:
        if self._parse_output is None:
            invalid(ERR_ENVCAGE_TYPE, "default value must be a string for this validator")
        return self._parse_output(value)

    @property
    def has_default(self) -> bool:
        return self._has_default

    @property
    def default_value(self) -> Any:
        return self._default_value


def is_validator(value: Any) -> bool:
    return isinstance(value, Validator)


def schema_fail(reason: str) -> None:
    fail(ERR_ENVCAGE_SCHEMA, reason)


def _bool_option(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        schema_fail(name + " must be a boolean")
    return value


def _int_option(name: str, value: Any, minimum: int, maximum: Optional[int] = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        schema_fail(name + " must be an integer in range")
    if maximum is not None and value > maximum:
        schema_fail(name + " must be an integer in range")
    return value


def _finite_float_option(name: str, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        schema_fail(name + " must be a finite number")
    return float(value)


def _compile_pattern(pattern: Any) -> Optional[Pattern[str]]:
    if pattern is None:
        return None
    if isinstance(pattern, str):
        try:
            return re.compile(pattern)
        except re.error:
            schema_fail("pattern must be a valid regular expression")
    if isinstance(pattern, re.Pattern):
        return pattern
    schema_fail("pattern must be a string or compiled regular expression")
    return None


def _make_string(
    *,
    min_length: int = 0,
    max_length: Optional[int] = None,
    allow_empty: bool = True,
    trim: bool = False,
    multiline: bool = False,
    pattern: Any = None,
) -> Validator:
    min_length = _int_option("min_length", min_length, 0)
    if max_length is not None:
        max_length = _int_option("max_length", max_length, 0)
        if min_length > max_length:
            schema_fail("min_length must not exceed max_length")
    allow_empty = _bool_option("allow_empty", allow_empty)
    trim = _bool_option("trim", trim)
    multiline = _bool_option("multiline", multiline)
    compiled_pattern = _compile_pattern(pattern)

    def check(value: str) -> str:
        if not allow_empty and len(value) == 0:
            invalid(ERR_ENVCAGE_LENGTH, "string value must not be empty")
        if len(value) < min_length:
            invalid(ERR_ENVCAGE_LENGTH, "string value is shorter than min_length")
        if max_length is not None and len(value) > max_length:
            invalid(ERR_ENVCAGE_LENGTH, "string value is longer than max_length")
        if compiled_pattern is not None and compiled_pattern.search(value) is None:
            invalid(ERR_ENVCAGE_PATTERN, "string value does not match the required pattern")
        return value

    def parse(raw: str) -> str:
        return check(raw.strip() if trim else raw)

    def parse_output(value: Any) -> str:
        if not isinstance(value, str):
            invalid(ERR_ENVCAGE_TYPE, "default value must be a string")
        return parse(value)

    return Validator(
        "str",
        parse,
        multiline=multiline,
        parse_output=parse_output,
    )


def _make_secret(*, min_length: int = 16, max_length: Optional[int] = None) -> Validator:
    min_length = _int_option("min_length", min_length, 1)
    if max_length is not None:
        max_length = _int_option("max_length", max_length, 1)
        if min_length > max_length:
            schema_fail("min_length must not exceed max_length")
    placeholders = frozenset(
        (
            "changeme",
            "changeit",
            "secret",
            "password",
            "todo",
            "example",
            "sample",
            "yourkeyhere",
            "yourtokenhere",
            "yoursecret",
            "replace",
            "replaceme",
            "placeholder",
            "redacted",
            "[redacted]",
            "none",
            "null",
        )
    )
    separator_re = re.compile(r"[\s_-]+")

    def parse(raw: str) -> SecretStr:
        if raw != raw.strip():
            invalid(ERR_ENVCAGE_SECRET, "secret value has leading or trailing whitespace")
        if len(raw) < min_length:
            invalid(ERR_ENVCAGE_SECRET, "secret value is shorter than min_length")
        if max_length is not None and len(raw) > max_length:
            invalid(ERR_ENVCAGE_SECRET, "secret value is longer than max_length")
        canonical = separator_re.sub("", raw.lower())
        if canonical in placeholders:
            invalid(ERR_ENVCAGE_SECRET, "secret value is an obvious placeholder")
        if len(raw) > 1 and all(char == raw[0] for char in raw):
            invalid(ERR_ENVCAGE_SECRET, "secret value is a repeated single character")
        return SecretStr(raw)

    def parse_output(value: Any) -> SecretStr:
        raw = secret_value_of(value) if is_secret_value(value) else value
        if not isinstance(raw, str):
            invalid(ERR_ENVCAGE_TYPE, "default value must be a string")
        return parse(raw)

    return Validator("secret", parse, secret=True, multiline=False, parse_output=parse_output)


def _make_boolean() -> Validator:
    truthy = frozenset(("true", "1", "yes"))
    falsy = frozenset(("false", "0", "no"))

    def parse(raw: str) -> bool:
        normalized = raw.lower()
        if normalized in truthy:
            return True
        if normalized in falsy:
            return False
        invalid(ERR_ENVCAGE_TYPE, "boolean value must be true, false, 1, 0, yes or no")

    def parse_output(value: Any) -> bool:
        if not isinstance(value, bool):
            invalid(ERR_ENVCAGE_TYPE, "default value must be a boolean")
        return value

    return Validator("bool", parse, parse_output=parse_output)


def _make_integer(*, min: int = _INT64_MIN, max: int = _INT64_MAX) -> Validator:
    if isinstance(min, bool) or isinstance(max, bool) or not isinstance(min, int) or not isinstance(max, int):
        schema_fail("min and max must be integers")
    if min > max:
        schema_fail("min must not exceed max")
    integer_re = re.compile(r"\A-?[0-9]+\Z")

    def check_number(value: int) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            invalid(ERR_ENVCAGE_TYPE, "integer value must be an integer")
        if value < min:
            invalid(ERR_ENVCAGE_RANGE, "integer value is below min")
        if value > max:
            invalid(ERR_ENVCAGE_RANGE, "integer value is above max")
        return value

    def parse(raw: str) -> int:
        if integer_re.fullmatch(raw) is None:
            invalid(ERR_ENVCAGE_TYPE, "integer value must contain only ASCII decimal digits and an optional leading minus sign")
        try:
            value = int(raw, 10)
        except ValueError:
            invalid(ERR_ENVCAGE_TYPE, "integer value is not a valid decimal integer")
        return check_number(value)

    def parse_output(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            invalid(ERR_ENVCAGE_TYPE, "default value must be an integer")
        return check_number(value)

    return Validator("int", parse, parse_output=parse_output)


def _make_float(*, min: Optional[float] = None, max: Optional[float] = None) -> Validator:
    minimum = None if min is None else _finite_float_option("min", min)
    maximum = None if max is None else _finite_float_option("max", max)
    if minimum is not None and maximum is not None and minimum > maximum:
        schema_fail("min must not exceed max")
    number_re = re.compile(r"\A[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)\Z")

    def check_number(value: float) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
            invalid(ERR_ENVCAGE_RANGE, "float value must be finite")
        output = float(value)
        if minimum is not None and output < minimum:
            invalid(ERR_ENVCAGE_RANGE, "float value is below min")
        if maximum is not None and output > maximum:
            invalid(ERR_ENVCAGE_RANGE, "float value is above max")
        return output

    def parse(raw: str) -> float:
        if number_re.fullmatch(raw) is None:
            invalid(ERR_ENVCAGE_TYPE, "float value must be a decimal number without exponent notation")
        return check_number(float(raw))

    def parse_output(value: Any) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            invalid(ERR_ENVCAGE_TYPE, "default value must be a finite number")
        return check_number(value)

    return Validator("float", parse, parse_output=parse_output)


def _make_port() -> Validator:
    port_re = re.compile(r"\A[0-9]+\Z")

    def parse(raw: str) -> int:
        if port_re.fullmatch(raw) is None:
            invalid(ERR_ENVCAGE_TYPE, "port value must contain only ASCII decimal digits")
        if len(raw) > 1 and raw.startswith("0"):
            invalid(ERR_ENVCAGE_TYPE, "port value must not contain leading zeros")
        significant = raw.lstrip("0") or "0"
        if len(significant) > 5:
            invalid(ERR_ENVCAGE_RANGE, "port value must be in the range 1 through 65535")
        value = int(significant, 10)
        if value < 1 or value > 65535:
            invalid(ERR_ENVCAGE_RANGE, "port value must be in the range 1 through 65535")
        return value

    def parse_output(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 65535:
            invalid(ERR_ENVCAGE_RANGE, "default port must be in the range 1 through 65535")
        return value

    return Validator("port", parse, parse_output=parse_output)


def _normalize_scheme(value: Any) -> str:
    if not isinstance(value, str) or not value:
        schema_fail("allowed_schemes entries must be non-empty strings")
    scheme = value[:-1] if value.endswith(":") else value
    scheme = scheme.lower()
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*$", scheme) is None:
        schema_fail("allowed_schemes entries must be valid URL schemes")
    return scheme


def _normalize_allowed_hosts(values: Any) -> Tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, (str, bytes)) or not isinstance(values, IterableABC):
        schema_fail("allowed_hosts must be an iterable of host names")
    output = []
    seen = set()
    for entry in values:
        if not isinstance(entry, str) or not entry or any(char.isspace() for char in entry):
            schema_fail("allowed_hosts entries must be non-empty host names")
        if any(char in entry for char in "/?#@"):
            schema_fail("allowed_hosts entries must not contain URL delimiters")
        if "*" in entry and not entry.startswith("*."):
            schema_fail("wildcards must use the form *.example.com")
        normalized = entry.lower().rstrip(".")
        suffix = normalized[2:] if normalized.startswith("*.") else normalized
        if not suffix or suffix.startswith(".") or ".." in suffix:
            schema_fail("allowed_hosts entries must be valid host names")
        if normalized not in seen:
            seen.add(normalized)
            output.append(normalized)
    return tuple(output)


def _host_allowed(host: str, allowed_hosts: Tuple[str, ...]) -> bool:
    for entry in allowed_hosts:
        if entry.startswith("*."):
            suffix = entry[2:]
            if host.endswith("." + suffix):
                return True
        elif host == entry:
            return True
    return False


def _has_forbidden_url_character(text: str) -> bool:
    for char in text:
        code = ord(char)
        if code <= 0x1F or 0x7F <= code <= 0x9F or unicodedata.category(char) in ("Cf", "Cs"):
            return True
    return False


def _has_valid_percent_encoding(text: str) -> bool:
    index = text.find("%")
    while index != -1:
        if index + 2 >= len(text):
            return False
        pair = text[index + 1 : index + 3]
        if any(char not in "0123456789abcdefABCDEF" for char in pair):
            return False
        index = text.find("%", index + 3)
    return True


def _make_url(
    *,
    allowed_schemes: Optional[Iterable[str]] = None,
    require_https: bool = False,
    disallow_credentials: bool = False,
    allowed_hosts: Optional[Iterable[str]] = None,
) -> Validator:
    require_https = _bool_option("require_https", require_https)
    disallow_credentials = _bool_option("disallow_credentials", disallow_credentials)
    if allowed_schemes is None:
        schemes = ("https", "http")
    else:
        if isinstance(allowed_schemes, (str, bytes)):
            schema_fail("allowed_schemes must be a non-empty iterable")
        normalized = []
        try:
            entries = list(allowed_schemes)
        except TypeError:
            schema_fail("allowed_schemes must be a non-empty iterable")
        if not entries:
            schema_fail("allowed_schemes must be a non-empty iterable")
        for entry in entries:
            scheme = _normalize_scheme(entry)
            if scheme not in normalized:
                normalized.append(scheme)
        schemes = tuple(normalized)
    if require_https and "https" not in schemes:
        schema_fail("require_https requires https to be an allowed scheme")
    hosts = _normalize_allowed_hosts(allowed_hosts)

    def parse(raw: str) -> str:
        if raw != raw.strip() or any(char.isspace() for char in raw):
            invalid(ERR_ENVCAGE_URL, "url value must not contain whitespace")
        if "\\" in raw:
            invalid(ERR_ENVCAGE_URL, "url value must not contain a backslash")
        if _has_forbidden_url_character(raw):
            invalid(ERR_ENVCAGE_URL, "url value contains a forbidden control character")
        if not _has_valid_percent_encoding(raw):
            invalid(ERR_ENVCAGE_URL, "url value contains malformed percent encoding")
        try:
            parts = urlsplit(raw)
            hostname = parts.hostname
        except ValueError:
            invalid(ERR_ENVCAGE_URL, "url value is not a valid absolute URL")
        if not parts.scheme:
            invalid(ERR_ENVCAGE_URL, "url value must have a scheme")
        scheme = parts.scheme.lower()
        if scheme not in schemes:
            invalid(ERR_ENVCAGE_URL, "url scheme is not allowed")
        if require_https and scheme != "https":
            invalid(ERR_ENVCAGE_URL, "url value must use https")
        if not parts.netloc or not hostname:
            invalid(ERR_ENVCAGE_URL, "url value must have a host")
        if disallow_credentials and "@" in parts.netloc:
            invalid(ERR_ENVCAGE_URL, "url credentials are not allowed")
        try:
            parts.port
        except ValueError:
            invalid(ERR_ENVCAGE_URL, "url port is not valid")
        if hosts and not _host_allowed(hostname.lower(), hosts):
            invalid(ERR_ENVCAGE_URL, "url host is not allowed")
        return parts.geturl()

    def parse_output(value: Any) -> str:
        if not isinstance(value, str):
            invalid(ERR_ENVCAGE_TYPE, "default value must be a string")
        return parse(value)

    return Validator("url", parse, parse_output=parse_output)


def _make_enum(values: Iterable[str], *, case_sensitive: bool = True) -> Validator:
    case_sensitive = _bool_option("case_sensitive", case_sensitive)
    if isinstance(values, (str, bytes)):
        schema_fail("enum values must be a non-empty iterable of strings")
    try:
        entries = list(values)
    except TypeError:
        schema_fail("enum values must be a non-empty iterable of strings")
    if not entries:
        schema_fail("enum values must be a non-empty iterable")
    canonical = []
    lookup = {}
    for value in entries:
        if not isinstance(value, str) or value == "":
            schema_fail("enum values must be non-empty strings")
        key = value if case_sensitive else value.casefold()
        if key in lookup:
            schema_fail("enum values must be unique")
        lookup[key] = value
        canonical.append(value)

    def parse(raw: str) -> str:
        key = raw if case_sensitive else raw.casefold()
        if key not in lookup:
            invalid(ERR_ENVCAGE_TYPE, "value is not one of the allowed enum values")
        return lookup[key]

    def parse_output(value: Any) -> str:
        if not isinstance(value, str):
            invalid(ERR_ENVCAGE_TYPE, "default value must be a string")
        return parse(value)

    return Validator("enum", parse, parse_output=parse_output)


def _contains_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(char) <= 0xDFFF for char in text)


def _assert_json_depth_within_limit(raw: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for char in raw:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{" or char == "[":
            depth += 1
            if depth > max_depth:
                invalid(ERR_ENVCAGE_JSON, "json value exceeds max_depth")
        elif char == "}" or char == "]":
            depth = max(0, depth - 1)


def _reject_duplicate_json_keys(pairs: Sequence[Tuple[str, Any]]) -> dict:
    output = {}
    for key, value in pairs:
        if key in output:
            invalid(ERR_ENVCAGE_JSON, "json object contains a duplicate key")
        output[key] = value
    return output


def _reject_json_constant(token: str) -> Any:
    invalid(ERR_ENVCAGE_JSON, "json value contains a non-finite number")


def _validate_json_tree(value: Any, max_depth: int, forbidden_keys: FrozenSet[str]) -> None:
    stack = [(value, 1)]
    seen = set()
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            invalid(ERR_ENVCAGE_JSON, "json value exceeds max_depth")
        if current is None or isinstance(current, (str, bool, int)):
            if isinstance(current, str) and _contains_surrogate(current):
                invalid(ERR_ENVCAGE_JSON, "json value contains a lone surrogate")
            if isinstance(current, bool):
                continue
            if isinstance(current, int):
                continue
            continue
        if isinstance(current, float):
            if not math.isfinite(current):
                invalid(ERR_ENVCAGE_JSON, "json value contains a non-finite number")
            continue
        if not isinstance(current, (dict, list, tuple)):
            invalid(ERR_ENVCAGE_JSON, "json value must contain only JSON values")
        marker = id(current)
        if marker in seen:
            invalid(ERR_ENVCAGE_JSON, "json default must not contain repeated or cyclic objects")
        seen.add(marker)
        if isinstance(current, dict):
            if type(current) is not dict:
                invalid(ERR_ENVCAGE_JSON, "json default objects must be plain dictionaries")
            for key, child in current.items():
                if not isinstance(key, str):
                    invalid(ERR_ENVCAGE_JSON, "json object keys must be strings")
                if _contains_surrogate(key):
                    invalid(ERR_ENVCAGE_JSON, "json object keys must not contain lone surrogates")
                if key in forbidden_keys:
                    invalid(ERR_ENVCAGE_JSON, "json object contains a forbidden key")
                stack.append((child, depth + 1))
        else:
            for child in current:
                stack.append((child, depth + 1))



def _normalize_forbidden_keys(values: Optional[Iterable[str]], block_reserved_keys: bool) -> FrozenSet[str]:
    output = set(_RESERVED_JSON_KEYS if block_reserved_keys else ())
    if values is not None:
        if isinstance(values, (str, bytes)):
            schema_fail("forbidden_keys must be an iterable of strings")
        try:
            entries = list(values)
        except TypeError:
            schema_fail("forbidden_keys must be an iterable of strings")
        for value in entries:
            if not isinstance(value, str) or value == "":
                schema_fail("forbidden_keys entries must be non-empty strings")
            output.add(value)
    return frozenset(output)


def _clone_json_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _clone_json_value(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clone_json_value(child) for child in value]
    return value


def _make_json(
    *,
    max_depth: int = 32,
    multiline: bool = False,
    forbidden_keys: Optional[Iterable[str]] = None,
    block_reserved_keys: bool = True,
) -> Validator:
    max_depth = _int_option("max_depth", max_depth, 1, 512)
    multiline = _bool_option("multiline", multiline)
    block_reserved_keys = _bool_option("block_reserved_keys", block_reserved_keys)
    forbidden = _normalize_forbidden_keys(forbidden_keys, block_reserved_keys)

    def parse(raw: str) -> Any:
        _assert_json_depth_within_limit(raw, max_depth)
        try:
            value = json.loads(
                raw,
                object_pairs_hook=_reject_duplicate_json_keys,
                parse_constant=_reject_json_constant,
            )
        except Exception as exc:
            from .errors import ValidationFailure

            if isinstance(exc, ValidationFailure):
                raise
            invalid(ERR_ENVCAGE_JSON, "json value is not valid JSON")
        _validate_json_tree(value, max_depth, forbidden)
        return value

    def parse_output(value: Any) -> Any:
        _validate_json_tree(value, max_depth, forbidden)
        return _clone_json_value(value)

    return Validator("json", parse, multiline=multiline, parse_output=parse_output)


def _make_csv(
    *,
    trim: bool = True,
    allow_empty: bool = False,
    unique: bool = False,
    min_items: int = 0,
    max_items: Optional[int] = None,
) -> Validator:
    trim = _bool_option("trim", trim)
    allow_empty = _bool_option("allow_empty", allow_empty)
    unique = _bool_option("unique", unique)
    min_items = _int_option("min_items", min_items, 0)
    if max_items is not None:
        max_items = _int_option("max_items", max_items, 0)
        if min_items > max_items:
            schema_fail("min_items must not exceed max_items")

    def check_items(items: Sequence[str]) -> Tuple[str, ...]:
        if len(items) < min_items:
            invalid(ERR_ENVCAGE_CSV, "csv value has fewer items than min_items")
        if max_items is not None and len(items) > max_items:
            invalid(ERR_ENVCAGE_CSV, "csv value has more items than max_items")
        seen = set()
        for item in items:
            if not isinstance(item, str):
                invalid(ERR_ENVCAGE_CSV, "csv default items must be strings")
            if not allow_empty and item == "":
                invalid(ERR_ENVCAGE_CSV, "csv value contains an empty item")
            if unique:
                if item in seen:
                    invalid(ERR_ENVCAGE_CSV, "csv value contains a duplicate item")
                seen.add(item)
        return tuple(items)

    def parse(raw: str) -> Tuple[str, ...]:
        pieces = raw.split(",")
        if trim:
            pieces = [piece.strip() for piece in pieces]
        return check_items(pieces)

    def parse_output(value: Any) -> Tuple[str, ...]:
        if not isinstance(value, (list, tuple)):
            invalid(ERR_ENVCAGE_TYPE, "default value must be a list or tuple")
        return check_items(list(value))

    return Validator("csv", parse, parse_output=parse_output)


def _decimal_milliseconds(number_text: str, factor: int) -> Optional[int]:
    whole, separator, fraction = number_text.partition(".")
    whole_significant = whole.lstrip("0")
    fraction_significant = fraction.rstrip("0") if separator else ""
    if len(whole_significant) > 19:
        invalid(ERR_ENVCAGE_RANGE, "duration value is above max")
    if len(fraction_significant) > 5:
        return None
    digits = (whole_significant + fraction_significant) or "0"
    numerator = int(digits, 10)
    denominator = 10 ** len(fraction_significant) if separator else 1
    scaled = numerator * factor
    if scaled % denominator != 0:
        return None
    return scaled // denominator


def _make_duration_ms(*, min: int = 0, max: int = _SAFE_MS_MAX) -> Validator:
    if isinstance(min, bool) or isinstance(max, bool) or not isinstance(min, int) or not isinstance(max, int):
        schema_fail("min and max must be integers")
    if min < 0 or max < 0:
        schema_fail("min and max must be non-negative")
    if min > max:
        schema_fail("min must not exceed max")
    factors = {"ms": 1, "s": 1000, "m": 60000, "h": 3600000, "d": 86400000}
    segment_re = re.compile(r"\A([0-9]+(?:\.[0-9]+)?)(ms|s|m|h|d)\Z", re.IGNORECASE)
    bare_ms_re = re.compile(r"\A[0-9]+\Z")

    def check_range(total: int) -> int:
        if total < min:
            invalid(ERR_ENVCAGE_RANGE, "duration value is below min")
        if total > max:
            invalid(ERR_ENVCAGE_RANGE, "duration value is above max")
        if total > _SAFE_MS_MAX:
            invalid(ERR_ENVCAGE_RANGE, "duration value is not a safe integer")
        return total

    def parse(raw: str) -> int:
        if raw != raw.strip() or raw == "":
            invalid(ERR_ENVCAGE_DURATION, "duration value must not have leading or trailing whitespace")
        if bare_ms_re.fullmatch(raw) is not None:
            significant = raw.lstrip("0") or "0"
            if len(significant) > 19:
                invalid(ERR_ENVCAGE_RANGE, "duration value is above max")
            return check_range(int(significant, 10))
        parts = re.split(r" +", raw)
        used_units = set()
        total = 0
        for part in parts:
            match = segment_re.fullmatch(part)
            if match is None:
                invalid(ERR_ENVCAGE_DURATION, "duration value has an invalid segment or unit")
            unit = match.group(2).lower()
            if unit in used_units:
                invalid(ERR_ENVCAGE_DURATION, "duration value repeats a unit")
            used_units.add(unit)
            amount = _decimal_milliseconds(match.group(1), factors[unit])
            if amount is None:
                invalid(ERR_ENVCAGE_DURATION, "duration value does not resolve to whole milliseconds")
            total += amount
            if total > _SAFE_MS_MAX:
                invalid(ERR_ENVCAGE_RANGE, "duration value is not a safe integer")
        return check_range(total)

    def parse_output(value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            invalid(ERR_ENVCAGE_TYPE, "default value must be an integer number of milliseconds")
        return check_range(value)

    return Validator("duration_ms", parse, parse_output=parse_output)


class _Types:
    """Factory namespace for strict validators."""

    __slots__ = ()

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("validator factory is immutable")

    @staticmethod
    def str(**options: Any) -> Validator:
        return _make_string(**options)

    @staticmethod
    def secret(**options: Any) -> Validator:
        return _make_secret(**options)

    @staticmethod
    def bool() -> Validator:
        return _make_boolean()

    @staticmethod
    def int(**options: Any) -> Validator:
        return _make_integer(**options)

    @staticmethod
    def float(**options: Any) -> Validator:
        return _make_float(**options)

    @staticmethod
    def port() -> Validator:
        return _make_port()

    @staticmethod
    def url(**options: Any) -> Validator:
        return _make_url(**options)

    @staticmethod
    def enum(values: Iterable[str], **options: Any) -> Validator:
        return _make_enum(values, **options)

    @staticmethod
    def json(**options: Any) -> Validator:
        return _make_json(**options)

    @staticmethod
    def csv(**options: Any) -> Validator:
        return _make_csv(**options)

    @staticmethod
    def duration_ms(**options: Any) -> Validator:
        return _make_duration_ms(**options)


t = _Types()

__all__ = ["Validator", "is_validator", "t"]
