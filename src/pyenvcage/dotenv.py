"""Strict, bounded dotenv parsing and file loading."""

from __future__ import annotations

import os
import re
import stat
import unicodedata
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional

from .config import ENV_KEY_RE, RESERVED_KEYS
from .errors import (
    ERR_ENVCAGE_CONTROL_CHARACTER,
    ERR_ENVCAGE_DOTENV_SYNTAX,
    ERR_ENVCAGE_DUPLICATE_KEY,
    ERR_ENVCAGE_FILE,
    ERR_ENVCAGE_INVALID_INPUT,
    ERR_ENVCAGE_LIMIT_EXCEEDED,
    ERR_ENVCAGE_NULL_BYTE,
    ERR_ENVCAGE_PROTOTYPE_KEY,
    EnvCageError,
    fail,
)

DEFAULT_DOTENV_MAX_BYTES = 1024 * 1024
DEFAULT_DOTENV_MAX_ENTRIES = 1000
DEFAULT_DOTENV_MAX_KEY_LENGTH = 256
DEFAULT_DOTENV_MAX_VALUE_LENGTH = 65536


def _positive_limit(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        fail(ERR_ENVCAGE_INVALID_INPUT, name + " must be a positive integer")
    return value


def _dotenv_fail(code: str, reason: str, line: Optional[int] = None, key: Optional[str] = None) -> None:
    suffix = " at line {}".format(line) if line is not None else ""
    fail(code, reason + suffix, line=line, key=key)


def _validate_dotenv_key(key: str, line: int, max_key_length: int) -> None:
    if len(key) > max_key_length:
        _dotenv_fail(ERR_ENVCAGE_LIMIT_EXCEEDED, "dotenv key exceeds max_key_length", line, key)
    if ENV_KEY_RE.match(key) is None:
        _dotenv_fail(ERR_ENVCAGE_DOTENV_SYNTAX, "dotenv key is not a valid environment variable name", line, key)
    if key in RESERVED_KEYS:
        _dotenv_fail(ERR_ENVCAGE_PROTOTYPE_KEY, "dotenv key is a reserved prototype key", line, key)


def _is_c0_c1(char: str) -> bool:
    code = ord(char)
    return code <= 0x1F or 0x7F <= code <= 0x9F


def _validate_dotenv_value(value: str, line: int, key: str, multiline: bool, max_value_length: int) -> None:
    if len(value) > max_value_length:
        _dotenv_fail(ERR_ENVCAGE_LIMIT_EXCEEDED, "dotenv value exceeds max_value_length", line, key)
    if "\x00" in value:
        _dotenv_fail(ERR_ENVCAGE_NULL_BYTE, "dotenv value contains a null byte", line, key)
    for char in value:
        code = ord(char)
        category = unicodedata.category(char)
        if category == "Cf" or 0x7F <= code <= 0x9F or char in ("\u2028", "\u2029"):
            _dotenv_fail(ERR_ENVCAGE_CONTROL_CHARACTER, "dotenv value contains a forbidden control character", line, key)
        if multiline:
            if (code <= 0x08) or code in (0x0B, 0x0C) or 0x0E <= code <= 0x1F:
                _dotenv_fail(ERR_ENVCAGE_CONTROL_CHARACTER, "dotenv multiline value contains a forbidden control character", line, key)
        elif _is_c0_c1(char):
            _dotenv_fail(ERR_ENVCAGE_CONTROL_CHARACTER, "dotenv value contains a control character", line, key)


def _parse_quoted_value(lines, start_line_index: int, initial_text: str, quote: str, key: str) -> Dict[str, Any]:
    double_quoted = quote == '"'
    parts = []
    line_index = start_line_index
    text = initial_text
    position = 1
    segment_start = 1
    spans_lines = False
    escaped_line_break = False
    escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "$": "$"}

    while True:
        while position < len(text):
            char = text[position]
            if char == quote:
                if segment_start < position:
                    parts.append(text[segment_start:position])
                value = "".join(parts)
                return {
                    "value": value,
                    "end_line_index": line_index,
                    "remainder": text[position + 1 :],
                    "multiline": spans_lines or escaped_line_break or "\n" in value or "\r" in value,
                }
            if double_quoted and char == "\\":
                if segment_start < position:
                    parts.append(text[segment_start:position])
                position += 1
                if position >= len(text):
                    _dotenv_fail(
                        ERR_ENVCAGE_DOTENV_SYNTAX,
                        "dotenv double-quoted value ends with an incomplete escape",
                        line_index + 1,
                        key,
                    )
                escaped = text[position]
                if escaped not in escapes:
                    _dotenv_fail(
                        ERR_ENVCAGE_DOTENV_SYNTAX,
                        "dotenv double-quoted value contains an unsupported escape",
                        line_index + 1,
                        key,
                    )
                decoded = escapes[escaped]
                if decoded in ("\n", "\r"):
                    escaped_line_break = True
                parts.append(decoded)
                position += 1
                segment_start = position
                continue
            position += 1

        if segment_start < len(text):
            parts.append(text[segment_start:])
        if line_index >= len(lines) - 1:
            _dotenv_fail(
                ERR_ENVCAGE_DOTENV_SYNTAX,
                "dotenv quoted value is not terminated",
                start_line_index + 1,
                key,
            )
        parts.append("\n")
        spans_lines = True
        line_index += 1
        text = lines[line_index]
        position = 0
        segment_start = 0


def _strip_unquoted_comment(rest: str) -> str:
    for index, char in enumerate(rest):
        if char == "#" and (index == 0 or rest[index - 1] in (" ", "\t")):
            return rest[:index]
    return rest


def _trim_ascii_start(text: str) -> str:
    return text.lstrip(" \t")


def _trim_ascii_end(text: str) -> str:
    return text.rstrip(" \t")


def _trim_ascii(text: str) -> str:
    return text.strip(" \t")


def parse_dotenv(
    text: str,
    *,
    max_bytes: int = DEFAULT_DOTENV_MAX_BYTES,
    max_entries: int = DEFAULT_DOTENV_MAX_ENTRIES,
    max_key_length: int = DEFAULT_DOTENV_MAX_KEY_LENGTH,
    max_value_length: int = DEFAULT_DOTENV_MAX_VALUE_LENGTH,
    on_duplicate: str = "error",
) -> Mapping[str, str]:
    """Parse dotenv text without shell expansion or type coercion."""
    if not isinstance(text, str):
        fail(ERR_ENVCAGE_INVALID_INPUT, "dotenv text must be a string")
    max_bytes = _positive_limit("max_bytes", max_bytes)
    max_entries = _positive_limit("max_entries", max_entries)
    max_key_length = _positive_limit("max_key_length", max_key_length)
    max_value_length = _positive_limit("max_value_length", max_value_length)
    if on_duplicate not in ("error", "first", "last"):
        fail(ERR_ENVCAGE_INVALID_INPUT, "on_duplicate must be error, first or last")
    try:
        encoded_length = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        fail(ERR_ENVCAGE_INVALID_INPUT, "dotenv text must be valid UTF-8 text")
    if encoded_length > max_bytes:
        fail(ERR_ENVCAGE_LIMIT_EXCEEDED, "dotenv input exceeds max_bytes")

    without_bom = text[1:] if text.startswith("\ufeff") else text
    normalized = without_bom.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    output: Dict[str, str] = {}
    count = 0
    line_index = 0

    while line_index < len(lines):
        original_line = lines[line_index]
        line_number = line_index + 1
        if "\ufeff" in original_line:
            _dotenv_fail(ERR_ENVCAGE_DOTENV_SYNTAX, "byte order mark is only accepted at the start of the input", line_number)
        line = _trim_ascii_start(original_line)
        if line == "" or line.startswith("#"):
            line_index += 1
            continue
        if re.match(r"^export[ \t]+", line) is not None:
            line = re.sub(r"^export[ \t]+", "", line, count=1)

        key_match = re.match(r"^[A-Za-z_][A-Za-z0-9_]*", line)
        if key_match is None:
            _dotenv_fail(ERR_ENVCAGE_DOTENV_SYNTAX, "dotenv line does not start with a valid key", line_number)
        key = key_match.group(0)
        _validate_dotenv_key(key, line_number, max_key_length)
        rest = line[len(key) :]
        if re.match(r"^[ \t]*=", rest) is None:
            _dotenv_fail(ERR_ENVCAGE_DOTENV_SYNTAX, "dotenv key is not followed by an equals sign", line_number, key)
        rest = re.sub(r"^[ \t]*=", "", rest, count=1)
        rest = re.sub(r"^[ \t]+", "", rest, count=1)

        multiline = False
        if rest.startswith('"') or rest.startswith("'"):
            quote = rest[0]
            parsed = _parse_quoted_value(lines, line_index, rest, quote, key)
            value = parsed["value"]
            multiline = parsed["multiline"]
            remainder = _trim_ascii(parsed["remainder"])
            if remainder and not remainder.startswith("#"):
                _dotenv_fail(
                    ERR_ENVCAGE_DOTENV_SYNTAX,
                    "dotenv quoted value has trailing characters",
                    parsed["end_line_index"] + 1,
                    key,
                )
            line_index = parsed["end_line_index"]
        else:
            value = _trim_ascii_end(_strip_unquoted_comment(rest))

        _validate_dotenv_value(value, line_number, key, multiline, max_value_length)

        duplicate = key in output
        if duplicate and on_duplicate == "error":
            _dotenv_fail(ERR_ENVCAGE_DUPLICATE_KEY, "dotenv key is duplicated", line_number, key)
        if not duplicate:
            count += 1
            if count > max_entries:
                _dotenv_fail(ERR_ENVCAGE_LIMIT_EXCEEDED, "dotenv input exceeds max_entries", line_number, key)
        if not duplicate or on_duplicate == "last":
            output[key] = value
        line_index += 1

    return MappingProxyType(output)


def _read_utf8_file_bounded(file_path: str, max_bytes: int) -> str:
    descriptor: Optional[int] = None
    total = 0
    chunks = []
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(file_path, flags)
        mode = os.fstat(descriptor).st_mode
        if not stat.S_ISREG(mode):
            fail(ERR_ENVCAGE_FILE, "dotenv path is not a regular file")
        while total <= max_bytes:
            remaining = max_bytes - total + 1
            if remaining <= 0:
                break
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            chunks.append(chunk)
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if total > max_bytes:
        fail(ERR_ENVCAGE_LIMIT_EXCEEDED, "dotenv file exceeds max_bytes")
    try:
        return b"".join(chunks).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        fail(ERR_ENVCAGE_FILE, "dotenv file is not valid UTF-8")


def load_env_file(
    path: Any,
    *,
    max_bytes: int = DEFAULT_DOTENV_MAX_BYTES,
    max_entries: int = DEFAULT_DOTENV_MAX_ENTRIES,
    max_key_length: int = DEFAULT_DOTENV_MAX_KEY_LENGTH,
    max_value_length: int = DEFAULT_DOTENV_MAX_VALUE_LENGTH,
    on_duplicate: str = "error",
    required: bool = True,
) -> Mapping[str, str]:
    """Load a dotenv file after regular-file, size, and UTF-8 checks.

    Symlinks to regular files are followed deliberately, matching common secret
    deployment layouts. FIFOs, devices, sockets, and directories are rejected.
    """
    if not isinstance(required, bool):
        fail(ERR_ENVCAGE_INVALID_INPUT, "required must be a boolean")
    try:
        file_path = os.fspath(path)
    except TypeError:
        fail(ERR_ENVCAGE_INVALID_INPUT, "path must be a string or path-like object")
    if not isinstance(file_path, str) or file_path == "" or len(file_path) > 4096:
        fail(ERR_ENVCAGE_INVALID_INPUT, "path must be a non-empty string within 4096 characters")
    if "\x00" in file_path:
        fail(ERR_ENVCAGE_NULL_BYTE, "path contains a null byte")
    max_bytes = _positive_limit("max_bytes", max_bytes)
    try:
        text = _read_utf8_file_bounded(file_path, max_bytes)
    except EnvCageError:
        raise
    except FileNotFoundError:
        if not required:
            return MappingProxyType({})
        fail(ERR_ENVCAGE_FILE, "dotenv file could not be read")
    except OSError:
        fail(ERR_ENVCAGE_FILE, "dotenv file could not be read")
    return parse_dotenv(
        text,
        max_bytes=max_bytes,
        max_entries=max_entries,
        max_key_length=max_key_length,
        max_value_length=max_value_length,
        on_duplicate=on_duplicate,
    )


__all__ = [
    "DEFAULT_DOTENV_MAX_BYTES",
    "DEFAULT_DOTENV_MAX_ENTRIES",
    "DEFAULT_DOTENV_MAX_KEY_LENGTH",
    "DEFAULT_DOTENV_MAX_VALUE_LENGTH",
    "load_env_file",
    "parse_dotenv",
]
