"""Defense-in-depth secret redaction for diagnostics and snapshots."""

from __future__ import annotations

import base64
import copy
import re
from collections.abc import Mapping
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import quote

from .config import deep_freeze
from .errors import ERR_ENVCAGE_INVALID_INPUT, fail
from .secrets import REDACTED, SecretStr, is_secret_value, secret_value_of

_ATOMIC_TYPES = (str, bytes, bytearray, int, float, bool, type(None))


def _object_children(value: Any) -> Iterable[Any]:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, _ATOMIC_TYPES):
                yield key
            if not isinstance(child, _ATOMIC_TYPES):
                yield child
        return
    if isinstance(value, (list, tuple, set, frozenset)):
        for child in value:
            if not isinstance(child, _ATOMIC_TYPES):
                yield child
        return
    if isinstance(value, BaseException):
        for child in value.args:
            if not isinstance(child, _ATOMIC_TYPES):
                yield child
        for attr in ("__cause__", "__context__"):
            try:
                child = getattr(value, attr)
            except Exception:
                continue
            if child is not None and not isinstance(child, _ATOMIC_TYPES):
                yield child
        try:
            data = vars(value)
        except TypeError:
            data = None
        if data:
            for key, child in data.items():
                if not isinstance(key, _ATOMIC_TYPES):
                    yield key
                if not isinstance(child, _ATOMIC_TYPES):
                    yield child
        return
    try:
        data = vars(value)
    except TypeError:
        return
    if data:
        for key, child in data.items():
            if not isinstance(key, _ATOMIC_TYPES):
                yield key
            if not isinstance(child, _ATOMIC_TYPES):
                yield child


def collect_secrets(config: Any) -> List[str]:
    """Collect raw values of every reachable :class:`SecretStr` without a cap."""
    output: List[str] = []
    seen_values = set()

    def add_secret(wrapper: Any) -> None:
        raw = secret_value_of(wrapper)
        if raw and raw not in seen_values:
            seen_values.add(raw)
            output.append(raw)

    if is_secret_value(config):
        add_secret(config)

    registered = getattr(config, "registered_secrets", None)
    if callable(registered):
        try:
            for wrapper in registered():
                add_secret(wrapper)
        except Exception:
            pass

    stack = [config]
    seen_objects: Set[int] = set()
    while stack:
        current = stack.pop()
        if isinstance(current, _ATOMIC_TYPES):
            continue
        marker = id(current)
        if marker in seen_objects:
            continue
        seen_objects.add(marker)
        if is_secret_value(current):
            add_secret(current)
            continue
        stack.extend(_object_children(current))
    return output


def _hex_digit_pattern(char: str) -> str:
    lower = char.lower()
    if "a" <= lower <= "f":
        return "[" + lower + lower.upper() + "]"
    return re.escape(char)


def _url_encoded_form_regex(encoded: str) -> re.Pattern:
    pieces = []
    index = 0
    while index < len(encoded):
        char = encoded[index]
        if (
            char == "%"
            and index + 2 < len(encoded)
            and re.match(r"^[0-9A-Fa-f]{2}$", encoded[index + 1 : index + 3]) is not None
        ):
            pieces.append("%" + _hex_digit_pattern(encoded[index + 1]) + _hex_digit_pattern(encoded[index + 2]))
            index += 3
        else:
            pieces.append(re.escape(char))
            index += 1
    return re.compile("".join(pieces))


def _push_form(forms: List[Dict[str, Any]], kind: str, value: Any, length: int, identity: str) -> None:
    key = kind + ":" + identity
    for form in forms:
        if form["key"] == key:
            return
    forms.append({"key": key, "kind": kind, "value": value, "length": length})


def _secret_forms(secret: str) -> List[Dict[str, Any]]:
    forms: List[Dict[str, Any]] = []
    _push_form(forms, "text", secret, len(secret), secret)
    if len(secret.encode("utf-8")) >= 8:
        encoded = quote(secret, safe="!'()*-._~")
        pattern = _url_encoded_form_regex(encoded)
        _push_form(forms, "regex", pattern, len(encoded), pattern.pattern)
        raw = secret.encode("utf-8")
        standard = base64.b64encode(raw).decode("ascii")
        urlsafe = base64.urlsafe_b64encode(raw).decode("ascii")
        for form in (
            standard,
            urlsafe,
            standard.rstrip("="),
            urlsafe.rstrip("="),
        ):
            if form:
                _push_form(forms, "text", form, len(form), form)
    return forms


def all_secret_forms(config: Any) -> List[Dict[str, Any]]:
    forms: List[Dict[str, Any]] = []
    for secret in collect_secrets(config):
        for form in _secret_forms(secret):
            if form["kind"] == "regex":
                _push_form(forms, form["kind"], form["value"], form["length"], form["value"].pattern)
            else:
                _push_form(forms, form["kind"], form["value"], form["length"], form["value"])
    forms.sort(key=lambda item: item["length"], reverse=True)
    return forms


def redact_text(text: str, forms: List[Dict[str, Any]]) -> str:
    output = text
    for form in forms:
        if form["kind"] == "regex":
            output = form["value"].sub(lambda _match: REDACTED, output)
        else:
            output = output.replace(form["value"], REDACTED)
    return output


def _is_composite(value: Any) -> bool:
    if isinstance(value, _ATOMIC_TYPES) or is_secret_value(value):
        return False
    return isinstance(value, (Mapping, list, tuple, set, frozenset, BaseException)) or hasattr(value, "__dict__")


def _tuple_ids_in_cycles(root: Any) -> Set[int]:
    cyclic: Set[int] = set()
    if not _is_composite(root):
        return cyclic
    color: Dict[int, int] = {}
    stack: List[Tuple[Any, Any]] = []
    path: List[Any] = []

    def push(obj: Any) -> None:
        color[id(obj)] = 1
        stack.append((obj, iter(_object_children(obj))))
        path.append(obj)

    push(root)
    while stack:
        current, iterator = stack[-1]
        try:
            child = next(iterator)
        except StopIteration:
            color[id(current)] = 2
            stack.pop()
            path.pop()
            continue
        if not _is_composite(child):
            continue
        child_id = id(child)
        state = color.get(child_id, 0)
        if state == 0:
            push(child)
        elif state == 1:
            path_ids = [id(item) for item in path]
            if child_id in path_ids:
                start = path_ids.index(child_id)
                for node in path[start:]:
                    if isinstance(node, tuple):
                        cyclic.add(id(node))
    return cyclic


def _copy_exception(value: BaseException, forms: List[Dict[str, Any]], seen: Dict[int, Any], cyclic_tuples: Set[int]) -> BaseException:
    try:
        clone = copy.copy(value)
    except Exception:
        clone = Exception()
    seen[id(value)] = clone
    clone.args = tuple(_clone_redacted(child, forms, seen, cyclic_tuples) for child in value.args)
    try:
        data = vars(value)
    except TypeError:
        data = {}
    try:
        clone_data = vars(clone)
    except TypeError:
        clone_data = None
    if clone_data is not None:
        clone_data.clear()
        for key, child in data.items():
            clean_key = redact_text(key, forms) if isinstance(key, str) else key
            clone_data[clean_key] = _clone_redacted(child, forms, seen, cyclic_tuples)
    for attr in ("__cause__", "__context__"):
        try:
            child = getattr(value, attr)
        except Exception:
            child = None
        if child is not None:
            try:
                setattr(clone, attr, _clone_redacted(child, forms, seen, cyclic_tuples))
            except Exception:
                pass
    return clone


def _clone_plain_object(value: Any, forms: List[Dict[str, Any]], seen: Dict[int, Any], cyclic_tuples: Set[int]) -> Any:
    try:
        clone = copy.copy(value)
    except Exception:
        return "<unrepresentable object>"
    seen[id(value)] = clone
    try:
        data = vars(value)
        clone_data = vars(clone)
    except TypeError:
        return clone
    clone_data.clear()
    for key, child in data.items():
        clean_key = redact_text(key, forms) if isinstance(key, str) else key
        clone_data[clean_key] = _clone_redacted(child, forms, seen, cyclic_tuples)
    return clone


def _clone_redacted(value: Any, forms: List[Dict[str, Any]], seen: Dict[int, Any], cyclic_tuples: Set[int]) -> Any:
    if isinstance(value, str):
        return redact_text(value, forms)
    if is_secret_value(value):
        return REDACTED
    if isinstance(value, (bytes, bytearray, int, float, bool, type(None))):
        return bytes(value) if isinstance(value, bytearray) else value
    marker = id(value)
    if marker in seen:
        return seen[marker]
    if isinstance(value, BaseException):
        return _copy_exception(value, forms, seen, cyclic_tuples)
    if isinstance(value, Mapping):
        clone_dict: Dict[Any, Any] = {}
        seen[marker] = clone_dict
        for key, child in value.items():
            clean_key = _clone_redacted(key, forms, seen, cyclic_tuples)
            clean_child = _clone_redacted(child, forms, seen, cyclic_tuples)
            try:
                clone_dict[clean_key] = clean_child
            except TypeError:
                clone_dict[REDACTED] = clean_child
        return clone_dict
    if isinstance(value, list):
        clone_list: List[Any] = []
        seen[marker] = clone_list
        clone_list.extend(_clone_redacted(child, forms, seen, cyclic_tuples) for child in value)
        return clone_list
    if isinstance(value, tuple):
        if marker in cyclic_tuples:
            clone_list = []
            seen[marker] = clone_list
            clone_list.extend(_clone_redacted(child, forms, seen, cyclic_tuples) for child in value)
            return clone_list
        clone_tuple = tuple(_clone_redacted(child, forms, seen, cyclic_tuples) for child in value)
        seen[marker] = clone_tuple
        return clone_tuple
    if isinstance(value, set):
        clone_set = set()
        seen[marker] = clone_set
        for child in value:
            clean_child = _clone_redacted(child, forms, seen, cyclic_tuples)
            try:
                clone_set.add(clean_child)
            except TypeError:
                pass
        return clone_set
    if isinstance(value, frozenset):
        clone_items = []
        seen[marker] = clone_items
        clone_items.extend(_clone_redacted(child, forms, seen, cyclic_tuples) for child in value)
        try:
            frozen = frozenset(clone_items)
            seen[marker] = frozen
            return frozen
        except TypeError:
            return clone_items
    if hasattr(value, "__dict__"):
        return _clone_plain_object(value, forms, seen, cyclic_tuples)
    return value


def redact(config: Any, value: Any) -> Any:
    """Return ``value`` with every registered secret form replaced.

    Containers and exceptions are copied. The input object is never mutated.
    """
    forms = all_secret_forms(config)
    if isinstance(value, str):
        return redact_text(value, forms)
    return _clone_redacted(value, forms, {}, _tuple_ids_in_cycles(value))


def redact_string(config: Any, text: str) -> str:
    if not isinstance(text, str):
        fail(ERR_ENVCAGE_INVALID_INPUT, "text must be a string")
    return redact(config, text)


def redact_object(config: Any, obj: Any) -> Any:
    return redact(config, obj)


def safe_snapshot(config: Any) -> Any:
    """Return a deeply immutable copy of a config with secrets masked."""
    if not isinstance(config, Mapping):
        fail(ERR_ENVCAGE_INVALID_INPUT, "config must be a mapping returned by define_env")
    snapshot = redact(config, config)
    return deep_freeze(snapshot)


__all__ = ["redact", "redact_object", "redact_string", "safe_snapshot"]
