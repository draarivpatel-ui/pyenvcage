"""Secret string wrapper with a redacted representation."""

from __future__ import annotations

import threading
import weakref
from typing import Any, Optional

from .errors import ERR_ENVCAGE_INVALID_INPUT, fail

REDACTED = "[REDACTED]"

_SECRET_VALUES = weakref.WeakKeyDictionary()
_SECRET_LOCK = threading.RLock()


class SecretStr:
    """A string holder whose every standard representation is redacted.

    The value is intentionally unavailable as an attribute. It can be read only
    through the explicit :meth:`reveal` operation.
    """

    __slots__ = ("__weakref__",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or len(value) == 0:
            fail(ERR_ENVCAGE_INVALID_INPUT, "secret value must be a non-empty string")
        if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            fail(ERR_ENVCAGE_INVALID_INPUT, "secret value must contain valid Unicode scalar characters")
        with _SECRET_LOCK:
            _SECRET_VALUES[self] = value

    def reveal(self) -> str:
        """Explicitly return the underlying secret value."""
        with _SECRET_LOCK:
            value = _SECRET_VALUES.get(self)
        if not isinstance(value, str):
            fail(ERR_ENVCAGE_INVALID_INPUT, "secret value is not available on this object")
        return value

    def __repr__(self) -> str:
        return REDACTED

    def __str__(self) -> str:
        return REDACTED

    def __format__(self, format_spec: str) -> str:
        return format(REDACTED, format_spec)

    def __copy__(self) -> "SecretStr":
        return self

    def __deepcopy__(self, memo: Any) -> "SecretStr":
        return self

    def __reduce__(self) -> None:
        raise TypeError("SecretStr cannot be serialized")


def is_secret_value(value: Any) -> bool:
    return isinstance(value, SecretStr)


def secret_value_of(value: Any) -> Optional[str]:
    if not isinstance(value, SecretStr):
        return None
    try:
        secret = value.reveal()
    except Exception:
        return None
    return secret if isinstance(secret, str) and secret else None


__all__ = ["REDACTED", "SecretStr", "is_secret_value", "secret_value_of"]
