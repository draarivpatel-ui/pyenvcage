"""pyenvcage: strict environment validation and secret redaction.

Zero runtime dependencies. Standard library only.
"""

from __future__ import annotations

from types import MappingProxyType

from .config import DEFAULT_MAX_VALUE_LENGTH, EnvConfig, deep_freeze, define_env
from .dotenv import (
    DEFAULT_DOTENV_MAX_BYTES,
    DEFAULT_DOTENV_MAX_ENTRIES,
    DEFAULT_DOTENV_MAX_KEY_LENGTH,
    DEFAULT_DOTENV_MAX_VALUE_LENGTH,
    load_env_file,
    parse_dotenv,
)
from .errors import (
    ERROR_CODES,
    ERR_ENVCAGE_CONTROL_CHARACTER,
    ERR_ENVCAGE_CSV,
    ERR_ENVCAGE_DOTENV_SYNTAX,
    ERR_ENVCAGE_DURATION,
    ERR_ENVCAGE_DUPLICATE_KEY,
    ERR_ENVCAGE_FILE,
    ERR_ENVCAGE_INVALID_INPUT,
    ERR_ENVCAGE_JSON,
    ERR_ENVCAGE_LENGTH,
    ERR_ENVCAGE_LIMIT_EXCEEDED,
    ERR_ENVCAGE_MISSING,
    ERR_ENVCAGE_NULL_BYTE,
    ERR_ENVCAGE_PATTERN,
    ERR_ENVCAGE_PROTOTYPE_KEY,
    ERR_ENVCAGE_RANGE,
    ERR_ENVCAGE_SCHEMA,
    ERR_ENVCAGE_SECRET,
    ERR_ENVCAGE_TYPE,
    ERR_ENVCAGE_UNKNOWN_KEY,
    ERR_ENVCAGE_URL,
    ERR_ENVCAGE_VALIDATION,
    EnvCageError,
)
from .redaction import redact, redact_object, redact_string, safe_snapshot
from .secrets import REDACTED, SecretStr
from .validators import Validator, t

__version__ = "1.0.0"

CODE = MappingProxyType(
    {
        "INVALID_INPUT": ERR_ENVCAGE_INVALID_INPUT,
        "SCHEMA": ERR_ENVCAGE_SCHEMA,
        "VALIDATION": ERR_ENVCAGE_VALIDATION,
        "MISSING": ERR_ENVCAGE_MISSING,
        "TYPE": ERR_ENVCAGE_TYPE,
        "LENGTH": ERR_ENVCAGE_LENGTH,
        "PATTERN": ERR_ENVCAGE_PATTERN,
        "RANGE": ERR_ENVCAGE_RANGE,
        "URL": ERR_ENVCAGE_URL,
        "JSON": ERR_ENVCAGE_JSON,
        "CSV": ERR_ENVCAGE_CSV,
        "DURATION": ERR_ENVCAGE_DURATION,
        "SECRET": ERR_ENVCAGE_SECRET,
        "NULL_BYTE": ERR_ENVCAGE_NULL_BYTE,
        "CONTROL_CHARACTER": ERR_ENVCAGE_CONTROL_CHARACTER,
        "LIMIT_EXCEEDED": ERR_ENVCAGE_LIMIT_EXCEEDED,
        "PROTOTYPE_KEY": ERR_ENVCAGE_PROTOTYPE_KEY,
        "DOTENV_SYNTAX": ERR_ENVCAGE_DOTENV_SYNTAX,
        "DUPLICATE_KEY": ERR_ENVCAGE_DUPLICATE_KEY,
        "FILE": ERR_ENVCAGE_FILE,
        "UNKNOWN_KEY": ERR_ENVCAGE_UNKNOWN_KEY,
    }
)

__all__ = [
    "CODE",
    "DEFAULT_DOTENV_MAX_BYTES",
    "DEFAULT_DOTENV_MAX_ENTRIES",
    "DEFAULT_DOTENV_MAX_KEY_LENGTH",
    "DEFAULT_DOTENV_MAX_VALUE_LENGTH",
    "DEFAULT_MAX_VALUE_LENGTH",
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
    "EnvConfig",
    "REDACTED",
    "SecretStr",
    "Validator",
    "__version__",
    "deep_freeze",
    "define_env",
    "load_env_file",
    "parse_dotenv",
    "redact",
    "redact_object",
    "redact_string",
    "safe_snapshot",
    "t",
]
