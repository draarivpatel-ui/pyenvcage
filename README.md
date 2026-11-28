# pyenvcage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pyenvcage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pyenvcage)

pyenvcage is a zero-dependency Python library for strict environment variable validation, immutable configuration objects, secret redaction, and safe dotenv parsing. It targets Python 3.9 through 3.13 and uses only the standard library at runtime.

## Security posture

- Every schema key must be an ASCII environment variable name. Reserved prototype pollution names are rejected for cross-language configuration safety.
- Raw environment values are bounded before parsing. Null bytes, C0 and C1 controls, Unicode format characters, and bidirectional controls are rejected. Tabs and line breaks require an explicit multiline validator.
- `define_env` aggregates every field failure into one `EnvCageError`. Validation reasons are fixed policy text and do not echo the rejected raw value.
- `EnvConfig` is an immutable mapping. JSON objects become immutable mapping proxies and JSON arrays become tuples.
- `t.bool()` accepts only `true`, `false`, `1`, `0`, `yes`, and `no`, case insensitively.
- `t.int()` uses ASCII decimal digits with one optional leading minus sign for negative values. Leading plus signs, exponent notation, hex, octal, Unicode digits, trailing junk, booleans, and out-of-range values are rejected. `t.port()` uses unsigned ASCII decimal digits only. Ports must be in the range 1 through 65535 and must not use leading zeros.
- `t.float()` accepts finite decimal input only and rejects `NaN`, infinities, exponent notation, overflow, booleans, and trailing junk.
- `t.url()` requires an absolute URL with an allowed scheme, rejects control characters and malformed percent encoding, and uses `https` and `http` as the default schemes, so `javascript`, `file`, and `data` are blocked. Optional policy can require HTTPS, reject credentials, and restrict hosts. Host entries are exact by default. A `*.example.com` entry matches proper subdomains only through a dot boundary, never the bare domain or a dotless suffix.
- `t.secret()` returns a `SecretStr`. `repr`, `str`, `format`, configuration display, snapshots, and redacted copies show `[REDACTED]`; the value is exposed only by an explicit `.reveal()` call. Obvious placeholders and repeated single-character strings are rejected.
- `t.json()` performs deterministic lexical depth preflight before parsing, rejects duplicate keys after Unicode escape decoding through `object_pairs_hook`, rejects `NaN` and infinities including numeric overflow, rejects lone surrogates, and blocks reserved or caller-configured dangerous keys.
- `redact()` replaces registered raw secrets in text and UTF-8 bytes and, for secrets of at least 8 UTF-8 bytes, URL-encoded forms with case-insensitive percent hex and spaces in `%20` or `+` form plus padded and unpadded base64 and base64url forms. Forms are applied longest first without truncating overlapping secrets. Dicts, lists, tuples, sets, exceptions, plain object attributes, slotted object attributes, and circular containers are copied rather than mutated.
- `parse_dotenv()` never evaluates shell substitution or backticks. It accepts one leading UTF-8 byte order mark, uses only ASCII spaces and tabs as structural whitespace, supports strict duplicate policy, enforces byte, entry, key, and value limits, and parses quoted values in linear time without character-by-character string concatenation.
- `load_env_file()` opens with `os.open`, verifies the opened descriptor with `os.fstat`, and rejects FIFOs, devices, sockets, directories, and other non-regular files before reading. File bytes are bounded and decoded as strict UTF-8.
- The `python3 -m pyenvcage check` CLI reports counts, key names, line numbers, and stable error codes. It never prints dotenv values.

## Non-goals and limitations

- Redaction is defense in depth for logs and diagnostics. It covers the documented raw, URL-encoded, base64, and base64url forms. It cannot cover every downstream encoding, partial re-encoding, whitespace-inserted encoding, or representation invented after a value leaves the library.
- `load_env_file()` follows symlinks to regular files. This is standard dotenv behavior and supports common secret deployment layouts. It does not sandbox a caller-selected path.
- Validation happens at process configuration time. Same-process code execution, memory inspection, accidental misuse of `.reveal()`, and secrets already present in `os.environ` before validation are outside the stated threat model.
- pyenvcage is not a secret manager. It does not encrypt values at rest, rotate credentials, fetch remote configuration, or perform network access.
- URL validation is syntactic policy validation, not SSRF protection. It does not resolve DNS, pin IP addresses, or block private network ranges.

## Installation

The PyPI release is pending until the repository is registered for trusted publishing and a first release is tagged. Until then, install directly from GitHub:

```bash
python3 -m pip install "git+https://github.com/draarivpatel-ui/pyenvcage.git"
```

For local development or audit use, clone the repository and run commands with `PYTHONPATH=src` or install the checkout in editable mode:

```bash
python3 -m pip install -e .
```

## Quickstart

```python
from pyenvcage import define_env, t

config = define_env(
    {
        "PORT": t.port(),
        "DEBUG": t.bool().default(False),
        "DATABASE_URL": t.url(require_https=True, disallow_credentials=True),
        "API_TOKEN": t.secret(min_length=32),
        "FEATURES": t.csv(unique=True).default([]),
        "LIMITS": t.json(),
        "STARTUP_TIMEOUT": t.duration_ms(max=30000),
    }
)

port = config["PORT"]
```

`config` is immutable. Missing required variables and invalid values are reported together:

```python
from pyenvcage import EnvCageError

try:
    config = define_env({"PORT": t.port(), "DEBUG": t.bool()}, {"PORT": "0", "DEBUG": "maybe"})
except EnvCageError as exc:
    assert exc.code == "ERR_ENVCAGE_VALIDATION"
    for issue in exc.issues:
        print(issue["key"], issue["code"], issue["reason"])
```

Pass `strict=True` to reject variables present in the supplied source but absent from the schema. This is normally useful with an application-specific source mapping, not the whole process environment.

## Validators

All validators are immutable and support `.optional()` and `.default(value)`.

- `t.str(min_length=0, max_length=None, allow_empty=True, trim=False, multiline=False, pattern=None)`
- `t.secret(min_length=16, max_length=None)`
- `t.bool()`
- `t.int(min=-(2**63), max=2**63 - 1)`
- `t.float(min=None, max=None)`
- `t.port()`
- `t.url(allowed_schemes=None, require_https=False, disallow_credentials=False, allowed_hosts=None)`
- `t.enum(values, case_sensitive=True)`
- `t.json(max_depth=32, multiline=False, forbidden_keys=None, block_reserved_keys=True)`
- `t.csv(trim=True, allow_empty=False, unique=False, min_items=0, max_items=None)`
- `t.duration_ms(min=0, max=2**63 - 1)`

Duration syntax uses bare ASCII digits as milliseconds or compound segments such as `1h 30m`. Units are `ms`, `s`, `m`, `h`, and `d`. Compound segments are separated only by ASCII spaces. Repeated units and fractional values that do not resolve to whole milliseconds are rejected.

## Secret redaction

```python
from pyenvcage import redact, safe_snapshot

safe_log_text = redact(config, "token was " + config["API_TOKEN"].reveal())
snapshot = safe_snapshot(config)
```

`redact()` accepts a string or a container-like object. It returns a copy and never mutates its input. Circular lists and dictionaries are handled without recursive failure. `safe_snapshot(config)` returns a deeply immutable copy of the configuration with registered secrets masked.

Prefer logging `safe_snapshot(config)` or passing untrusted diagnostic text through `redact(config, text)` rather than formatting configuration values directly.

## Dotenv parsing

```python
from pyenvcage import load_env_file, parse_dotenv

values = load_env_file(".env", on_duplicate="error")
inline = parse_dotenv("PORT=8080\n")
```

The parser supports optional `export` prefixes, comments, single and double quotes, multiline quoted strings, and a small double-quote escape set: `\n`, `\r`, `\t`, `\\`, `\"`, and `\$`. Unsupported escapes and trailing characters after a closing quote are syntax errors. `$(command)` and backticks remain literal text.

Duplicate policy is `error`, `first`, or `last`. Default limits are 1 MiB total input, 1000 entries, 256 characters per key, and 65536 characters per value.

## CLI

```bash
pyenvcage check .env
python3 -m pyenvcage check .env --no-keys
python3 -m pyenvcage lint .env --optional --on-duplicate last
```

`lint` is an alias for `check`. Exit code 0 means the file passed. Exit code 3 means validation or file safety failed. Exit code 2 is command usage failure.

## Error handling

Every expected library failure is an `EnvCageError` with a stable machine-readable `code`. Branch on `exc.code` and issue codes, not human-readable wording. The complete exported tuple is `ERROR_CODES`.

## Test evidence and development

The offline unittest suite currently contains 652 real tests covering validators, schema defaults, immutability, error aggregation, secret representation, redaction encodings, circular structures, dotenv syntax, file type safety, CLI behavior, packaging metadata, typing exports, and repository hygiene. All 652 tests passed in the local verification run for this commit.

Run the suite with:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

The project has no runtime dependencies and no third-party test dependencies.
