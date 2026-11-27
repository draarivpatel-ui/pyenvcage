# Contributing

Thanks for helping improve pyenvcage. The project has zero runtime dependencies and targets Python 3.9 through 3.13.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Running tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

Every change must keep the suite green using Python 3.9 syntax. No third-party test packages are required.

## Security invariants

- Keep `dependencies = []` in `pyproject.toml`.
- Keep secret values out of exceptions, logs, repr output, tests, docs, and CLI output.
- Preserve longest-first replacement for overlapping secrets.
- Do not expand the redaction claim beyond documented encodings.
- Never evaluate dotenv values as shell, Python code, or templates.
- Keep dotenv structural whitespace limited to ASCII spaces and tabs.
- Verify file type with the opened descriptor before reading dotenv files.
- Reject duplicate JSON keys and non-finite JSON numbers.
- Add regression tests for every validation rule or bug fix.
- Prefer explicit opt-in for unsafe compatibility behavior.
- Do not add em dashes or en dashes to source, docs, tests, or workflow files.

## Code guidelines

- Use only the Python standard library at runtime.
- Use type annotations on public functions.
- Preserve Python 3.9 compatibility.
- Raise `EnvCageError` with a stable machine-readable code for expected failures.
- Keep error messages free of attacker-controlled values.
- Keep parsing deterministic, bounded, and linear where input size is the only variable.

## Pull requests

1. Fork the repository and create a focused branch.
2. Describe the security impact of the change.
3. Add or update regression tests.
4. Run the full suite and paste the result.
5. Keep commits small and self-contained.

## Good first issues

See [docs/good-first-issues.md](docs/good-first-issues.md) for ten modular starter tasks.
