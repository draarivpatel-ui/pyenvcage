# Security Policy

## Supported versions

Version 1.x receives security fixes.

## Reporting a vulnerability

Please use GitHub's private security advisory form on the repository. Do not open a public issue for an undisclosed vulnerability.

Include the affected version, a minimal reproduction, the expected behavior, and the observed behavior. Do not include real secrets, production environment files, tokens, or personal data. Reports are acknowledged within seven days. Fixes are released as patch versions with a changelog entry.

## In scope

- Secret values appearing in `repr`, `str`, `format`, `EnvCageError`, `safe_snapshot`, `redact`, or CLI output
- Validation bypasses for documented boolean, integer, float, port, URL, enum, JSON, CSV, or duration rules
- Duplicate JSON key parser differentials or missing depth preflight
- Missing rejection of null bytes, Unicode format controls, bidirectional controls, or documented whitespace ambiguity
- Redaction misses for documented raw text or UTF-8 bytes, URL-encoded, base64, or base64url forms, including overlapping secrets
- Dotenv shell evaluation, duplicate-key policy bypasses, malformed UTF-8 acceptance, or linear parsing failures
- FIFO, device, directory, or non-regular file reads through `load_env_file`
- Size or entry limits that can be bypassed within documented limits
- Mutability of `EnvConfig` or parsed nested JSON values

## Out of scope

- Vulnerabilities in applications using this library
- Secrets intentionally exposed through `.reveal()`
- Same-process memory inspection, malicious Python code execution, or debugger access
- Denial of service from inputs above documented size limits
- SSRF, DNS rebinding, private IP validation, or network access policy
- Symlink selection policy when the final target is a regular file
- Social engineering or physical access

## Design notes

pyenvcage is defensive only. It performs no network access, subprocess execution, browser interaction, or shell evaluation. Runtime dependencies are empty. File access is limited to the explicit `load_env_file` API and is bounded by size, type, and UTF-8 checks.
