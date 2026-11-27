# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes land on the latest 1.x release. Upgrade before reporting an issue that only reproduces on an older release.

## Reporting a vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/draarivpatel-ui/pyenvcage/security/advisories/new). Do not open a public issue for an unpatched vulnerability.

Include:

- The affected pyenvcage version or commit.
- The Python version and operating system.
- A minimal proof of concept or input that demonstrates the problem.
- The expected behavior and the observed behavior.
- A short assessment of impact and any preconditions.

Do not include real credentials, tokens, cookies, private keys, customer data or personal data in a report. Redact secrets before attaching logs.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

## Scope

In scope:

- Secret values appearing in `repr`, `str`, `format`, `EnvCageError`, `safe_snapshot`, `redact`, or CLI output.
- Validation bypasses for documented boolean, integer, float, port, URL, enum, JSON, CSV, or duration rules.
- Duplicate JSON key parser differentials or missing depth preflight.
- Missing rejection of null bytes, Unicode format controls, bidirectional controls, or documented whitespace ambiguity.
- Redaction misses for documented raw text or UTF-8 bytes, URL-encoded, base64, or base64url forms, including overlapping secrets.
- Dotenv shell evaluation, duplicate-key policy bypasses, malformed UTF-8 acceptance, or linear parsing failures.
- FIFO, device, directory, or non-regular file reads through `load_env_file`.
- Size or entry limits that can be bypassed within documented limits.
- Mutability of `EnvConfig` or parsed nested JSON values.

Out of scope:

- Vulnerabilities in applications using this library.
- Secrets intentionally exposed through `.reveal()`.
- Same-process memory inspection, malicious Python code execution, or debugger access.
- Denial of service from inputs above documented size limits.
- SSRF, DNS rebinding, private IP validation, or network access policy.
- Symlink selection policy when the final target is a regular file.
- Social engineering or physical access.
