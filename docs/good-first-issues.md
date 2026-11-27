# Good first issues

Ten modular starter tasks for new contributors. Each is scoped to one file or one focused behavior. Every task must preserve the zero runtime dependency rule and Python 3.9 compatibility.

1. **Add URL boundary vectors** in `tests/test_validators.py` for trailing-dot hosts, IPv6 literals, mixed-case schemes, and wildcard subdomain edge cases.
2. **Add a duration exactness matrix** in `tests/test_validators.py` covering every unit, decimal carry boundary, and whole-millisecond rejection case.
3. **Add JSON escape duplicate vectors** in `tests/test_validators.py` for nested Unicode escape combinations inside arrays and objects.
4. **Add CSV whitespace matrix tests** in `tests/test_validators.py` covering ASCII spaces, tabs at the transport boundary, Unicode whitespace, and empty-item policy interactions.
5. **Write `docs/threat-model.md`** describing attacker capabilities, trust boundaries, redaction limits, file loader guarantees, and application responsibilities.
6. **Add a stdlib benchmark script** under `scripts/` using `timeit` for dense quoted dotenv parsing, clearly documented as a performance check rather than a security test.
7. **Improve error documentation** in `README.md` with a table grouping every exported error code by transport, schema, validation, dotenv, and file failure.
8. **Add downstream type-use examples** in `docs/` showing how application typed configuration wrappers can consume `EnvConfig` without weakening immutability.
9. **Add packaging regression checks** in `tests/test_cli_package_hygiene.py` for built wheel contents using only stdlib zipfile and a local build when maintainers opt in.
10. **Expand `SECURITY.md`** with a coordinated disclosure timeline, safe report template, and examples of sanitized reproductions.

Before starting one, open an issue or comment on the existing issue so work is not duplicated. Add tests with every code change.
