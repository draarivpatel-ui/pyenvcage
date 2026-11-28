"""Strict validator behavior tests."""

from __future__ import annotations

import math
import re
import unittest

from pyenvcage import t
from pyenvcage.errors import (
    ERR_ENVCAGE_CSV,
    ERR_ENVCAGE_DURATION,
    ERR_ENVCAGE_JSON,
    ERR_ENVCAGE_RANGE,
    ERR_ENVCAGE_SCHEMA,
    ERR_ENVCAGE_SECRET,
    ERR_ENVCAGE_TYPE,
    ERR_ENVCAGE_URL,
    EnvCageError,
    ValidationFailure,
)
from pyenvcage.secrets import SecretStr

from _matrix import add_matrix


def assert_parse_valid(case, validator, raw, expected):
    case.assertEqual(expected, validator.parse(raw))


def assert_parse_invalid(case, validator, raw, code=None):
    with case.assertRaises(ValidationFailure) as caught:
        validator.parse(raw)
    if code is not None:
        case.assertEqual(code, caught.exception.code)


def assert_schema_error(case, factory, *args, **kwargs):
    with case.assertRaises(EnvCageError) as caught:
        factory(*args, **kwargs)
    case.assertEqual(ERR_ENVCAGE_SCHEMA, caught.exception.code)


def bool_valid_body(case, raw, expected):
    assert_parse_valid(case, t.bool(), raw, expected)


def bool_invalid_body(case, raw):
    assert_parse_invalid(case, t.bool(), raw)


def int_valid_body(case, raw, expected):
    assert_parse_valid(case, t.int(), raw, expected)


def int_invalid_body(case, raw):
    assert_parse_invalid(case, t.int(), raw)


def float_valid_body(case, raw, expected):
    assert_parse_valid(case, t.float(), raw, expected)


def float_invalid_body(case, raw):
    assert_parse_invalid(case, t.float(), raw)


def port_valid_body(case, raw, expected):
    assert_parse_valid(case, t.port(), raw, expected)


def port_invalid_body(case, raw):
    assert_parse_invalid(case, t.port(), raw)


def secret_valid_body(case, raw):
    case.assertEqual(raw, t.secret().parse(raw).reveal())


def secret_invalid_body(case, raw):
    assert_parse_invalid(case, t.secret(), raw)


def url_valid_body(case, raw):
    case.assertEqual(raw, t.url().parse(raw))


def url_invalid_body(case, raw):
    assert_parse_invalid(case, t.url(), raw)


def duration_valid_body(case, raw, expected):
    assert_parse_valid(case, t.duration_ms(), raw, expected)


def duration_invalid_body(case, raw):
    assert_parse_invalid(case, t.duration_ms(), raw)


class BooleanValidatorTests(unittest.TestCase):
    def test_default_output_accepts_boolean(self):
        self.assertIs(True, t.bool().parse_output(True))
        self.assertIs(False, t.bool().parse_output(False))

    def test_default_output_rejects_int_one(self):
        with self.assertRaises(ValidationFailure):
            t.bool().parse_output(1)

    def test_default_output_rejects_string(self):
        with self.assertRaises(ValidationFailure):
            t.bool().parse_output("true")

    def test_validator_is_immutable(self):
        validator = t.bool()
        with self.assertRaises(AttributeError):
            validator.required = False

    def test_optional_and_default_do_not_mutate_original(self):
        original = t.bool()
        optional = original.optional()
        defaulted = original.default(False)
        self.assertTrue(original.required)
        self.assertFalse(optional.required)
        self.assertFalse(original.has_default)
        self.assertTrue(defaulted.has_default)


add_matrix(
    BooleanValidatorTests,
    "bool_valid",
    [
        ("true", True),
        ("false", False),
        ("1", True),
        ("0", False),
        ("yes", True),
        ("no", False),
        ("TRUE", True),
        ("YeS", True),
        ("No", False),
    ],
    bool_valid_body,
)

add_matrix(
    BooleanValidatorTests,
    "bool_invalid",
    ["", "2", "maybe", "on", "off", "y", "n", " true", "true ", "truee", "t", "１"],
    bool_invalid_body,
)


class IntegerValidatorTests(unittest.TestCase):
    def test_default_output_rejects_bool(self):
        with self.assertRaises(ValidationFailure):
            t.int().parse_output(True)

    def test_default_output_rejects_float(self):
        with self.assertRaises(ValidationFailure):
            t.int().parse_output(1.0)

    def test_min_accepts_boundary(self):
        self.assertEqual(5, t.int(min=5).parse("5"))

    def test_max_accepts_boundary(self):
        self.assertEqual(9, t.int(max=9).parse("9"))

    def test_min_below_boundary_rejected(self):
        assert_parse_invalid(self, t.int(min=5), "4", ERR_ENVCAGE_RANGE)

    def test_max_above_boundary_rejected(self):
        assert_parse_invalid(self, t.int(max=9), "10", ERR_ENVCAGE_RANGE)

    def test_min_greater_than_max_is_schema_error(self):
        assert_schema_error(self, t.int, min=10, max=2)

    def test_bool_min_is_schema_error(self):
        assert_schema_error(self, t.int, min=True)

    def test_int64_maximum_accepted(self):
        self.assertEqual(2 ** 63 - 1, t.int().parse(str(2 ** 63 - 1)))

    def test_int64_minimum_accepted(self):
        self.assertEqual(-(2 ** 63), t.int().parse(str(-(2 ** 63))))

    def test_negative_input_is_supported(self):
        self.assertEqual(-5, t.int().parse("-5"))

    def test_negative_min_accepts_negative_input(self):
        self.assertEqual(-5, t.int(min=-10).parse("-5"))

    def test_plus_prefixed_input_is_rejected(self):
        assert_parse_invalid(self, t.int(), "+5", ERR_ENVCAGE_TYPE)

    def test_trailing_lf_is_rejected(self):
        assert_parse_invalid(self, t.int(), "12\n", ERR_ENVCAGE_TYPE)

    def test_negative_trailing_lf_is_rejected(self):
        assert_parse_invalid(self, t.int(), "-5\n", ERR_ENVCAGE_TYPE)

    def test_int64_above_maximum_rejected(self):
        assert_parse_invalid(self, t.int(), str(2 ** 63), ERR_ENVCAGE_RANGE)

    def test_int64_below_minimum_rejected(self):
        assert_parse_invalid(self, t.int(), str(-(2 ** 63) - 1), ERR_ENVCAGE_RANGE)


add_matrix(
    IntegerValidatorTests,
    "int_valid",
    [
        ("0", 0),
        ("1", 1),
        ("-1", -1),
        ("00012", 12),
        ("-00012", -12),
        ("42", 42),
        ("9876543210", 9876543210),
    ],
    int_valid_body,
)

add_matrix(
    IntegerValidatorTests,
    "int_invalid",
    [
        "",
        "+",
        "-",
        "+1",
        " 1",
        "1 ",
        "1.0",
        "1e3",
        "0x10",
        "010x",
        "NaN",
        "Infinity",
        "--1",
        "+-1",
        "1_000",
        "١٢",
        "0b1",
        "true",
        "1a",
    ],
    int_invalid_body,
)


class FloatValidatorTests(unittest.TestCase):
    def test_returns_float_type_for_integer_input(self):
        self.assertIs(type(t.float().parse("1")), float)

    def test_default_output_rejects_bool(self):
        with self.assertRaises(ValidationFailure):
            t.float().parse_output(True)

    def test_default_output_rejects_nan(self):
        with self.assertRaises(ValidationFailure):
            t.float().parse_output(float("nan"))

    def test_default_output_rejects_infinity(self):
        with self.assertRaises(ValidationFailure):
            t.float().parse_output(float("inf"))

    def test_min_accepts_boundary(self):
        self.assertEqual(1.5, t.float(min=1.5).parse("1.5"))

    def test_max_accepts_boundary(self):
        self.assertEqual(2.5, t.float(max=2.5).parse("2.5"))

    def test_min_below_boundary_rejected(self):
        assert_parse_invalid(self, t.float(min=1.5), "1.49", ERR_ENVCAGE_RANGE)

    def test_max_above_boundary_rejected(self):
        assert_parse_invalid(self, t.float(max=2.5), "2.51", ERR_ENVCAGE_RANGE)

    def test_min_greater_than_max_is_schema_error(self):
        assert_schema_error(self, t.float, min=3.0, max=2.0)

    def test_nonfinite_schema_min_rejected(self):
        assert_schema_error(self, t.float, min=float("nan"))

    def test_large_decimal_overflow_rejected(self):
        assert_parse_invalid(self, t.float(), "9" * 400 + ".0", ERR_ENVCAGE_RANGE)

    def test_negative_zero_is_finite_decimal_input(self):
        value = t.float().parse("-0.0")
        self.assertEqual(0.0, value)
        self.assertEqual(-1.0, math.copysign(1.0, value))

    def test_trailing_lf_is_rejected(self):
        assert_parse_invalid(self, t.float(), "1.5\n", ERR_ENVCAGE_TYPE)


add_matrix(
    FloatValidatorTests,
    "float_valid",
    [
        ("0", 0.0),
        ("1", 1.0),
        ("-1", -1.0),
        ("+1", 1.0),
        ("0.5", 0.5),
        (".5", 0.5),
        ("5.0", 5.0),
        ("-0.25", -0.25),
        ("+000.50", 0.5),
        ("9007199254740992.0", 9007199254740992.0),
    ],
    float_valid_body,
)

add_matrix(
    FloatValidatorTests,
    "float_invalid",
    [
        "",
        ".",
        "+",
        "-",
        "1.",
        "1e3",
        "1E-3",
        "NaN",
        "nan",
        "Infinity",
        "-Infinity",
        "inf",
        "0x1.0p0",
        " 1",
        "1 ",
        "1,0",
        "1_0",
        ".e3",
        "..5",
        "+-.5",
        "1.2.3",
        "١.٥",
    ],
    float_invalid_body,
)


class PortValidatorTests(unittest.TestCase):
    def test_default_output_accepts_boundary_one(self):
        self.assertEqual(1, t.port().parse_output(1))

    def test_default_output_accepts_boundary_max(self):
        self.assertEqual(65535, t.port().parse_output(65535))

    def test_default_output_rejects_bool(self):
        with self.assertRaises(ValidationFailure):
            t.port().parse_output(True)

    def test_default_output_rejects_zero(self):
        with self.assertRaises(ValidationFailure):
            t.port().parse_output(0)

    def test_trailing_lf_is_rejected(self):
        assert_parse_invalid(self, t.port(), "80\n", ERR_ENVCAGE_TYPE)


add_matrix(
    PortValidatorTests,
    "port_valid",
    [("1", 1), ("80", 80), ("443", 443), ("65535", 65535)],
    port_valid_body,
)

add_matrix(
    PortValidatorTests,
    "port_invalid",
    [
        "0",
        "65536",
        "-1",
        "+1",
        "",
        "80x",
        "0x50",
        "1e2",
        " 80",
        "80 ",
        "0080x",
        "00080",
        "080",
        "٨٠",
        "999999999999999999999999999",
        "1.0",
    ],
    port_invalid_body,
)


class StringValidatorTests(unittest.TestCase):
    def test_plain_string_roundtrip(self):
        self.assertEqual("abc", t.str().parse("abc"))

    def test_empty_allowed_by_default(self):
        self.assertEqual("", t.str().parse(""))

    def test_empty_rejected_when_disabled(self):
        assert_parse_invalid(self, t.str(allow_empty=False), "")

    def test_min_length_boundary(self):
        self.assertEqual("ab", t.str(min_length=2).parse("ab"))

    def test_min_length_reject(self):
        assert_parse_invalid(self, t.str(min_length=2), "a")

    def test_max_length_boundary(self):
        self.assertEqual("ab", t.str(max_length=2).parse("ab"))

    def test_max_length_zero_schema_is_allowed(self):
        self.assertEqual("", t.str(max_length=0).parse(""))

    def test_max_length_reject(self):
        assert_parse_invalid(self, t.str(max_length=2), "abc")

    def test_min_greater_than_max_schema_error(self):
        assert_schema_error(self, t.str, min_length=3, max_length=2)

    def test_trim_spaces(self):
        self.assertEqual("abc", t.str(trim=True).parse("  abc  "))

    def test_trim_unicode_whitespace(self):
        self.assertEqual("abc", t.str(trim=True).parse("\u00a0abc\u00a0"))

    def test_no_trim_preserves_spaces(self):
        self.assertEqual(" abc ", t.str().parse(" abc "))

    def test_pattern_search_match(self):
        self.assertEqual("abc123", t.str(pattern=r"[0-9]+").parse("abc123"))

    def test_pattern_search_reject(self):
        assert_parse_invalid(self, t.str(pattern=r"^[a-z]+$"), "abc123")

    def test_pattern_compiled_match(self):
        self.assertEqual("abc", t.str(pattern=re.compile(r"^[a-z]+$")).parse("abc"))

    def test_invalid_pattern_schema_error(self):
        assert_schema_error(self, t.str, pattern="[")

    def test_pattern_wrong_type_schema_error(self):
        assert_schema_error(self, t.str, pattern=123)

    def test_negative_min_schema_error(self):
        assert_schema_error(self, t.str, min_length=-1)

    def test_bool_allow_empty_schema_error(self):
        assert_schema_error(self, t.str, allow_empty=1)

    def test_default_output_rejects_non_string(self):
        with self.assertRaises(ValidationFailure):
            t.str().parse_output(12)

    def test_default_output_uses_same_rules(self):
        with self.assertRaises(ValidationFailure):
            t.str(min_length=3).parse_output("ab")


class SecretValidatorTests(unittest.TestCase):
    def test_returns_secretstr(self):
        value = t.secret().parse("a real enough secret")
        self.assertIsInstance(value, SecretStr)
        self.assertEqual("a real enough secret", value.reveal())

    def test_min_length_boundary(self):
        self.assertEqual("abcd", t.secret(min_length=4).parse("abcd").reveal())

    def test_min_length_reject(self):
        assert_parse_invalid(self, t.secret(min_length=4), "abc", ERR_ENVCAGE_SECRET)

    def test_max_length_boundary(self):
        self.assertEqual("abcd", t.secret(max_length=4, min_length=1).parse("abcd").reveal())

    def test_max_length_reject(self):
        assert_parse_invalid(self, t.secret(max_length=3, min_length=1), "abcd", ERR_ENVCAGE_SECRET)

    def test_min_greater_than_max_schema_error(self):
        assert_schema_error(self, t.secret, min_length=5, max_length=4)

    def test_default_output_accepts_secretstr(self):
        original = t.secret().parse("another real secret")
        self.assertEqual(original.reveal(), t.secret().parse_output(original).reveal())

    def test_default_output_rejects_nonstring(self):
        with self.assertRaises(ValidationFailure):
            t.secret().parse_output(42)


add_matrix(
    SecretValidatorTests,
    "secret_valid",
    [
        "correct horse battery staple",
        "a" + "b19x!z" * 5,
        "token with spaces inside",
        "unicode-secret-\u03c0\u03c0\u03c0\u03c0\u03c0",
        "1234567890abcdef",
        "x_y-z_with separators9",
    ],
    secret_valid_body,
)

add_matrix(
    SecretValidatorTests,
    "secret_invalid",
    [
        " secret value",
        "secret value ",
        "changeme",
        "change-me",
        "change_it",
        "secret",
        "password",
        "todo",
        "example",
        "sample",
        "your key here",
        "your-token-here",
        "your secret",
        "replace",
        "replace me",
        "placeholder",
        "redacted",
        "[redacted]",
        "none",
        "null",
        "aaaaaaaaaaaaaaaa",
        "!!!!!!!!!!!!",
    ],
    secret_invalid_body,
)


class UrlValidatorTests(unittest.TestCase):
    def test_default_output_rejects_nonstring(self):
        with self.assertRaises(ValidationFailure):
            t.url().parse_output(42)

    def test_require_https_accepts_https(self):
        self.assertEqual("https://example.com/", t.url(require_https=True).parse("https://example.com/"))

    def test_require_https_rejects_http(self):
        assert_parse_invalid(self, t.url(require_https=True), "http://example.com/", ERR_ENVCAGE_URL)

    def test_require_https_without_https_scheme_is_schema_error(self):
        assert_schema_error(self, t.url, allowed_schemes=["http"], require_https=True)

    def test_allowed_schemes_custom(self):
        self.assertEqual("ftp://example.com/file", t.url(allowed_schemes=["ftp"]).parse("ftp://example.com/file"))

    def test_allowed_schemes_accepts_colon_form(self):
        self.assertEqual("https://example.com/", t.url(allowed_schemes=["https:"]).parse("https://example.com/"))

    def test_empty_allowed_schemes_schema_error(self):
        assert_schema_error(self, t.url, allowed_schemes=[])

    def test_allowed_schemes_string_schema_error(self):
        assert_schema_error(self, t.url, allowed_schemes="https")

    def test_disallow_credentials_rejects_userinfo(self):
        assert_parse_invalid(self, t.url(disallow_credentials=True), "https://user:pass@example.com/", ERR_ENVCAGE_URL)

    def test_disallow_credentials_rejects_empty_userinfo_marker(self):
        assert_parse_invalid(self, t.url(disallow_credentials=True), "https://@example.com/", ERR_ENVCAGE_URL)

    def test_credentials_allowed_by_default(self):
        self.assertEqual("https://user:pass@example.com/", t.url().parse("https://user:pass@example.com/"))

    def test_allowed_host_exact(self):
        validator = t.url(allowed_hosts=["example.com"])
        self.assertEqual("https://example.com/", validator.parse("https://example.com/"))

    def test_allowed_host_exact_case_insensitive(self):
        validator = t.url(allowed_hosts=["EXAMPLE.com"])
        self.assertEqual("https://example.com/", validator.parse("https://example.com/"))

    def test_allowed_host_exact_rejects_subdomain(self):
        assert_parse_invalid(self, t.url(allowed_hosts=["example.com"]), "https://api.example.com/", ERR_ENVCAGE_URL)

    def test_allowed_host_exact_rejects_suffix_trick(self):
        assert_parse_invalid(self, t.url(allowed_hosts=["example.com"]), "https://example.com.evil.test/", ERR_ENVCAGE_URL)

    def test_allowed_host_exact_rejects_prefix_trick(self):
        assert_parse_invalid(self, t.url(allowed_hosts=["example.com"]), "https://evil-example.com/", ERR_ENVCAGE_URL)

    def test_wildcard_accepts_subdomain(self):
        validator = t.url(allowed_hosts=["*.example.com"])
        self.assertEqual("https://api.example.com/", validator.parse("https://api.example.com/"))

    def test_wildcard_accepts_deep_subdomain(self):
        validator = t.url(allowed_hosts=["*.example.com"])
        self.assertEqual("https://a.b.example.com/", validator.parse("https://a.b.example.com/"))

    def test_wildcard_rejects_bare_domain(self):
        assert_parse_invalid(self, t.url(allowed_hosts=["*.example.com"]), "https://example.com/", ERR_ENVCAGE_URL)

    def test_wildcard_rejects_dotless_suffix(self):
        assert_parse_invalid(self, t.url(allowed_hosts=["*.example.com"]), "https://notexample.com/", ERR_ENVCAGE_URL)

    def test_bad_wildcard_schema_error(self):
        assert_schema_error(self, t.url, allowed_hosts=["bad*example.com"])

    def test_invalid_ipv6_is_clean_validation_failure(self):
        assert_parse_invalid(self, t.url(), "https://[::1", ERR_ENVCAGE_URL)

    def test_invalid_port_is_clean_validation_failure(self):
        assert_parse_invalid(self, t.url(), "https://example.com:99999/", ERR_ENVCAGE_URL)

    def test_nonnumeric_port_is_clean_validation_failure(self):
        assert_parse_invalid(self, t.url(), "https://example.com:abc/", ERR_ENVCAGE_URL)


add_matrix(
    UrlValidatorTests,
    "url_valid",
    [
        "https://example.com/",
        "http://example.com/path?q=1#frag",
        "https://127.0.0.1:8080/",
        "https://[::1]/",
        "https://example.com/%20",
        "https://example.com/%2f%2A",
        "https://example.com",
    ],
    url_valid_body,
)

add_matrix(
    UrlValidatorTests,
    "url_invalid",
    [
        "",
        "example.com",
        "//example.com",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "data:text/plain,hello",
        "ftp://example.com/",
        "https://",
        "https:///path",
        " https://example.com/",
        "https://example.com/ ",
        "https://exa mple.com/",
        "https://example.com/\t",
        "https:\\example.com\\",
        "http://[::1",
        "https://exa\x01mple.com/",
        "https://example.com/\x7f",
        "https://example.com/\u200b",
        "https://example.com/\ud800",
        "https://example.com/%",
        "https://example.com/%2",
        "https://example.com/%zz",
        "https://example.com/%u0041",
    ],
    url_invalid_body,
)


class EnumValidatorTests(unittest.TestCase):
    def test_exact_match(self):
        self.assertEqual("prod", t.enum(["dev", "prod"]).parse("prod"))

    def test_case_sensitive_rejects_case_variant(self):
        assert_parse_invalid(self, t.enum(["prod"]), "PROD", ERR_ENVCAGE_TYPE)

    def test_case_insensitive_returns_canonical_value(self):
        self.assertEqual("Prod", t.enum(["Prod"], case_sensitive=False).parse("pRoD"))

    def test_empty_enum_schema_error(self):
        assert_schema_error(self, t.enum, [])

    def test_string_input_schema_error(self):
        assert_schema_error(self, t.enum, "prod")

    def test_empty_value_schema_error(self):
        assert_schema_error(self, t.enum, [""])

    def test_nonstring_value_schema_error(self):
        assert_schema_error(self, t.enum, ["prod", 1])

    def test_duplicate_value_schema_error(self):
        assert_schema_error(self, t.enum, ["prod", "prod"])

    def test_duplicate_case_insensitive_schema_error(self):
        assert_schema_error(self, t.enum, ["prod", "PROD"], case_sensitive=False)

    def test_default_output_rejects_nonstring(self):
        with self.assertRaises(ValidationFailure):
            t.enum(["prod"]).parse_output(1)


class JsonValidatorTests(unittest.TestCase):
    def test_object_parse(self):
        self.assertEqual({"a": [1, True, None]}, t.json().parse('{"a":[1,true,null]}'))

    def test_scalar_parse(self):
        self.assertEqual(True, t.json().parse("true"))

    def test_depth_preflight_rejects_before_parse(self):
        raw = "[" * 40 + "0" + "]" * 40
        assert_parse_invalid(self, t.json(max_depth=32), raw, ERR_ENVCAGE_JSON)

    def test_depth_boundary_accepts(self):
        raw = "[" * 31 + "0" + "]" * 31
        value = t.json(max_depth=32).parse(raw)
        for _ in range(31):
            value = value[0]
        self.assertEqual(0, value)

    def test_braces_inside_strings_do_not_count_depth(self):
        raw = '{"text":"{{{{[[[[","a":1}'
        self.assertEqual("{{{{[[[[", t.json(max_depth=2).parse(raw)["text"])

    def test_duplicate_top_level_key_rejected(self):
        assert_parse_invalid(self, t.json(), '{"a":1,"a":2}', ERR_ENVCAGE_JSON)

    def test_duplicate_nested_key_rejected(self):
        assert_parse_invalid(self, t.json(), '{"outer":{"a":1,"a":2}}', ERR_ENVCAGE_JSON)

    def test_duplicate_array_object_key_rejected(self):
        assert_parse_invalid(self, t.json(), '[{"a":1,"a":2}]', ERR_ENVCAGE_JSON)

    def test_unicode_escape_duplicate_key_rejected(self):
        assert_parse_invalid(self, t.json(), '{"a":1,"\\u0061":2}', ERR_ENVCAGE_JSON)

    def test_nan_rejected(self):
        assert_parse_invalid(self, t.json(), "NaN", ERR_ENVCAGE_JSON)

    def test_infinity_rejected(self):
        assert_parse_invalid(self, t.json(), "Infinity", ERR_ENVCAGE_JSON)

    def test_negative_infinity_rejected(self):
        assert_parse_invalid(self, t.json(), "-Infinity", ERR_ENVCAGE_JSON)

    def test_numeric_overflow_rejected(self):
        assert_parse_invalid(self, t.json(), "1e999", ERR_ENVCAGE_JSON)

    def test_malformed_json_rejected(self):
        assert_parse_invalid(self, t.json(), '{"a":', ERR_ENVCAGE_JSON)

    def test_trailing_junk_rejected(self):
        assert_parse_invalid(self, t.json(), '{"a":1} junk', ERR_ENVCAGE_JSON)

    def test_reserved_proto_key_rejected(self):
        assert_parse_invalid(self, t.json(), '{"__proto__":1}', ERR_ENVCAGE_JSON)

    def test_reserved_constructor_key_rejected(self):
        assert_parse_invalid(self, t.json(), '{"constructor":1}', ERR_ENVCAGE_JSON)

    def test_reserved_keys_can_be_explicitly_allowed(self):
        self.assertEqual({"__proto__": 1}, t.json(block_reserved_keys=False).parse('{"__proto__":1}'))

    def test_configured_forbidden_key_rejected(self):
        assert_parse_invalid(self, t.json(forbidden_keys=["database.url"]), '{"database.url":"x"}', ERR_ENVCAGE_JSON)

    def test_configured_forbidden_nested_key_rejected(self):
        assert_parse_invalid(self, t.json(forbidden_keys=["danger"]), '{"safe":{"danger":1}}', ERR_ENVCAGE_JSON)

    def test_forbidden_key_schema_validation(self):
        assert_schema_error(self, t.json, forbidden_keys=[""])

    def test_max_depth_schema_validation(self):
        assert_schema_error(self, t.json, max_depth=0)

    def test_max_depth_above_limit_schema_validation(self):
        assert_schema_error(self, t.json, max_depth=513)

    def test_default_output_clones_mutable_input(self):
        source = {"a": [1]}
        output = t.json().parse_output(source)
        source["a"].append(2)
        self.assertEqual({"a": [1]}, output)

    def test_default_output_rejects_repeated_object_graph(self):
        shared = []
        with self.assertRaises(ValidationFailure):
            t.json().parse_output({"a": shared, "b": shared})

    def test_default_output_rejects_cycle(self):
        value = []
        value.append(value)
        with self.assertRaises(ValidationFailure):
            t.json().parse_output(value)

    def test_default_output_rejects_nonfinite(self):
        with self.assertRaises(ValidationFailure):
            t.json().parse_output({"x": math.inf})

    def test_default_output_rejects_nonstring_key(self):
        with self.assertRaises(ValidationFailure):
            t.json().parse_output({1: "x"})

    def test_default_output_rejects_dict_subclass(self):
        class CustomDict(dict):
            pass

        with self.assertRaises(ValidationFailure):
            t.json().parse_output(CustomDict({"x": 1}))

    def test_lone_surrogate_string_rejected(self):
        with self.assertRaises(ValidationFailure):
            t.json().parse_output({"x": "\ud800"})

    def test_lone_surrogate_key_rejected(self):
        with self.assertRaises(ValidationFailure):
            t.json().parse_output({"\ud800": "x"})


class CsvValidatorTests(unittest.TestCase):
    def test_basic_csv(self):
        self.assertEqual(("a", "b", "c"), t.csv().parse("a,b,c"))

    def test_trim_default(self):
        self.assertEqual(("a", "b"), t.csv().parse(" a , b "))

    def test_trim_disabled(self):
        self.assertEqual((" a ", " b "), t.csv(trim=False).parse(" a , b "))

    def test_empty_item_rejected_by_default(self):
        assert_parse_invalid(self, t.csv(), "a,,b", ERR_ENVCAGE_CSV)

    def test_empty_item_allowed(self):
        self.assertEqual(("a", "", "b"), t.csv(allow_empty=True).parse("a,,b"))

    def test_unique_rejects_duplicate(self):
        assert_parse_invalid(self, t.csv(unique=True), "a,b,a", ERR_ENVCAGE_CSV)

    def test_unique_accepts_distinct(self):
        self.assertEqual(("a", "b"), t.csv(unique=True).parse("a,b"))

    def test_min_items_boundary(self):
        self.assertEqual(("a", "b"), t.csv(min_items=2).parse("a,b"))

    def test_min_items_reject(self):
        assert_parse_invalid(self, t.csv(min_items=2), "a", ERR_ENVCAGE_CSV)

    def test_max_items_boundary(self):
        self.assertEqual(("a", "b"), t.csv(max_items=2).parse("a,b"))

    def test_max_items_reject(self):
        assert_parse_invalid(self, t.csv(max_items=2), "a,b,c", ERR_ENVCAGE_CSV)

    def test_max_items_zero_schema_allowed(self):
        self.assertEqual((), t.csv(max_items=0).parse_output([]))

    def test_min_greater_than_max_schema_error(self):
        assert_schema_error(self, t.csv, min_items=3, max_items=2)

    def test_default_output_rejects_string(self):
        with self.assertRaises(ValidationFailure):
            t.csv().parse_output("a,b")

    def test_default_output_rejects_nonstring_item(self):
        with self.assertRaises(ValidationFailure):
            t.csv().parse_output(["a", 1])

    def test_default_output_returns_tuple(self):
        self.assertEqual(("a",), t.csv().parse_output(["a"]))

    def test_duplicate_whitespace_items_rejected_when_unique(self):
        assert_parse_invalid(self, t.csv(unique=True), " a ,a", ERR_ENVCAGE_CSV)


class DurationValidatorTests(unittest.TestCase):
    def test_bare_milliseconds(self):
        self.assertEqual(250, t.duration_ms().parse("250"))

    def test_compound_duration(self):
        self.assertEqual(5400000, t.duration_ms().parse("1h 30m"))

    def test_repeated_ascii_spaces_accepted(self):
        self.assertEqual(5400000, t.duration_ms().parse("1h  30m"))

    def test_nbsp_separator_rejected(self):
        assert_parse_invalid(self, t.duration_ms(), "1h\u00a030m", ERR_ENVCAGE_DURATION)

    def test_unicode_space_separator_rejected(self):
        assert_parse_invalid(self, t.duration_ms(), "1h\u200330m", ERR_ENVCAGE_DURATION)

    def test_embedded_lf_before_separator_rejected(self):
        assert_parse_invalid(self, t.duration_ms(), "1s\n 30m", ERR_ENVCAGE_DURATION)

    def test_uppercase_units_accepted(self):
        self.assertEqual(1500, t.duration_ms().parse("1S 500MS"))

    def test_fractional_seconds_exact(self):
        self.assertEqual(100, t.duration_ms().parse("0.1s"))

    def test_fractional_seconds_inexact_rejected(self):
        assert_parse_invalid(self, t.duration_ms(), "0.0001s", ERR_ENVCAGE_DURATION)

    def test_repeated_unit_rejected(self):
        assert_parse_invalid(self, t.duration_ms(), "1s 2S", ERR_ENVCAGE_DURATION)

    def test_min_boundary(self):
        self.assertEqual(5, t.duration_ms(min=5).parse("5ms"))

    def test_min_reject(self):
        assert_parse_invalid(self, t.duration_ms(min=5), "4ms", ERR_ENVCAGE_RANGE)

    def test_max_boundary(self):
        self.assertEqual(5, t.duration_ms(max=5).parse("5ms"))

    def test_max_reject(self):
        assert_parse_invalid(self, t.duration_ms(max=5), "6ms", ERR_ENVCAGE_RANGE)

    def test_min_greater_than_max_schema_error(self):
        assert_schema_error(self, t.duration_ms, min=6, max=5)

    def test_negative_min_schema_error(self):
        assert_schema_error(self, t.duration_ms, min=-1)

    def test_default_output_rejects_bool(self):
        with self.assertRaises(ValidationFailure):
            t.duration_ms().parse_output(True)

    def test_default_output_rejects_float(self):
        with self.assertRaises(ValidationFailure):
            t.duration_ms().parse_output(1.0)


add_matrix(
    DurationValidatorTests,
    "duration_valid",
    [
        ("1ms", 1),
        ("1s", 1000),
        ("1m", 60000),
        ("1h", 3600000),
        ("1d", 86400000),
        ("2d 3h", 2 * 86400000 + 3 * 3600000),
        ("1.5s", 1500),
        ("0.5m", 30000),
        ("10", 10),
        ("00010ms", 10),
    ],
    duration_valid_body,
)

add_matrix(
    DurationValidatorTests,
    "duration_invalid",
    [
        "",
        " 1s",
        "1s ",
        "+1s",
        "-1s",
        "1x",
        "1 s",
        "1.0.0s",
        "1e3ms",
        "ms",
        "s",
        "1s\t30m",
        "1s\n30m",
        "1s  30m  ",
        "١s",
        "0x10ms",
        "1__s",
        "1ss",
        "1ms 1ms",
    ],
    duration_invalid_body,
)


class HugeNumericInputTests(unittest.TestCase):
    def test_huge_port_digit_string_is_clean_validation_failure(self):
        assert_parse_invalid(self, t.port(), "9" * 5000, ERR_ENVCAGE_RANGE)

    def test_huge_bare_duration_digit_string_is_clean_validation_failure(self):
        assert_parse_invalid(self, t.duration_ms(), "9" * 5000, ERR_ENVCAGE_RANGE)

    def test_huge_unit_duration_digit_string_is_clean_validation_failure(self):
        assert_parse_invalid(self, t.duration_ms(), "9" * 5000 + "ms", ERR_ENVCAGE_RANGE)

    def test_huge_decimal_duration_digit_string_is_clean_validation_failure(self):
        assert_parse_invalid(self, t.duration_ms(), "9" * 5000 + ".0s", ERR_ENVCAGE_RANGE)


class ValidatorFactorySurfaceTests(unittest.TestCase):
    def test_factory_has_every_required_name(self):
        for name in ("str", "secret", "bool", "int", "float", "port", "url", "enum", "json", "csv", "duration_ms"):
            self.assertTrue(callable(getattr(t, name)))

    def test_factory_is_immutable(self):
        with self.assertRaises(AttributeError):
            t.str = None

    def test_validator_repr_hides_parse_closure(self):
        text = repr(t.secret())
        self.assertIn("secret", text)
        self.assertNotIn("correct horse", text)

    def test_validator_kinds(self):
        expected = {
            "str": t.str(),
            "secret": t.secret(),
            "bool": t.bool(),
            "int": t.int(),
            "float": t.float(),
            "port": t.port(),
            "url": t.url(),
            "enum": t.enum(["a"]),
            "json": t.json(),
            "csv": t.csv(),
            "duration_ms": t.duration_ms(),
        }
        for kind, validator in expected.items():
            self.assertEqual(kind, validator.kind)


if __name__ == "__main__":
    unittest.main()
