"""define_env, immutability, error aggregation, and transport safety tests."""

from __future__ import annotations

import copy
import os
import pickle
import unittest
from collections.abc import Mapping
from types import MappingProxyType

from pyenvcage import EnvCageError, EnvConfig, SecretStr, deep_freeze, define_env, t
from pyenvcage.errors import (
    ERR_ENVCAGE_CONTROL_CHARACTER,
    ERR_ENVCAGE_INVALID_INPUT,
    ERR_ENVCAGE_LIMIT_EXCEEDED,
    ERR_ENVCAGE_MISSING,
    ERR_ENVCAGE_NULL_BYTE,
    ERR_ENVCAGE_PROTOTYPE_KEY,
    ERR_ENVCAGE_SCHEMA,
    ERR_ENVCAGE_TYPE,
    ERR_ENVCAGE_UNKNOWN_KEY,
    ERR_ENVCAGE_VALIDATION,
)


class DefineEnvBasicTests(unittest.TestCase):
    def test_basic_config_values(self):
        config = define_env(
            {"PORT": t.port(), "DEBUG": t.bool(), "NAME": t.str()},
            {"PORT": "8080", "DEBUG": "true", "NAME": "service"},
        )
        self.assertEqual(8080, config["PORT"])
        self.assertIs(True, config["DEBUG"])
        self.assertEqual("service", config["NAME"])

    def test_returns_envconfig_mapping(self):
        config = define_env({"A": t.str()}, {"A": "x"})
        self.assertIsInstance(config, EnvConfig)
        self.assertIsInstance(config, Mapping)
        self.assertEqual(["A"], list(config))
        self.assertEqual(1, len(config))
        self.assertEqual({"A": "x"}, dict(config.items()))

    def test_mapping_equality(self):
        config = define_env({"A": t.str()}, {"A": "x"})
        self.assertEqual({"A": "x"}, config)

    def test_missing_required_is_aggregated(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str(), "B": t.int(), "C": t.bool()}, {})
        error = caught.exception
        self.assertEqual(ERR_ENVCAGE_VALIDATION, error.code)
        self.assertEqual(3, len(error.issues))
        self.assertEqual(["A", "B", "C"], [issue["key"] for issue in error.issues])
        self.assertTrue(all(issue["code"] == ERR_ENVCAGE_MISSING for issue in error.issues))

    def test_multiple_invalid_values_are_aggregated(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.int(), "B": t.bool(), "C": t.port()}, {"A": "x", "B": "maybe", "C": "0"})
        self.assertEqual(["A", "B", "C"], [issue["key"] for issue in caught.exception.issues])

    def test_optional_absent_is_omitted(self):
        config = define_env({"A": t.str().optional()}, {})
        self.assertNotIn("A", config)
        self.assertEqual(0, len(config))

    def test_optional_present_is_parsed(self):
        config = define_env({"A": t.int().optional()}, {"A": "2"})
        self.assertEqual(2, config["A"])

    def test_string_default_is_used(self):
        config = define_env({"A": t.int().default("42")}, {})
        self.assertEqual(42, config["A"])

    def test_typed_default_is_used(self):
        config = define_env({"A": t.bool().default(False)}, {})
        self.assertIs(False, config["A"])

    def test_csv_default_returns_immutable_tuple(self):
        config = define_env({"A": t.csv().default(["x", "y"])}, {})
        self.assertEqual(("x", "y"), config["A"])

    def test_invalid_default_is_validation_issue(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.int().default("not-an-int")}, {})
        self.assertEqual(1, len(caught.exception.issues))
        self.assertEqual("A", caught.exception.issues[0]["key"])
        self.assertIn("invalid default", caught.exception.issues[0]["reason"])

    def test_environment_value_wins_over_default(self):
        config = define_env({"A": t.int().default("42")}, {"A": "7"})
        self.assertEqual(7, config["A"])

    def test_source_none_reads_os_environ(self):
        key = "PYENVCAGE_TEST_SOURCE_NONE"
        old = os.environ.get(key)
        os.environ[key] = "yes"
        try:
            config = define_env({key: t.bool()})
        finally:
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old
        self.assertIs(True, config[key])

    def test_source_must_be_mapping(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, source=object())
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)

    def test_schema_must_be_mapping(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env([], {})
        self.assertEqual(ERR_ENVCAGE_SCHEMA, caught.exception.code)

    def test_schema_value_must_be_validator(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": str}, {"A": "x"})
        self.assertEqual(ERR_ENVCAGE_SCHEMA, caught.exception.code)

    def test_strict_must_be_boolean(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x"}, strict=1)
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)

    def test_max_value_length_must_be_positive_integer(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x"}, max_value_length=0)
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)

    def test_bool_max_value_length_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x"}, max_value_length=True)
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)


class DefineEnvStrictTests(unittest.TestCase):
    def test_strict_rejects_unknown_variable(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x", "EXTRA": "y"}, strict=True)
        self.assertEqual(ERR_ENVCAGE_UNKNOWN_KEY, caught.exception.issues[0]["code"])
        self.assertEqual("EXTRA", caught.exception.issues[0]["key"])

    def test_strict_unknown_variables_sorted(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x", "Z": "1", "M": "2"}, strict=True)
        self.assertEqual(["M", "Z"], [issue["key"] for issue in caught.exception.issues])

    def test_nonstrict_ignores_unknown_variable(self):
        config = define_env({"A": t.str()}, {"A": "x", "EXTRA": "y"})
        self.assertEqual({"A": "x"}, dict(config.items()))

    def test_strict_aggregates_unknown_and_invalid_declared(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.int()}, {"A": "x", "EXTRA": "y"}, strict=True)
        self.assertEqual(["EXTRA", "A"], [issue["key"] for issue in caught.exception.issues])

    def test_strict_nonstring_source_key_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x", 1: "y"}, strict=True)
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)

    def test_nonstrict_nonstring_source_key_ignored(self):
        config = define_env({"A": t.str()}, {"A": "x", 1: "y"})
        self.assertEqual("x", config["A"])


class DefineEnvSchemaKeyTests(unittest.TestCase):
    def test_empty_schema_key_rejected(self):
        with self.assertRaises(EnvCageError):
            define_env({"": t.str()}, {})

    def test_lowercase_schema_key_accepted(self):
        config = define_env({"lower_NAME1": t.str()}, {"lower_NAME1": "x"})
        self.assertEqual("x", config["lower_NAME1"])

    def test_key_starting_with_digit_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"1A": t.str()}, {})
        self.assertEqual(ERR_ENVCAGE_SCHEMA, caught.exception.code)

    def test_key_with_dash_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A-B": t.str()}, {})
        self.assertEqual(ERR_ENVCAGE_SCHEMA, caught.exception.code)

    def test_key_with_unicode_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A\u00e9": t.str()}, {})
        self.assertEqual(ERR_ENVCAGE_SCHEMA, caught.exception.code)

    def test_key_over_256_chars_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A" * 257: t.str()}, {})
        self.assertEqual(ERR_ENVCAGE_SCHEMA, caught.exception.code)

    def test_reserved_proto_schema_key_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"__proto__": t.str()}, {})
        self.assertEqual(ERR_ENVCAGE_PROTOTYPE_KEY, caught.exception.code)

    def test_reserved_constructor_schema_key_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"constructor": t.str()}, {})
        self.assertEqual(ERR_ENVCAGE_PROTOTYPE_KEY, caught.exception.code)

    def test_reserved_prototype_schema_key_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"prototype": t.str()}, {})
        self.assertEqual(ERR_ENVCAGE_PROTOTYPE_KEY, caught.exception.code)


class RawTransportTests(unittest.TestCase):
    def test_nonstring_environment_value_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": 1})
        self.assertEqual(ERR_ENVCAGE_TYPE, caught.exception.issues[0]["code"])

    def test_none_environment_value_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": None})
        self.assertEqual(ERR_ENVCAGE_TYPE, caught.exception.issues[0]["code"])

    def test_max_value_length_boundary(self):
        config = define_env({"A": t.str()}, {"A": "x" * 5}, max_value_length=5)
        self.assertEqual("x" * 5, config["A"])

    def test_max_value_length_reject(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x" * 6}, max_value_length=5)
        self.assertEqual(ERR_ENVCAGE_LIMIT_EXCEEDED, caught.exception.issues[0]["code"])

    def test_null_byte_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x\x00y"})
        self.assertEqual(ERR_ENVCAGE_NULL_BYTE, caught.exception.issues[0]["code"])

    def test_c0_control_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x\x07y"})
        self.assertEqual(ERR_ENVCAGE_CONTROL_CHARACTER, caught.exception.issues[0]["code"])

    def test_c1_control_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x\x85y"})
        self.assertEqual(ERR_ENVCAGE_CONTROL_CHARACTER, caught.exception.issues[0]["code"])

    def test_zero_width_character_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x\u200by"})
        self.assertEqual(ERR_ENVCAGE_CONTROL_CHARACTER, caught.exception.issues[0]["code"])

    def test_zero_width_joiner_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x\u200dy"})
        self.assertEqual(ERR_ENVCAGE_CONTROL_CHARACTER, caught.exception.issues[0]["code"])

    def test_word_joiner_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x\u2060y"})
        self.assertEqual(ERR_ENVCAGE_CONTROL_CHARACTER, caught.exception.issues[0]["code"])

    def test_bidi_control_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x\u202ey"})
        self.assertEqual(ERR_ENVCAGE_CONTROL_CHARACTER, caught.exception.issues[0]["code"])

    def test_lone_surrogate_rejected_at_transport(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x\ud800y"})
        self.assertEqual(ERR_ENVCAGE_CONTROL_CHARACTER, caught.exception.issues[0]["code"])

    def test_tab_rejected_for_single_line(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x\ty"})
        self.assertEqual(ERR_ENVCAGE_CONTROL_CHARACTER, caught.exception.issues[0]["code"])

    def test_newline_rejected_for_single_line(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.str()}, {"A": "x\ny"})
        self.assertEqual(ERR_ENVCAGE_CONTROL_CHARACTER, caught.exception.issues[0]["code"])

    def test_multiline_validator_allows_newline_and_tab(self):
        config = define_env({"A": t.str(multiline=True)}, {"A": "x\ny\tz"})
        self.assertEqual("x\ny\tz", config["A"])

    def test_nbsp_is_not_structural_or_control_for_values(self):
        config = define_env({"A": t.str()}, {"A": "x\u00a0y"})
        self.assertEqual("x\u00a0y", config["A"])


class ImmutabilityAndSecretTests(unittest.TestCase):
    def test_config_mapping_cannot_be_replaced_by_assignment(self):
        config = define_env({"A": t.str()}, {"A": "x"})
        with self.assertRaises(TypeError):
            config["A"] = "y"

    def test_config_attributes_are_immutable(self):
        config = define_env({"A": t.str()}, {"A": "x"})
        with self.assertRaises(AttributeError):
            config.other = "y"

    def test_json_nested_mapping_is_immutable(self):
        config = define_env({"J": t.json()}, {"J": '{"a":{"b":1}}'})
        self.assertIsInstance(config["J"], MappingProxyType)
        with self.assertRaises(TypeError):
            config["J"]["a"] = {"b": 2}

    def test_json_array_becomes_tuple(self):
        config = define_env({"J": t.json()}, {"J": '{"a":[1,2]}'})
        self.assertEqual((1, 2), config["J"]["a"])

    def test_deep_freeze_turns_sets_into_frozensets(self):
        frozen = deep_freeze({"items": {1, 2}, "already": frozenset((3,))})
        self.assertIsInstance(frozen["items"], frozenset)
        self.assertIsInstance(frozen["already"], frozenset)
        self.assertEqual(frozenset((1, 2)), frozen["items"])

    def test_deep_freeze_turns_bytearray_into_bytes(self):
        source = bytearray(b"abc")
        frozen = deep_freeze({"payload": source})
        self.assertEqual(b"abc", frozen["payload"])
        self.assertIsInstance(frozen["payload"], bytes)

    def test_json_default_mutation_does_not_leak_into_config(self):
        source = {"a": [1]}
        config = define_env({"J": t.json().default(source)}, {})
        source["a"].append(2)
        self.assertEqual((1,), config["J"]["a"])

    def test_secret_repr_is_masked(self):
        secret = SecretStr("a very secret value")
        self.assertEqual("[REDACTED]", repr(secret))
        self.assertEqual("[REDACTED]", str(secret))
        self.assertEqual("[REDACTED]", format(secret, ""))

    def test_secret_format_width_never_reveals(self):
        secret = SecretStr("a very secret value")
        rendered = format(secret, ">20")
        self.assertIn("[REDACTED]", rendered)
        self.assertNotIn("very secret", rendered)

    def test_secret_copy_returns_same_masked_object(self):
        secret = SecretStr("a very secret value")
        self.assertIs(secret, copy.copy(secret))
        self.assertIs(secret, copy.deepcopy(secret))

    def test_secret_pickle_rejected(self):
        secret = SecretStr("a very secret value")
        with self.assertRaises(TypeError):
            pickle.dumps(secret)

    def test_secret_rejects_lone_surrogate(self):
        with self.assertRaises(EnvCageError) as caught:
            SecretStr("secret value \ud800")
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)

    def test_config_repr_masks_secret(self):
        raw = "correct horse battery staple"
        config = define_env({"TOKEN": t.secret()}, {"TOKEN": raw})
        rendered = repr(config)
        self.assertIn("[REDACTED]", rendered)
        self.assertNotIn(raw, rendered)

    def test_error_does_not_echo_invalid_secret_value(self):
        raw = "supersecretinvalidinput"
        with self.assertRaises(EnvCageError) as caught:
            define_env({"TOKEN": t.secret(min_length=40)}, {"TOKEN": raw})
        self.assertNotIn(raw, str(caught.exception))
        self.assertNotIn(raw, repr(caught.exception.issues))

    def test_error_does_not_echo_rejected_long_value(self):
        raw = "attacker-controlled-value-123456789"
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.int()}, {"A": raw})
        self.assertNotIn(raw, str(caught.exception))

    def test_registered_secret_wrappers_are_not_raw_strings(self):
        raw = "correct horse battery staple"
        config = define_env({"TOKEN": t.secret()}, {"TOKEN": raw})
        wrappers = config.registered_secrets()
        self.assertEqual(1, len(wrappers))
        self.assertIsInstance(wrappers[0], SecretStr)
        self.assertNotIn(raw, repr(wrappers))


class ErrorShapeTests(unittest.TestCase):
    def test_issues_are_immutable_tuple_entries(self):
        with self.assertRaises(EnvCageError) as caught:
            define_env({"A": t.int()}, {"A": "x"})
        issues = caught.exception.issues
        self.assertIsInstance(issues, tuple)
        self.assertIsInstance(issues[0], MappingProxyType)
        with self.assertRaises(TypeError):
            issues[0]["key"] = "B"

    def test_malformed_issue_entries_are_sanitized(self):
        error = EnvCageError("X", "reason", issues=[None, 3, {"key": "A", "code": "C", "reason": "R"}])
        self.assertEqual(3, len(error.issues))
        self.assertEqual("A", error.issues[2]["key"])
        self.assertEqual("C", error.issues[2]["code"])

    def test_error_control_characters_are_sanitized(self):
        error = EnvCageError("X", "one\ntwo\x00\u200b")
        self.assertNotIn("\n", error.reason)
        self.assertNotIn("\x00", error.reason)
        self.assertNotIn("\u200b", error.reason)

    def test_error_surrogates_are_sanitized(self):
        error = EnvCageError("X", "one\ud800two")
        self.assertNotIn("\ud800", error.reason)

    def test_error_to_dict_shape(self):
        error = EnvCageError("X", "reason", issues=[{"key": "A"}])
        data = error.to_dict()
        self.assertEqual("X", data["code"])
        self.assertEqual("reason", data["reason"])
        self.assertEqual("A", data["issues"][0]["key"])

    def test_error_str_uses_code_prefix(self):
        error = EnvCageError("X", "reason")
        self.assertEqual("X: reason", str(error))


if __name__ == "__main__":
    unittest.main()
