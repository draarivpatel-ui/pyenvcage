"""Secret redaction, encoding coverage, circular safety, and snapshot tests."""

from __future__ import annotations

import base64
import copy
import unittest
from types import MappingProxyType
from urllib.parse import quote, quote_plus

from pyenvcage import EnvCageError, SecretStr, define_env, redact, redact_object, redact_string, safe_snapshot, t

SECRET = "correct horse battery staple"


def make_config(secret=SECRET):
    return define_env({"TOKEN": t.secret()}, {"TOKEN": secret})


def mixed_hex_percent_encoding(encoded):
    output = []
    index = 0
    while index < len(encoded):
        if encoded[index] == "%" and index + 2 < len(encoded):
            first = encoded[index + 1]
            second = encoded[index + 2]
            output.append("%" + first.lower() + second.upper())
            index += 3
        else:
            output.append(encoded[index])
            index += 1
    return "".join(output)


class TextRedactionTests(unittest.TestCase):
    def test_raw_secret_is_replaced(self):
        config = make_config()
        self.assertEqual("before [REDACTED] after", redact(config, "before " + SECRET + " after"))

    def test_every_occurrence_is_replaced(self):
        config = make_config()
        rendered = redact(config, SECRET + " and " + SECRET)
        self.assertEqual("[REDACTED] and [REDACTED]", rendered)

    def test_text_without_secret_is_unchanged(self):
        config = make_config()
        self.assertEqual("ordinary diagnostic", redact(config, "ordinary diagnostic"))

    def test_overlapping_secrets_use_longest_first(self):
        short = "abcdefgh12345678"
        long = short + "-extra"
        config = define_env({"SHORT": t.secret(), "LONG": t.secret()}, {"SHORT": short, "LONG": long})
        self.assertEqual("[REDACTED]", redact(config, long))

    def test_overlapping_short_secret_still_redacts_alone(self):
        short = "abcdefgh12345678"
        long = short + "-extra"
        config = define_env({"SHORT": t.secret(), "LONG": t.secret()}, {"SHORT": short, "LONG": long})
        self.assertEqual("[REDACTED]", redact(config, short))

    def test_url_encoded_uppercase_hex_is_replaced(self):
        secret = "a+b/c?=[] correct horse"
        config = make_config(secret)
        encoded = quote(secret, safe="!'()*-._~")
        self.assertEqual("x[REDACTED]y", redact(config, "x" + encoded + "y"))

    def test_url_encoded_mixed_hex_case_is_replaced(self):
        secret = "a+b/c?=[] correct horse"
        config = make_config(secret)
        encoded = quote(secret, safe="!'()*-._~")
        mixed = encoded.replace("%2B", "%2b").replace("%2F", "%2f")
        self.assertIn("%2b", mixed)
        self.assertIn("%2f", mixed)
        self.assertEqual("x[REDACTED]y", redact(config, "x" + mixed + "y"))

    def test_url_encoded_unicode_secret_is_replaced(self):
        secret = "unicode secret \u03c0\u03c0\u03c0\u03c0"
        config = make_config(secret)
        encoded = quote(secret, safe="!'()*-._~")
        self.assertEqual("[REDACTED]", redact(config, encoded))

    def test_quote_plus_space_form_is_replaced(self):
        config = make_config()
        encoded = quote_plus(SECRET, safe="!'()*-._~")
        self.assertIn("+", encoded)
        self.assertEqual("x[REDACTED]y", redact(config, "x" + encoded + "y"))

    def test_mixed_space_url_forms_are_replaced(self):
        config = make_config()
        mixed = "correct%20horse+battery+staple"
        self.assertEqual("[REDACTED]", redact(config, mixed))

    def test_raw_secret_in_bytes_is_replaced(self):
        config = make_config()
        self.assertEqual(b"x[REDACTED]y", redact(config, b"x" + SECRET.encode("utf-8") + b"y"))

    def test_url_encoded_secret_in_bytes_is_replaced(self):
        config = make_config()
        encoded = quote_plus(SECRET, safe="!'()*-._~").encode("ascii")
        self.assertEqual(b"[REDACTED]", redact(config, encoded))

    def test_base64_secret_in_bytes_is_replaced(self):
        config = make_config()
        encoded = base64.b64encode(SECRET.encode("utf-8"))
        self.assertEqual(b"[REDACTED]", redact(config, encoded))

    def test_bytearray_is_redacted_without_mutation(self):
        config = make_config()
        source = bytearray(SECRET.encode("utf-8"))
        rendered = redact(config, source)
        self.assertEqual(b"[REDACTED]", rendered)
        self.assertIsInstance(rendered, bytes)
        self.assertEqual(SECRET.encode("utf-8"), bytes(source))

    def test_unrelated_bytes_are_unchanged(self):
        config = make_config()
        self.assertEqual(b"ordinary diagnostic", redact(config, b"ordinary diagnostic"))

    def test_regex_metacharacters_in_secret_are_literal(self):
        secret = "a+b/c?=[]().$%^* correct"
        config = make_config(secret)
        encoded = quote(secret, safe="!'()*-._~")
        self.assertEqual("[REDACTED]", redact(config, secret))
        self.assertEqual("[REDACTED]", redact(config, encoded))
        self.assertEqual("aXb/c", redact(config, "aXb/c"))

    def test_base64_standard_form_is_replaced(self):
        config = make_config()
        encoded = base64.b64encode(SECRET.encode("utf-8")).decode("ascii")
        self.assertEqual("x[REDACTED]y", redact(config, "x" + encoded + "y"))

    def test_base64_unpadded_form_is_replaced(self):
        config = make_config()
        encoded = base64.b64encode(SECRET.encode("utf-8")).decode("ascii").rstrip("=")
        self.assertEqual("[REDACTED]", redact(config, encoded))

    def test_base64url_plus_sensitive_form_is_replaced(self):
        secret = "prefix-\u00be-suffix-padding"
        config = make_config(secret)
        standard = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        urlsafe = base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii")
        self.assertIn("+", standard)
        self.assertIn("-", urlsafe)
        self.assertEqual("[REDACTED]", redact(config, urlsafe))
        self.assertEqual("[REDACTED]", redact(config, urlsafe.rstrip("=")))

    def test_base64url_slash_sensitive_form_is_replaced(self):
        secret = "prefix-\u00bf-suffix-padding"
        config = make_config(secret)
        standard = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        urlsafe = base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii")
        self.assertIn("/", standard)
        self.assertIn("_", urlsafe)
        self.assertEqual("[REDACTED]", redact(config, urlsafe))
        self.assertEqual("[REDACTED]", redact(config, urlsafe.rstrip("=")))

    def test_short_secret_does_not_register_encoded_forms(self):
        secret = "abcdefg"
        config = define_env({"TOKEN": t.secret(min_length=1)}, {"TOKEN": secret})
        encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        self.assertEqual("[REDACTED]", redact(config, secret))
        self.assertEqual(encoded, redact(config, encoded))

    def test_unicode_secret_byte_length_controls_encoded_forms(self):
        secret = "\u00e9\u00e9\u00e0\u00e0"
        config = define_env({"TOKEN": t.secret(min_length=1)}, {"TOKEN": secret})
        encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        self.assertEqual("[REDACTED]", redact(config, encoded))

    def test_redact_string_requires_string(self):
        with self.assertRaises(EnvCageError):
            redact_string(make_config(), {})

    def test_redact_object_aliases_redact(self):
        config = make_config()
        self.assertEqual(redact(config, {"x": SECRET}), redact_object(config, {"x": SECRET}))


class ContainerRedactionTests(unittest.TestCase):
    def test_dict_values_and_keys_are_redacted(self):
        config = make_config()
        source = {SECRET: {"nested": SECRET}}
        rendered = redact(config, source)
        self.assertEqual({"[REDACTED]": {"nested": "[REDACTED]"}}, rendered)
        self.assertEqual({SECRET: {"nested": SECRET}}, source)

    def test_list_is_copied_and_redacted(self):
        config = make_config()
        source = [SECRET, "plain"]
        rendered = redact(config, source)
        self.assertEqual(["[REDACTED]", "plain"], rendered)
        self.assertIsNot(source, rendered)
        self.assertEqual(SECRET, source[0])

    def test_tuple_is_preserved_when_acyclic(self):
        config = make_config()
        rendered = redact(config, (SECRET, 1))
        self.assertEqual(("[REDACTED]", 1), rendered)
        self.assertIsInstance(rendered, tuple)

    def test_set_secret_wrapper_becomes_redacted_string(self):
        config = make_config()
        wrapper = config["TOKEN"]
        rendered = redact(config, {wrapper})
        self.assertEqual({"[REDACTED]"}, rendered)

    def test_frozenset_secret_wrapper_becomes_redacted_string(self):
        config = make_config()
        wrapper = config["TOKEN"]
        rendered = redact(config, frozenset((wrapper,)))
        self.assertEqual(frozenset(("[REDACTED]",)), rendered)

    def test_secretstr_value_becomes_redacted_string(self):
        config = make_config()
        self.assertEqual("[REDACTED]", redact(config, config["TOKEN"]))

    def test_circular_list_does_not_recurse_or_mutate(self):
        config = make_config()
        source = []
        source.append(source)
        source.append(SECRET)
        rendered = redact(config, source)
        self.assertIs(rendered[0], rendered)
        self.assertEqual("[REDACTED]", rendered[1])
        self.assertIs(source[0], source)
        self.assertEqual(SECRET, source[1])

    def test_circular_dict_does_not_recurse_or_mutate(self):
        config = make_config()
        source = {}
        source["self"] = source
        source["secret"] = SECRET
        rendered = redact(config, source)
        self.assertIs(rendered["self"], rendered)
        self.assertEqual("[REDACTED]", rendered["secret"])
        self.assertIs(source["self"], source)
        self.assertEqual(SECRET, source["secret"])

    def test_tuple_indirect_cycle_does_not_raise_or_leak(self):
        config = make_config()
        inner = []
        outer = (inner,)
        inner.append(outer)
        inner.append(SECRET)
        rendered = redact(config, outer)
        self.assertNotIn(SECRET, repr(rendered))

    def test_deeply_nested_secret_wrapper_is_registered_without_traversal_cap(self):
        secret = "deep secret value 123"
        wrapper = SecretStr(secret)
        root = current = {}
        for _ in range(10500):
            current["child"] = {}
            current = current["child"]
        current["secret"] = wrapper
        self.assertEqual("[REDACTED]", redact(root, secret))

    def test_shared_tuple_dag_is_redacted_without_exponential_rework(self):
        config = make_config()
        node = (SECRET,)
        for _ in range(60):
            node = (node, node)
        rendered = redact(config, node)
        current = rendered
        for _ in range(60):
            self.assertIsInstance(current, tuple)
            self.assertIs(current[0], current[1])
            current = current[0]
        self.assertEqual(("[REDACTED]",), current)

    def test_plain_object_attributes_are_redacted(self):
        class Holder:
            pass

        config = make_config()
        holder = Holder()
        holder.detail = SECRET
        holder.nested = {"token": SECRET}
        rendered = redact(config, holder)
        self.assertEqual("[REDACTED]", rendered.detail)
        self.assertEqual({"token": "[REDACTED]"}, rendered.nested)
        self.assertEqual(SECRET, holder.detail)

    def test_slotted_object_attributes_are_redacted(self):
        class SlottedHolder:
            __slots__ = ("detail", "nested")

        config = make_config()
        holder = SlottedHolder()
        holder.detail = SECRET
        holder.nested = {"token": SECRET}
        rendered = redact(config, holder)
        self.assertIsNot(rendered, holder)
        self.assertIsInstance(rendered, SlottedHolder)
        self.assertEqual("[REDACTED]", rendered.detail)
        self.assertEqual({"token": "[REDACTED]"}, rendered.nested)
        self.assertEqual(SECRET, holder.detail)

    def test_circular_slotted_object_is_redacted_without_recursion(self):
        class Node:
            __slots__ = ("child", "detail")

        config = make_config()
        node = Node()
        node.child = node
        node.detail = SECRET
        rendered = redact(config, node)
        self.assertIs(rendered.child, rendered)
        self.assertEqual("[REDACTED]", rendered.detail)
        self.assertEqual(SECRET, node.detail)

    def test_copy_override_cannot_mutate_original_or_share_output(self):
        class SelfCopyingHolder:
            def __init__(self):
                self.detail = SECRET

            def __copy__(self):
                return self

        config = make_config()
        holder = SelfCopyingHolder()
        rendered = redact(config, holder)
        self.assertIsNot(rendered, holder)
        self.assertEqual("[REDACTED]", rendered.detail)
        self.assertEqual(SECRET, holder.detail)

    def test_unrelated_atomic_objects_are_returned(self):
        config = make_config()
        self.assertEqual(42, redact(config, 42))
        self.assertIsNone(redact(config, None))


class ExceptionRedactionTests(unittest.TestCase):
    def test_exception_args_are_redacted(self):
        config = make_config()
        exc = ValueError("bad token " + SECRET)
        rendered = redact(config, exc)
        self.assertIsInstance(rendered, ValueError)
        self.assertNotIn(SECRET, str(rendered))
        self.assertIn("[REDACTED]", str(rendered))
        self.assertIn(SECRET, str(exc))

    def test_exception_data_attributes_are_redacted(self):
        config = make_config()
        exc = RuntimeError("failure")
        exc.detail = SECRET
        rendered = redact(config, exc)
        self.assertEqual("[REDACTED]", rendered.detail)
        self.assertEqual(SECRET, exc.detail)

    def test_exception_cause_is_redacted(self):
        config = make_config()
        cause = ValueError("cause " + SECRET)
        exc = RuntimeError("outer")
        exc.__cause__ = cause
        rendered = redact(config, exc)
        self.assertNotIn(SECRET, str(rendered.__cause__))
        self.assertIn(SECRET, str(exc.__cause__))

    def test_exception_context_is_redacted(self):
        config = make_config()
        context = ValueError("context " + SECRET)
        exc = RuntimeError("outer")
        exc.__context__ = context
        rendered = redact(config, exc)
        self.assertNotIn(SECRET, str(rendered.__context__))
        self.assertIn(SECRET, str(exc.__context__))

    def test_exception_notes_are_redacted(self):
        config = make_config()
        exc = RuntimeError("outer")
        exc.__notes__ = ["note " + SECRET]
        rendered = redact(config, exc)
        self.assertNotIn(SECRET, rendered.__notes__[0])
        self.assertIn(SECRET, exc.__notes__[0])

    def test_envcage_error_type_reason_and_issues_are_preserved_and_redacted(self):
        config = make_config()
        exc = EnvCageError(
            "X",
            "token " + SECRET,
            issues=[{"key": "K", "code": "C", "reason": "detail " + SECRET}],
        )
        rendered = redact(config, exc)
        self.assertIsInstance(rendered, EnvCageError)
        self.assertNotIn(SECRET, str(rendered))
        self.assertNotIn(SECRET, rendered.reason)
        self.assertNotIn(SECRET, rendered.issues[0]["reason"])
        self.assertIsInstance(rendered.issues[0], MappingProxyType)
        self.assertIn(SECRET, exc.reason)

    def test_slotted_exception_attributes_are_redacted(self):
        class SlottedError(Exception):
            __slots__ = ("detail",)

            def __init__(self, message, detail):
                super().__init__(message)
                self.detail = detail

        config = make_config()
        exc = SlottedError("outer", SECRET)
        rendered = redact(config, exc)
        self.assertIsInstance(rendered, SlottedError)
        self.assertEqual("[REDACTED]", rendered.detail)
        self.assertEqual(SECRET, exc.detail)

    def test_exception_original_is_not_mutated(self):
        config = make_config()
        exc = Exception(SECRET)
        original_args = exc.args
        redact(config, exc)
        self.assertEqual(original_args, exc.args)
        self.assertEqual(SECRET, exc.args[0])


class SafeSnapshotTests(unittest.TestCase):
    def test_safe_snapshot_masks_secret_field(self):
        config = make_config()
        snapshot = safe_snapshot(config)
        self.assertEqual("[REDACTED]", snapshot["TOKEN"])

    def test_safe_snapshot_is_immutable(self):
        config = make_config()
        snapshot = safe_snapshot(config)
        self.assertIsInstance(snapshot, MappingProxyType)
        with self.assertRaises(TypeError):
            snapshot["TOKEN"] = "changed"

    def test_safe_snapshot_redacts_secret_repeated_inside_json(self):
        config = define_env(
            {"TOKEN": t.secret(), "J": t.json()},
            {"TOKEN": SECRET, "J": '{"nested":"correct horse battery staple"}'},
        )
        snapshot = safe_snapshot(config)
        self.assertEqual("[REDACTED]", snapshot["J"]["nested"])

    def test_safe_snapshot_does_not_mutate_config(self):
        config = make_config()
        safe_snapshot(config)
        self.assertIsInstance(config["TOKEN"], SecretStr)
        self.assertEqual(SECRET, config["TOKEN"].reveal())

    def test_safe_snapshot_requires_mapping(self):
        with self.assertRaises(EnvCageError):
            safe_snapshot("not a mapping")

    def test_snapshot_of_empty_config(self):
        config = define_env({}, {})
        self.assertEqual({}, dict(safe_snapshot(config)))

    def test_snapshot_preserves_nonsecret_values(self):
        config = define_env({"PORT": t.port(), "DEBUG": t.bool()}, {"PORT": "443", "DEBUG": "true"})
        snapshot = safe_snapshot(config)
        self.assertEqual(443, snapshot["PORT"])
        self.assertIs(True, snapshot["DEBUG"])


if __name__ == "__main__":
    unittest.main()
