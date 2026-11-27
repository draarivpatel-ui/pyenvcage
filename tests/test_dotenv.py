"""Strict dotenv parser and file loader tests."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import MappingProxyType

from pyenvcage import EnvCageError, load_env_file, parse_dotenv
from pyenvcage.errors import (
    ERR_ENVCAGE_CONTROL_CHARACTER,
    ERR_ENVCAGE_DOTENV_SYNTAX,
    ERR_ENVCAGE_DUPLICATE_KEY,
    ERR_ENVCAGE_FILE,
    ERR_ENVCAGE_INVALID_INPUT,
    ERR_ENVCAGE_LIMIT_EXCEEDED,
    ERR_ENVCAGE_NULL_BYTE,
    ERR_ENVCAGE_PROTOTYPE_KEY,
)


def parse_error(case, text, code, **kwargs):
    with case.assertRaises(EnvCageError) as caught:
        parse_dotenv(text, **kwargs)
    case.assertEqual(code, caught.exception.code)
    return caught.exception


class ParseBasicTests(unittest.TestCase):
    def test_empty_input(self):
        self.assertEqual({}, dict(parse_dotenv("")))

    def test_comment_and_blank_lines(self):
        self.assertEqual({}, dict(parse_dotenv("# comment\n\n  # another\n")))

    def test_simple_assignment(self):
        self.assertEqual({"A": "1"}, dict(parse_dotenv("A=1\n")))

    def test_missing_final_newline(self):
        self.assertEqual({"A": "1"}, dict(parse_dotenv("A=1")))

    def test_spaces_around_equals(self):
        self.assertEqual({"A": "x"}, dict(parse_dotenv("A  =  x  \n")))

    def test_tabs_around_equals(self):
        self.assertEqual({"A": "x"}, dict(parse_dotenv("A\t=\tx\n")))

    def test_export_prefix(self):
        self.assertEqual({"A": "1"}, dict(parse_dotenv("export A=1\n")))

    def test_export_tab_prefix(self):
        self.assertEqual({"A": "1"}, dict(parse_dotenv("export\tA=1\n")))

    def test_export_name_without_separator_is_key(self):
        self.assertEqual({"exportA": "1"}, dict(parse_dotenv("exportA=1\n")))

    def test_full_line_comment_with_leading_ascii_space(self):
        self.assertEqual({}, dict(parse_dotenv("  \t# comment\n")))

    def test_inline_comment_requires_preceding_space(self):
        self.assertEqual({"A": "x#y"}, dict(parse_dotenv("A=x#y\n")))

    def test_inline_comment_after_space(self):
        self.assertEqual({"A": "x"}, dict(parse_dotenv("A=x #y\n")))

    def test_comment_at_value_start(self):
        self.assertEqual({"A": ""}, dict(parse_dotenv("A=#comment\n")))

    def test_unquoted_empty_value(self):
        self.assertEqual({"A": ""}, dict(parse_dotenv("A=\n")))

    def test_unquoted_internal_spaces_are_kept(self):
        self.assertEqual({"A": "x y"}, dict(parse_dotenv("A=x y\n")))

    def test_unquoted_trailing_nbsp_is_value_content(self):
        self.assertEqual({"A": "x\u00a0"}, dict(parse_dotenv("A=x\u00a0\n")))

    def test_crlf_is_normalized(self):
        self.assertEqual({"A": "1", "B": "2"}, dict(parse_dotenv("A=1\r\nB=2\r\n")))

    def test_cr_is_normalized(self):
        self.assertEqual({"A": "1", "B": "2"}, dict(parse_dotenv("A=1\rB=2\r")))

    def test_output_is_immutable_mapping(self):
        output = parse_dotenv("A=1\n")
        self.assertIsInstance(output, MappingProxyType)
        with self.assertRaises(TypeError):
            output["A"] = "2"

    def test_key_order_is_input_order(self):
        self.assertEqual(["B", "A", "C"], list(parse_dotenv("B=1\nA=2\nC=3\n").keys()))

    def test_dollar_command_text_is_literal(self):
        self.assertEqual({"A": "$(echo unsafe)"}, dict(parse_dotenv("A=$(echo unsafe)\n")))

    def test_quoted_dollar_command_text_is_literal(self):
        self.assertEqual({"A": "$(echo unsafe)"}, dict(parse_dotenv('A="$(echo unsafe)"\n')))

    def test_backticks_are_literal(self):
        self.assertEqual({"A": "`echo unsafe`"}, dict(parse_dotenv("A=`echo unsafe`\n")))

    def test_multiple_entries(self):
        parsed = parse_dotenv("A=1\nB=two\nC=three\n")
        self.assertEqual({"A": "1", "B": "two", "C": "three"}, dict(parsed))


class ParseKeyAndSyntaxTests(unittest.TestCase):
    def test_digit_start_key_rejected(self):
        parse_error(self, "1A=x\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_dash_key_rejected(self):
        parse_error(self, "A-B=x\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_unicode_key_rejected(self):
        parse_error(self, "A\u00e9=x\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_missing_equals_rejected(self):
        error = parse_error(self, "A\n", ERR_ENVCAGE_DOTENV_SYNTAX)
        self.assertEqual(1, error.line)

    def test_equals_before_key_rejected(self):
        parse_error(self, "=x\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_export_without_key_rejected(self):
        parse_error(self, "export \n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_nbsp_before_key_is_not_structural_whitespace(self):
        parse_error(self, "\u00a0A=1\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_nbsp_before_equals_is_not_structural_whitespace(self):
        parse_error(self, "A\u00a0=1\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_em_space_before_key_is_not_structural_whitespace(self):
        parse_error(self, "\u2003A=1\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_reserved_proto_key_rejected(self):
        parse_error(self, "__proto__=x\n", ERR_ENVCAGE_PROTOTYPE_KEY)

    def test_reserved_constructor_key_rejected(self):
        parse_error(self, "constructor=x\n", ERR_ENVCAGE_PROTOTYPE_KEY)

    def test_reserved_prototype_key_rejected(self):
        parse_error(self, "prototype=x\n", ERR_ENVCAGE_PROTOTYPE_KEY)

    def test_max_key_length_boundary(self):
        key = "A" * 8
        parsed = parse_dotenv(key + "=x\n", max_key_length=8)
        self.assertEqual("x", parsed[key])

    def test_max_key_length_rejected(self):
        parse_error(self, "AAAAAAAAA=x\n", ERR_ENVCAGE_LIMIT_EXCEEDED, max_key_length=8)

    def test_line_number_reported(self):
        error = parse_error(self, "A=1\nBAD-KEY=2\n", ERR_ENVCAGE_DOTENV_SYNTAX)
        self.assertEqual(2, error.line)

    def test_key_reported(self):
        error = parse_error(self, "GOOD\n", ERR_ENVCAGE_DOTENV_SYNTAX)
        self.assertEqual("GOOD", error.key)


class DotenvControlAndBomTests(unittest.TestCase):
    def test_null_byte_rejected(self):
        parse_error(self, "A=x\x00y\n", ERR_ENVCAGE_NULL_BYTE)

    def test_bell_control_rejected(self):
        parse_error(self, "A=x\x07y\n", ERR_ENVCAGE_CONTROL_CHARACTER)

    def test_c1_control_rejected(self):
        parse_error(self, "A=x\x85y\n", ERR_ENVCAGE_CONTROL_CHARACTER)

    def test_tab_inside_unquoted_rejected(self):
        parse_error(self, "A=x\ty\n", ERR_ENVCAGE_CONTROL_CHARACTER)

    def test_zero_width_character_rejected(self):
        parse_error(self, "A=x\u200by\n", ERR_ENVCAGE_CONTROL_CHARACTER)

    def test_zero_width_joiner_rejected(self):
        parse_error(self, "A=x\u200dy\n", ERR_ENVCAGE_CONTROL_CHARACTER)

    def test_word_joiner_rejected(self):
        parse_error(self, "A=x\u2060y\n", ERR_ENVCAGE_CONTROL_CHARACTER)

    def test_bidi_control_rejected(self):
        parse_error(self, "A=x\u202ey\n", ERR_ENVCAGE_CONTROL_CHARACTER)

    def test_bom_at_start_accepted(self):
        self.assertEqual({"A": "1"}, dict(parse_dotenv("\ufeffA=1\n")))

    def test_double_bom_rejected(self):
        parse_error(self, "\ufeff\ufeffA=1\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_bom_before_key_rejected(self):
        parse_error(self, "A\ufeff=1\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_bom_on_second_line_rejected(self):
        parse_error(self, "A=1\n\ufeffB=2\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_bom_in_comment_rejected(self):
        parse_error(self, "# \ufeff comment\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_lone_surrogate_rejected_as_invalid_utf8_text(self):
        parse_error(self, "A=\ud800\n", ERR_ENVCAGE_INVALID_INPUT)


class DuplicateAndLimitTests(unittest.TestCase):
    def test_duplicate_errors_by_default(self):
        parse_error(self, "A=1\nA=2\n", ERR_ENVCAGE_DUPLICATE_KEY)

    def test_duplicate_first_policy(self):
        self.assertEqual({"A": "1"}, dict(parse_dotenv("A=1\nA=2\n", on_duplicate="first")))

    def test_duplicate_last_policy(self):
        self.assertEqual({"A": "2"}, dict(parse_dotenv("A=1\nA=2\n", on_duplicate="last")))

    def test_duplicate_policy_validation(self):
        parse_error(self, "A=1\n", ERR_ENVCAGE_INVALID_INPUT, on_duplicate="replace")

    def test_max_entries_boundary(self):
        parsed = parse_dotenv("A=1\nB=2\n", max_entries=2)
        self.assertEqual(2, len(parsed))

    def test_max_entries_rejected(self):
        parse_error(self, "A=1\nB=2\n", ERR_ENVCAGE_LIMIT_EXCEEDED, max_entries=1)

    def test_duplicate_does_not_consume_extra_entry_slot(self):
        parsed = parse_dotenv("A=1\nA=2\n", max_entries=1, on_duplicate="last")
        self.assertEqual({"A": "2"}, dict(parsed))

    def test_max_value_length_boundary(self):
        parsed = parse_dotenv("A=xxxx\n", max_value_length=4)
        self.assertEqual("xxxx", parsed["A"])

    def test_max_value_length_rejected(self):
        parse_error(self, "A=xxxxx\n", ERR_ENVCAGE_LIMIT_EXCEEDED, max_value_length=4)

    def test_max_bytes_boundary(self):
        parsed = parse_dotenv("A=1\n", max_bytes=4)
        self.assertEqual({"A": "1"}, dict(parsed))

    def test_max_bytes_rejected(self):
        parse_error(self, "A=12\n", ERR_ENVCAGE_LIMIT_EXCEEDED, max_bytes=4)

    def test_max_bytes_counts_utf8_bytes(self):
        parse_error(self, "A=\u00e9\n", ERR_ENVCAGE_LIMIT_EXCEEDED, max_bytes=4)

    def test_zero_max_bytes_rejected(self):
        parse_error(self, "A=1\n", ERR_ENVCAGE_INVALID_INPUT, max_bytes=0)

    def test_bool_max_entries_rejected(self):
        parse_error(self, "A=1\n", ERR_ENVCAGE_INVALID_INPUT, max_entries=True)

    def test_nonstring_input_rejected(self):
        parse_error(self, b"A=1\n", ERR_ENVCAGE_INVALID_INPUT)


class QuotedParsingTests(unittest.TestCase):
    def test_double_quoted_value(self):
        self.assertEqual({"A": "x y"}, dict(parse_dotenv('A="x y"\n')))

    def test_single_quoted_value(self):
        self.assertEqual({"A": "x y"}, dict(parse_dotenv("A='x y'\n")))

    def test_empty_quoted_value(self):
        self.assertEqual({"A": ""}, dict(parse_dotenv('A=""\n')))

    def test_double_escaped_newline(self):
        self.assertEqual({"A": "x\ny"}, dict(parse_dotenv('A="x\\ny"\n')))

    def test_double_escaped_carriage_return(self):
        self.assertEqual({"A": "x\ry"}, dict(parse_dotenv('A="x\\ry"\n')))

    def test_double_escaped_backslash(self):
        self.assertEqual({"A": "x\\y"}, dict(parse_dotenv('A="x\\\\y"\n')))

    def test_double_escaped_quote(self):
        self.assertEqual({"A": 'x"y'}, dict(parse_dotenv('A="x\\"y"\n')))

    def test_double_escaped_dollar(self):
        self.assertEqual({"A": "x$y"}, dict(parse_dotenv('A="x\\$y"\n')))

    def test_single_quote_backslash_is_literal(self):
        self.assertEqual({"A": "x\\ny"}, dict(parse_dotenv("A='x\\ny'\n")))

    def test_single_quoted_double_quote_is_literal(self):
        self.assertEqual({"A": 'x"y'}, dict(parse_dotenv("A='x\"y'\n")))

    def test_double_quoted_single_quote_is_literal(self):
        self.assertEqual({"A": "x'y"}, dict(parse_dotenv('A="x\'y"\n')))

    def test_single_line_escaped_tab_is_rejected_as_control(self):
        parse_error(self, 'A="x\\ty"\n', ERR_ENVCAGE_CONTROL_CHARACTER)

    def test_multiline_double_quoted_value(self):
        self.assertEqual({"A": "one\ntwo", "B": "2"}, dict(parse_dotenv('A="one\ntwo"\nB=2\n')))

    def test_multiline_single_quoted_value(self):
        self.assertEqual({"A": "one\ntwo", "B": "2"}, dict(parse_dotenv("A='one\ntwo'\nB=2\n")))

    def test_multiline_allows_tab(self):
        self.assertEqual({"A": "one\ttwo\nthree"}, dict(parse_dotenv('A="one\ttwo\nthree"\n')))

    def test_unterminated_double_quote_rejected(self):
        parse_error(self, 'A="unterminated\n', ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_unterminated_single_quote_rejected(self):
        parse_error(self, "A='unterminated\n", ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_incomplete_escape_rejected(self):
        parse_error(self, 'A="bad\\', ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_unsupported_escape_x_rejected(self):
        parse_error(self, 'A="bad\\x"\n', ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_unsupported_escape_unicode_rejected(self):
        parse_error(self, 'A="bad\\u0041"\n', ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_trailing_characters_after_quote_rejected(self):
        parse_error(self, 'A="x" trailing\n', ERR_ENVCAGE_DOTENV_SYNTAX)

    def test_comment_after_quote_accepted(self):
        self.assertEqual({"A": "x"}, dict(parse_dotenv('A="x" # comment\n')))

    def test_comment_after_quote_without_space_accepted(self):
        self.assertEqual({"A": "x"}, dict(parse_dotenv('A="x"#comment\n')))

    def test_quoted_hash_is_value_content(self):
        self.assertEqual({"A": "x#y"}, dict(parse_dotenv('A="x#y"\n')))

    def test_dense_quoted_payload_is_parsed(self):
        payload = "x" * 100000
        parsed = parse_dotenv('A="' + payload + '"\n', max_bytes=200000, max_value_length=120000)
        self.assertEqual(payload, parsed["A"])

    def test_many_escaped_segments_are_parsed(self):
        payload = "\\n" * 2000
        parsed = parse_dotenv('A="' + payload + '"\n', max_bytes=20000, max_value_length=10000)
        self.assertEqual("\n" * 2000, parsed["A"])

    def test_multiline_dollar_text_is_literal(self):
        parsed = parse_dotenv('A="before\n$(echo unsafe)\nafter"\n')
        self.assertEqual("before\n$(echo unsafe)\nafter", parsed["A"])


class LoadEnvFileTests(unittest.TestCase):
    def write_file(self, directory, name, data):
        path = Path(directory) / name
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="utf-8")
        return path

    def test_regular_file_loads(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_file(directory, ".env", "A=1\nB=two\n")
            self.assertEqual({"A": "1", "B": "two"}, dict(load_env_file(path)))

    def test_string_path_loads(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_file(directory, ".env", "A=1\n")
            self.assertEqual({"A": "1"}, dict(load_env_file(str(path))))

    def test_missing_required_file_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(EnvCageError) as caught:
                load_env_file(Path(directory) / "missing")
            self.assertEqual(ERR_ENVCAGE_FILE, caught.exception.code)

    def test_missing_optional_file_returns_empty_mapping(self):
        with tempfile.TemporaryDirectory() as directory:
            parsed = load_env_file(Path(directory) / "missing", required=False)
            self.assertEqual({}, dict(parsed))
            self.assertIsInstance(parsed, MappingProxyType)

    def test_directory_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(EnvCageError) as caught:
                load_env_file(directory)
            self.assertEqual(ERR_ENVCAGE_FILE, caught.exception.code)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO support required")
    def test_fifo_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fifo"
            os.mkfifo(path)
            with self.assertRaises(EnvCageError) as caught:
                load_env_file(path)
            self.assertEqual(ERR_ENVCAGE_FILE, caught.exception.code)

    def test_malformed_utf8_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_file(directory, ".env", b"A=\xff\n")
            with self.assertRaises(EnvCageError) as caught:
                load_env_file(path)
            self.assertEqual(ERR_ENVCAGE_FILE, caught.exception.code)

    def test_file_size_limit_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_file(directory, ".env", "A=123456\n")
            with self.assertRaises(EnvCageError) as caught:
                load_env_file(path, max_bytes=5)
            self.assertEqual(ERR_ENVCAGE_LIMIT_EXCEEDED, caught.exception.code)

    def test_file_size_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_file(directory, ".env", "A=1\n")
            self.assertEqual({"A": "1"}, dict(load_env_file(path, max_bytes=4)))

    def test_utf8_bom_file_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_file(directory, ".env", b"\xef\xbb\xbfA=1\n")
            self.assertEqual({"A": "1"}, dict(load_env_file(path)))

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink support required")
    def test_symlink_to_regular_file_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            target = self.write_file(directory, "target", "A=1\n")
            link = Path(directory) / "link"
            os.symlink(target, link)
            self.assertEqual({"A": "1"}, dict(load_env_file(link)))

    @unittest.skipUnless(hasattr(os, "symlink") and hasattr(os, "mkfifo"), "symlink and FIFO support required")
    def test_symlink_to_fifo_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "fifo"
            os.mkfifo(fifo)
            link = Path(directory) / "link"
            os.symlink(fifo, link)
            with self.assertRaises(EnvCageError) as caught:
                load_env_file(link)
            self.assertEqual(ERR_ENVCAGE_FILE, caught.exception.code)

    def test_duplicate_policy_passed_to_parser(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_file(directory, ".env", "A=1\nA=2\n")
            self.assertEqual({"A": "2"}, dict(load_env_file(path, on_duplicate="last")))

    def test_null_path_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            load_env_file("bad\x00path")
        self.assertEqual(ERR_ENVCAGE_NULL_BYTE, caught.exception.code)

    def test_empty_path_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            load_env_file("")
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)

    def test_bytes_path_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            load_env_file(b".env")
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)

    def test_nonpath_object_rejected(self):
        with self.assertRaises(EnvCageError) as caught:
            load_env_file(object())
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)

    def test_required_type_validation(self):
        with self.assertRaises(EnvCageError) as caught:
            load_env_file("missing", required=1)
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)

    def test_max_bytes_type_validation(self):
        with self.assertRaises(EnvCageError) as caught:
            load_env_file("missing", max_bytes=0)
        self.assertEqual(ERR_ENVCAGE_INVALID_INPUT, caught.exception.code)


if __name__ == "__main__":
    unittest.main()
