"""Regressions for the specification checker, not runtime enforcement tests."""

import unittest

from scripts.checklib import strict_json, strict_yaml


class ParserTests(unittest.TestCase):
    def test_json_rejects_duplicate_keys(self):
        with self.assertRaises(ValueError):
            strict_json('{"a":{"b":1,"b":2}}')

    def test_json_rejects_nonfinite_numbers(self):
        for value in ("NaN", "Infinity", "-Infinity", "1e1000"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                strict_json('{"a":' + value + "}")

    def test_json_rejects_integers_outside_interoperable_range(self):
        with self.assertRaises(ValueError):
            strict_json('{"a":9007199254740992}')

    def test_json_rejects_oversized_input(self):
        with self.assertRaises(ValueError):
            strict_json('"' + "x" * (1024 * 1024) + '"')

    def test_json_rejects_excessive_depth_before_decoding(self):
        with self.assertRaises(ValueError):
            strict_json("[" * 80 + "0" + "]" * 80)

    def test_json_depth_scan_ignores_brackets_in_strings(self):
        self.assertEqual(strict_json('{"x":"[[{\\\""}'), {"x": '[[{"'})

    def test_yaml_uses_json_boolean_spellings(self):
        self.assertEqual(strict_yaml("a: yes\nb: on\nc: true\n"),
                         {"a": "yes", "b": "on", "c": True})

    def test_yaml_rejects_ambiguous_numbers(self):
        for value in ("012", "0x10", "1:20", "+1", "1_000"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                strict_yaml("a: " + value + "\n")

    def test_yaml_accepts_explicitly_quoted_ambiguous_values(self):
        self.assertEqual(strict_yaml('a: "012"\nb: "on"\n'),
                         {"a": "012", "b": "on"})

    def test_yaml_rejects_expansion_and_multiple_documents(self):
        for raw in ("a: &x [1]\nb: *x\n", "a:\n  <<: {b: 1}\n",
                    "a: 1\n---\nb: 2\n", "a: 1\na: 2\n"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                strict_yaml(raw)

    def test_yaml_rejects_excessive_depth(self):
        with self.assertRaises(ValueError):
            strict_yaml("a: " + "[" * 80 + "0" + "]" * 80)

    def test_yaml_rejects_explicit_tags(self):
        for raw in ("a: !!seq [1]\n", "a: !!str yes\n",
                    "a: !!python/object/apply:os.system [id]\n"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                strict_yaml(raw)

    def test_yaml_scientific_numbers_match_json(self):
        self.assertEqual(strict_yaml("a: 1e2\n"), {"a": 100.0})


if __name__ == "__main__":
    unittest.main()
