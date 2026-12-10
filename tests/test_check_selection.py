"""Independent C05 selection contract; no native networking."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("vpn_route_selection_cli", Path(__file__).resolve().parents[1] / "src" / "cli.py")
cli = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cli)


class CheckSelectionTests(unittest.TestCase):
    def setUp(self):
        self.entries = {key: ("wireguard", None) for key in
                        ("a", "a/nested/x", "a/y", "b", "c/z")}

    def selection(self, *args):
        return cli.check_selection(cli.help_parser("check").parse_intermixed_args(args), self.entries)

    def test_legacy_split_slash_and_exact_precedence(self):
        self.assertEqual(self.selection("a", "nested", "x"), self.selection("a/nested/x"))
        self.assertEqual(self.selection("a"), ("a", ["a"], False, "a"))
        self.assertEqual(self.selection("-g", "a")[1], ["a/nested/x", "a/y"])

    def test_union_first_selection_order_and_dedup(self):
        result = self.selection("--target=b", "--target", "c", "--target", "a/y", "--target", "a/y")
        self.assertEqual(result, ("Selected profiles", ["b", "c/z", "a/y"], True, None))

    def test_overlapping_groups(self):
        self.assertEqual(self.selection("-g", "--target", "a", "--target", "a/nested")[1],
                         ["a/nested/x", "a/y"])

    def test_single_explicit_matches_legacy(self):
        self.assertEqual(self.selection("--target", "a"), self.selection("a"))
        self.assertEqual(self.selection("-g", "--target=a"), self.selection("-g", "a"))

    def test_unknown_or_mixed_or_malformed(self):
        for args in (("--target", "a", "--target", "missing"), ("a", "--target", "b"),
                     ("--target", "a//y"), ("-g", "--target", "b")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.selection(*args)

    def test_reject_before_runtime_or_reset(self):
        for args in ([], ["a", "--target", "b"]):
            with self.subTest(args=args), patch.object(cli, "profiles") as discover, self.assertRaises(SystemExit):
                cli._check_vpn(args)
            discover.assert_not_called()
        with patch.object(cli, "profiles", return_value=self.entries), patch.object(cli, "check_modules_path") as runtime:
            with self.assertRaises(ValueError):
                cli._check_vpn(["--target", "a", "--target", "missing"])
            runtime.assert_not_called()

    def test_timeout_abbreviation_and_cluster(self):
        for flag in ("--t", "--ti", "--timeout"):
            options = cli.help_parser("check").parse_intermixed_args([flag, "5", "-pN", "--target", "b"])
            self.assertEqual(options.timeout, 5)
            self.assertTrue(options.ping_server and options.no_save)

    def test_completion_paths_and_repeatability(self):
        with patch.object(cli, "profiles", return_value=self.entries):
            values = [value for kind, value, _ in cli.completion_suggestions(["check", "--target"])]
            self.assertEqual(values, ["a", "a/nested", "a/nested/x", "a/y", "b", "c", "c/z"])
            values = [value for kind, value, _ in cli.completion_suggestions(["check", "--target=b"])]
            self.assertIn("--target", values)
            self.assertNotIn("a", values)
            values = [value for kind, value, _ in cli.completion_suggestions(["check", "a"])]
            self.assertNotIn("--target", values)
            self.assertIn("nested", values)
