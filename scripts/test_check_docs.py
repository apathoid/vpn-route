"""Synthetic fixtures for the engineering-only Markdown validator."""
import importlib.util
import tempfile
import subprocess
import sys
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location('check_docs', Path(__file__).with_name('check-docs.py'))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class DocsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.paths = []
        self.write('README.md', '# Hello!\n## Duplicate\n## Duplicate\n'
                   '<a id="compat"></a>\n[local](#duplicate-1) [old](#compat)\n'
                   '[other](AGENTS.md#entry) A01\n'
                   '\x60\x60\x60md\n[ignored](missing.md) A99\n\x60\x60\x60\n')
        self.write('AGENTS.md', '# Entry\n')
        self.write(check.MATRIX, '\n'.join(f'| A{i:02} | Contract | \x60test_fixture\x60 |' for i in range(1,31)))
        (self.root / 'tests/test_fixture.py').write_text('')
        for p in check.HISTORICAL:
            self.write(p, '[historical](missing.md)\n')

    def write(self, path, text):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding='utf-8')
        if path not in self.paths:
            self.paths.append(path)

    def test_valid(self):
        self.assertEqual(check.validate(self.root, self.paths), [])

    def test_bad_path_fragment_and_reference(self):
        self.write('AGENTS.md', '# Entry\n[bad](README.md#absent) [bad](none.md) A99\n')
        errors = check.validate(self.root, self.paths)
        self.assertTrue(any('missing anchor' in e for e in errors))
        self.assertTrue(any('missing/outside link' in e for e in errors))
        self.assertTrue(any('unknown acceptance reference' in e for e in errors))

    def test_missing_and_duplicate_matrix(self):
        self.write(check.MATRIX, '| A01 | one | \x60test_absent\x60 |\n| A01 | duplicate | x |\n')
        errors = check.validate(self.root, self.paths)
        self.assertTrue(any('exactly one row' in e for e in errors))
        self.assertTrue(any('missing test mapping' in e for e in errors))
        self.assertTrue(check.validate(self.root, []))

    def test_empty_regression_fails(self):
        (self.root / 'tests/test_fixture.py').unlink()
        runner = Path(__file__).with_name('run-regression.py').resolve()
        result = subprocess.run([sys.executable, str(runner)], cwd=self.root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('No regression tests discovered', result.stderr)

    def test_unicode_and_duplicate_headings(self):
        self.assertEqual(check.anchors('# Héllo / 世界\n# Héllo / 世界\n'), {'héllo--世界', 'héllo--世界-1'})


if __name__ == '__main__':
    unittest.main()
