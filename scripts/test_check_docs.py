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

    def test_matrix_rows_ignore_fenced_examples(self):
        full = (self.root / check.MATRIX).read_text(encoding='utf-8')
        missing = '\n'.join(full.splitlines()[:-1])
        for fence in ('\x60\x60\x60', '~~~'):
            for complete in (False, True):
                with self.subTest(fence=fence, complete=complete):
                    # An invalid mapping in an example is ignored too.
                    self.write(check.MATRIX, (full if complete else missing) +
                               f'\n{fence}md\n| A30 | Example | \x60test_absent\x60 |\n{fence}\n')
                    errors = check.validate(self.root, self.paths)
                    if complete:
                        self.assertEqual(errors, [])
                    else:
                        self.assertTrue(any('exactly one row' in e for e in errors))
                        self.assertFalse(any('missing test mapping' in e for e in errors))
        self.write(check.MATRIX, missing)
        self.assertTrue(any('exactly one row' in e
                            for e in check.validate(self.root, self.paths)))
        self.write(check.MATRIX, full + '\n| A30 | Duplicate | \x60test_fixture\x60 |')
        self.assertTrue(any('exactly one row' in e
                            for e in check.validate(self.root, self.paths)))
        self.write(check.MATRIX, full.replace('test_fixture', 'test_absent', 1))
        self.assertTrue(any('missing test mapping' in e
                            for e in check.validate(self.root, self.paths)))

    def test_matrix_rows_ignore_html_comments(self):
        full = (self.root / check.MATRIX).read_text(encoding='utf-8')
        missing = '\n'.join(full.splitlines()[:-1])
        hidden = '\n<!--\n| A30 | A99 | \x60test_absent\x60 |\n-->\n'
        self.write(check.MATRIX, missing + hidden)
        errors = check.validate(self.root, self.paths)
        self.assertEqual(len(errors), 1)
        self.assertIn('exactly one row', errors[0])
        self.write(check.MATRIX, full + hidden)
        self.assertEqual(check.validate(self.root, self.paths), [])
        self.write(check.MATRIX, missing + hidden + full.splitlines()[-1])
        self.assertEqual(check.validate(self.root, self.paths), [])
        self.write(check.MATRIX, full.replace('test_fixture', 'test_absent', 1) + hidden)
        errors = check.validate(self.root, self.paths)
        self.assertEqual(len(errors), 1)
        self.assertIn('missing test mapping test_absent', errors[0])

    def test_html_comments_hide_anchors_and_links(self):
        content = ('<!--\n## Hidden heading\n<a id="hidden"></a>\n'
                   '[bad](missing.md) A99\n-->\n'
                   '## Visible\n'
                   '<a id="visible-explicit"></a>\n'
                   '[entry](<!-- hidden -->AGENTS.md#entry) A01\n'
                   '[visible](#visible) [explicit](#visible-explicit)\n')
        self.write('README.md', content)
        self.assertEqual(check.anchors(content), {'visible', 'visible-explicit'})
        self.assertEqual(check.validate(self.root, self.paths), [])
        self.write('README.md', content + '[bad](#hidden-heading) [bad](#hidden) '
                   '[bad](missing.md) A99\n')
        errors = check.validate(self.root, self.paths)
        self.assertEqual(len(errors), 4)
        for expected in ('missing anchor #hidden-heading', 'missing anchor #hidden',
                         'missing/outside link missing.md', 'unknown acceptance reference A99'):
            self.assertTrue(any(expected in error for error in errors), expected)

    def test_html_comments_fences_and_inline_code(self):
        for fence in ('\x60\x60\x60', '~~~', '\x60\x60\x60\x60', '~~~~'):
            with self.subTest(fence=fence):
                content = ('<!--\n' + fence + '\n## Hidden\n-->\n'
                           + fence + 'md\n<!--\n## Example\n[bad](missing.md) A99\n'
                           + fence + '\n'
                           + '## Live\n'
                           + '\x60<!--\x60 and \x60\x60<!--\x60\x60 [live](#live)\n'
                           + 'Before <!-- [bad](missing.md) -->[entry](AGENTS.md#entry)\n'
                           + '## After\n<!-- ignored -->[after](#after)\n')
                self.write('README.md', content)
                self.assertEqual(check.anchors(content), {'live', 'after'})
                self.assertEqual(check.validate(self.root, self.paths), [])
                self.write('README.md', content + '[bad](#hidden) [bad](missing.md)\n')
                errors = check.validate(self.root, self.paths)
                self.assertEqual(len(errors), 2)
                self.assertTrue(any('missing anchor #hidden' in e for e in errors))
                self.assertTrue(any('missing/outside link missing.md' in e for e in errors))

    def test_explicit_anchor_attributes(self):
        for markup, valid in (
            ('<a id="example"></a>', True),
            ("<a name='example'></a>", True),
            ('<a title="x" id="example"></a>', True),
            ('\x60<a id="example"></a>\x60', False),
            ('\x60\x60<a name="example"></a>\x60\x60', False),
            ('<a data-id="example"></a>', False),
            ('<a data-name="example"></a>', False),
            ('<a customid="example"></a>', False),
            ("""<a title='id="example"'></a>""", False),
            ("""<a title='name="example"'></a>""", False),
            ('<span id="example"></span>', False),
            ('<!-- <a id="example"></a> -->', False),
            ('\x60\x60\x60html\n<a id="example"></a>\n\x60\x60\x60', False),
            ('~~~html\n<a name="example"></a>\n~~~', False),
        ):
            with self.subTest(markup=markup):
                self.write('README.md', markup + '\n[anchor](#example)\n')
                self.assertEqual('example' in check.anchors(markup), valid)
                errors = check.validate(self.root, self.paths)
                if valid:
                    self.assertEqual(errors, [])
                else:
                    self.assertTrue(any('missing anchor #example' in e for e in errors))

    def test_inline_code_contributes_to_heading_slug(self):
        self.assertEqual(check.anchors('# Run \x60--shared\x60\n# Run \x60--shared\x60\n'),
                         {'run---shared', 'run---shared-1'})
        self.assertEqual(check.anchors('# Literal \x60<tag>\x60\n'), {'literal-tag'})
        self.assertEqual(check.anchors('# Literal \x60[x](y)\x60\n'), {'literal-xy'})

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
