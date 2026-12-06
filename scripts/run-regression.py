#!/usr/bin/env python3
"""Rootless unittest discovery with a nonempty-suite requirement.

A real file and __main__ guard are necessary for tests using multiprocessing
spawn (unlike a Python stdin/heredoc launcher).
"""
import sys
import unittest


def main():
    suite = unittest.defaultTestLoader.discover('tests')
    if not suite.countTestCases():
        print('No regression tests discovered', file=sys.stderr)
        return 1
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    sys.exit(main())
