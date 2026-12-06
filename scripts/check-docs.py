#!/usr/bin/env python3
"""Small, repository-specific check for current Markdown links and acceptance IDs."""
import re
import subprocess
import sys
import unicodedata
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

# Preserve historical evidence verbatim. It may refer to retired headings.
HISTORICAL = {
    'docs/roadmap/STATUS_HISTORY.md',
    'docs/roadmap/C02_PROXY_SUBSCRIPTION_MANAGEMENT.md',
}
MATRIX = 'tests/ACCEPTANCE_MATRIX.md'
EXPECTED = {f'A{i:02}' for i in range(1, 39)}
FENCE = re.compile(r'^ {0,3}(\x60{3,}|~{3,})(.*)$')
INLINE = re.compile(r'(?<!\x60)(\x60+)(?!\x60).*?\1(?!\x60)')
PROSE_TOKEN = re.compile(r'<!--|' + INLINE.pattern)
LINK = re.compile(r'\]\(\s*(?:<([^>\n]+)>|([^\s)\n]+))(?:\s+["\'][^\n]*?["\'])?\s*\)')
REFERENCE = re.compile(r'^ {0,3}\[[^\]]+\]:\s*(?:<([^>]+)>|(\S+))')
MATRIX_ROW = re.compile(r'^\|\s*(A\d{2})\s*\|[^\n]+')
ACCEPTANCE = re.compile(r'\bA\d{2}\b')


def prose(text):
    """Exclude fenced examples and HTML comments, retaining inline code."""
    fence = None
    comment = False
    for line in text.splitlines():
        match = FENCE.match(line)
        if fence:
            if match and match[1][0] == fence[0] and len(match[1]) >= len(fence) and not match[2].strip():
                fence = None
            continue
        if not comment and match:
            fence = match[1]
            continue
        parts, offset = [], 0
        while offset < len(line):
            if comment:
                end = line.find('-->', offset)
                if end == -1:
                    break
                comment = False
                offset = end + 3
            else:
                token = PROSE_TOKEN.search(line, offset)
                if token is None:
                    parts.append(line[offset:])
                    break
                parts.append(line[offset:token.start()])
                offset = token.end()
                if token[0] == '<!--':
                    comment = True
                else:
                    parts.append(token[0])
        yield ''.join(parts)


class ExplicitAnchors(HTMLParser):
    """Recognize actual id/name attributes on simple HTML anchors."""

    def __init__(self):
        super().__init__()
        self.values = set()

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self.values.update(value for name, value in attrs
                               if name in ('id', 'name') and value)


def slug(heading):
    inline_spans = [(m.start(), m.end()) for m in INLINE.finditer(heading)]
    heading = re.sub(r'\[([^\]]+)\]\([^)]+\)',
                     lambda m: m[0] if any(start <= m.start() < end
                                           for start, end in inline_spans) else m[1],
                     heading)
    # Remove HTML markup only outside inline code: code text contributes
    # to the heading slug even when it resembles HTML.
    parts, offset = [], 0
    for match in INLINE.finditer(heading):
        parts.append(re.sub(r'<[^>]+>', '', heading[offset:match.start()]))
        parts.append(match[0])
        offset = match.end()
    parts.append(re.sub(r'<[^>]+>', '', heading[offset:]))
    heading = ''.join(parts).strip().lower()
    return ''.join(
        '-' if c == ' ' else c for c in heading
        if c in ' -_' or unicodedata.category(c)[0] in 'LMN'
    )


def anchors(text):
    found, generated = set(), set()
    lines = list(prose(text))
    explicit = ExplicitAnchors()
    explicit.feed('\n'.join(INLINE.sub(lambda m: ' ' * len(m[0]), line)
                            for line in lines))
    explicit.close()
    found.update(explicit.values)
    for line in lines:
        match = re.match(r'^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$', line)
        if match:
            base = slug(match[1])
            candidate, suffix = base, 0
            while candidate in generated:
                suffix += 1
                candidate = f'{base}-{suffix}'
            generated.add(candidate)
            found.add(candidate)
    return found


def validate(root, paths):
    errors = []
    docs = {}
    for path in sorted(set(paths)):
        file = root / path
        if not file.is_file():
            errors.append(f'{path}: missing tracked Markdown')
            continue
        docs[path] = file.read_text(encoding='utf-8')
    for required in ('README.md', 'AGENTS.md', MATRIX, *HISTORICAL):
        if required not in docs:
            errors.append(f'{required}: required Markdown missing')
    rows = [(match[1], line) for line in prose(docs.get(MATRIX, ''))
            if (match := MATRIX_ROW.match(line))]
    ids = [row_id for row_id, _ in rows]
    if set(ids) != EXPECTED or len(ids) != len(EXPECTED):
        errors.append(f'{MATRIX}: expected exactly one row for each A01–A38')
    for _, line in rows:
        for pattern in re.findall(r'\x60(test_[\w*]+)\x60', line):
            if not list((root / 'tests').glob(pattern + '.py')):
                errors.append(f'{MATRIX}: missing test mapping {pattern}')
    for path, content in docs.items():
        if path in HISTORICAL:
            continue
        for line in prose(content):
            # Keep link labels containing code spans but do not parse links inside
            # inline examples. Acceptance references inside code are not contracts.
            line = INLINE.sub(lambda m: ' ' * len(m[0]), line)
            for ref in ACCEPTANCE.findall(line):
                if ref not in EXPECTED:
                    errors.append(f'{path}: unknown acceptance reference {ref}')
            for match in [*LINK.finditer(line), *REFERENCE.finditer(line)]:
                target = match[1] or match[2]
                try:
                    url = urlsplit(target)
                except ValueError:
                    errors.append(f'{path}: malformed link {target}')
                    continue
                if url.scheme or url.netloc:
                    continue
                # Absolute URL paths are outside repository-relative link scope.
                if url.path.startswith('/'):
                    continue
                dest = (root / path).parent / unquote(url.path) if url.path else root / path
                dest = dest.resolve()
                if not dest.is_relative_to(root) or not dest.exists():
                    errors.append(f'{path}: missing/outside link {target}')
                elif url.fragment and dest.suffix.lower() == '.md' and dest.is_file():
                    fragment = unquote(url.fragment)
                    if fragment not in anchors(dest.read_text(encoding='utf-8')):
                        errors.append(f'{path}: missing anchor {target}')
    return errors


def main():
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(['git', 'ls-files', '-z', '--', '*.md'],
                            cwd=root, check=True, stdout=subprocess.PIPE)
    paths = [p for p in result.stdout.decode('utf-8').split('\0') if p]
    errors = validate(root, paths)
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    print(f'Markdown links and acceptance references: PASS ({len(paths)} tracked files; historical source exceptions: {len(HISTORICAL)})')
    return 0


if __name__ == '__main__':
    sys.exit(main())
