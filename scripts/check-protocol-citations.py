#!/usr/bin/env python3
"""Check the `path:line (symbol)` citations in docs/PROTOCOL.md (or the file given with --doc) against the working tree.

A citation is `path:N` or `path:N-M`, optionally followed inside the same
backticks by ` (symbol)`; a bare `:N-M` after a citation reuses the previous
path. libsignal citations (`libsignal@v0.108.8:path:N`) are checked against a
checkout of the pinned commit when one is given (--libsignal DIR or the
LIBSIGNAL_DIR environment variable), else they are only counted.

A citation passes when the file exists, the lines are inside it, and the
symbol is either the declaration enclosing the first cited line or occurs in
the cited lines. The symbol `module doc` stands for a block of `//!` lines.
Citations without a symbol are reported as unlabeled.
Exit status 1 when any citation fails.

    python3 scripts/check-protocol-citations.py [--doc docs/SECURITY-MODEL.md] [--libsignal DIR] [--list]
"""
import os
import re
import subprocess
import sys

ROOT = subprocess.run(['git', 'rev-parse', '--show-toplevel'], capture_output=True, text=True,
                      cwd=os.path.dirname(os.path.abspath(__file__))).stdout.strip()
DOC = os.path.join(ROOT, 'docs/PROTOCOL.md')

EXT = r'(?:rs|swift|toml|lock|proto|h|kt)'
CITE = re.compile(
    r'(libsignal@v0\.108\.8:)?((?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.' + EXT + r'):(\d+)(?:-(\d+))?(?: \(([^)`]+)\))?'
    r'|(?<=[`\s]):(\d+)(?:-(\d+))?(?: \(([^)`]+)\))?(?=[`,\s)])')

RS = re.compile(r'^\s*(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?(?:extern\s+"C"\s+)?'
                r'(fn|const|static|struct|enum|trait|type|mod)\s+([A-Za-z_][A-Za-z0-9_]*)')
SW = re.compile(r'^\s*(?:@\w+\s+)*(?:(?:public|private|fileprivate|internal|static|final|nonisolated|override|mutating)\s+)*'
                r'(func|struct|class|enum|actor|protocol|extension|case|init|var|let|typealias)\s*([A-Za-z_][A-Za-z0-9_]*)?')
PROTO = re.compile(r'^\s*(message|enum|service)\s+(\w+)')


def indent(s):
    return len(s) - len(s.lstrip())


def enclosing(path, lines, ln):
    """Name of the declaration enclosing (or on) line ln, 1-based; None if unknown."""
    if path.endswith('Cargo.lock'):
        for i in range(ln - 1, -1, -1):
            m = re.match(r'name = "([^"]+)"', lines[i])
            if m:
                return m.group(1)
        return None
    if path.endswith('.toml'):
        for i in range(ln - 1, -1, -1):
            m = re.match(r'\s*(\[[^\]]+\])', lines[i]) or re.match(r'\s*([A-Za-z0-9_-]+)\s*=', lines[i])
            if m:
                return m.group(1)
        return None
    k = ln
    while k <= len(lines):  # skip comments and attributes that precede the declaration
        t = lines[k - 1].strip()
        if t == '' or t.startswith(('//', '#[', '@', '/*', '*')):
            k += 1
            continue
        break
    start = min(k, len(lines)) - 1
    cur = indent(lines[start]) if lines[start].strip() else 99
    for i in range(start, -1, -1):
        s = lines[i]
        if not s.strip():
            continue
        if path.endswith('.rs'):
            m = RS.match(s)
            if m and (m.group(1) == 'fn' or indent(s) == 0) and (indent(s) <= cur or i == start):
                return m.group(2)
        elif path.endswith('.swift'):
            m = SW.match(s)
            if m and m.group(1) in ('func', 'struct', 'class', 'enum', 'actor', 'protocol', 'extension', 'init') \
                    and (indent(s) <= cur or i == start):
                return m.group(2) or m.group(1)
            if m and m.group(1) in ('var', 'let', 'case', 'typealias') and i == start and indent(s) <= 4:
                return m.group(2)
        elif path.endswith('.proto'):
            m = PROTO.match(s)
            if m:
                return m.group(2)
        elif path.endswith('.h'):
            m = re.search(r'\b([a-z_][a-z0-9_]+)\s*\(', s)
            if m and not s.lstrip().startswith(('//', '*', '/*')):
                return m.group(1)
    return None


def main():
    libs = os.environ.get('LIBSIGNAL_DIR')
    args = sys.argv[1:]
    if '--libsignal' in args:
        libs = args[args.index('--libsignal') + 1]
    verbose = '--list' in args
    doc = DOC
    if '--doc' in args:
        doc = os.path.join(ROOT, args[args.index('--doc') + 1])
    tracked = set(subprocess.run(['git', '-C', ROOT, 'ls-files'], capture_output=True, text=True).stdout.split('\n'))
    by_base = {}
    for t in tracked:
        by_base.setdefault(os.path.basename(t), []).append(t)
    cache = {}

    def read(path, lib):
        k = (path, lib)
        if k not in cache:
            p = os.path.join(libs if lib else ROOT, path)
            cache[k] = open(p, encoding='utf-8', errors='replace').read().split('\n') if os.path.exists(p) else None
        return cache[k]

    total = ok = skipped = 0
    problems = []
    unlabeled = 0
    for dn, line in enumerate(open(doc, encoding='utf-8').read().split('\n'), 1):
        last = None
        for m in CITE.finditer(line):
            if m.group(2):
                lib = bool(m.group(1))
                path = m.group(2)
                if not lib and path not in tracked and len(by_base.get(path, [])) == 1:
                    path = by_base[path][0]
                a = int(m.group(3))
                b = int(m.group(4) or a)
                sym = m.group(5)
                last = (path, lib)
            else:
                if last is None:
                    continue
                path, lib = last
                a = int(m.group(6))
                b = int(m.group(7) or a)
                sym = m.group(8)
            total += 1
            if lib and not libs:
                skipped += 1
                continue
            lines = read(path, lib)
            if lines is None:
                problems.append((dn, path, a, b, sym, 'file not found'))
                continue
            if a < 1 or b < a or b > len(lines):
                problems.append((dn, path, a, b, sym, f'lines outside the file ({len(lines)} lines)'))
                continue
            if not sym:
                unlabeled += 1
                continue
            text = '\n'.join(lines[a - 1:b])
            enc = enclosing(path, lines, a)
            if sym == 'module doc' and all(x.lstrip().startswith('//!') or not x.strip() for x in lines[a - 1:b]):
                ok += 1
                continue
            if enc == sym or re.search(r'(?<![A-Za-z0-9_])' + re.escape(sym) + r'(?![A-Za-z0-9_])', text):
                ok += 1
                if verbose:
                    print(f'ok   {dn}: {path}:{a}-{b} ({sym})')
            else:
                problems.append((dn, path, a, b, sym, f'symbol not found; enclosing declaration is {enc!r}'))
    for p in problems:
        print('FAIL line %d: %s:%d-%d (%s): %s' % p)
    print(f'{total} citations, {ok} verified with symbol, {unlabeled} without symbol, '
          f'{skipped} libsignal citations skipped (no checkout), {len(problems)} failed')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
