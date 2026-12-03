#!/usr/bin/env python3
"""Turn a README install block into a script for one platform.

Used by .github/workflows/readme-check.yml, which runs the README's own
download, verify and run steps on fresh Linux, macOS and Windows runners.

    readme_check.py README.md unix    v1.0.0 linux  amd64 out.sh
    readme_check.py README.md windows v1.0.0 windows amd64 out.ps1

The block is the fenced code block after a line starting with
"<!-- readme-check: unix" or "<!-- readme-check: windows". Only what the
README tells a reader to set is changed: the version, the OS and
architecture line, and which of the Linux or macOS checksum lines to use.
Each of those lines must be found exactly once, so a README edit that
breaks the harness fails loudly instead of testing something else.
"""
import sys


def block(readme, kind):
    lines = readme.split('\n')
    marker = '<!-- readme-check: ' + kind
    starts = [i for i, l in enumerate(lines) if l.startswith(marker)]
    if len(starts) != 1:
        sys.exit('want exactly one %r marker, found %d' % (marker, len(starts)))
    i = starts[0] + 1
    if not lines[i].startswith('```'):
        sys.exit('marker %r is not followed by a code fence' % marker)
    out = []
    for l in lines[i + 1:]:
        if l.startswith('```'):
            return out
        out.append(l)
    sys.exit('unterminated code block after %r' % marker)


def replace_one(lines, prefix, new):
    hits = [i for i, l in enumerate(lines) if l.startswith(prefix)]
    if len(hits) != 1:
        sys.exit('want exactly one line starting with %r, found %d' % (prefix, len(hits)))
    lines[hits[0]] = new


def unix(lines, version, os_, arch):
    replace_one(lines, 'VERSION=', 'VERSION=' + version)
    replace_one(lines, 'OS=', 'OS=%s ARCH=%s' % (os_, arch))
    drop = {'linux': '# macOS', 'darwin': '# Linux'}[os_]
    keep = {'linux': '# Linux', 'darwin': '# macOS'}[os_]
    if sum(l.rstrip().endswith(keep) for l in lines) != 1:
        sys.exit('want exactly one line ending with %r' % keep)
    lines = [l for l in lines if not l.rstrip().endswith(drop)]
    return ['set -euo pipefail'] + lines


NATIVE = ('cosign', 'git ', '.\\exmachina\\')


def windows(lines, version, arch):
    replace_one(lines, '$VERSION = ', '$VERSION = "%s"' % version)
    replace_one(lines, '$ARCH = ', '$ARCH = "%s"' % arch)
    out = ["$ErrorActionPreference = 'Stop'"]
    stmt = None
    for l in lines:
        out.append(l)
        if stmt is None and l.startswith(NATIVE):
            stmt = l
        if stmt is not None and not l.rstrip().endswith('`'):
            # Windows PowerShell 5.1 does not stop on a failing native command.
            # A trailing backtick would escape the closing quote: drop it.
            what = stmt.rstrip(' `').replace('"', "'").replace('`', '')
            out.append('if ($LASTEXITCODE -ne 0) { throw "exit $LASTEXITCODE from: %s" }' % what)
            stmt = None
        if l.startswith('if ($want -and $got -ieq $want)'):
            # The README prints MISMATCH for a person to read; CI must fail.
            out.append('if (-not ($want -and $got -ieq $want)) { throw "checksum mismatch for $ARCHIVE" }')
    return out


def main():
    if len(sys.argv) != 7:
        sys.exit(__doc__)
    readme_path, kind, version, os_, arch, out_path = sys.argv[1:]
    readme = open(readme_path, encoding='utf-8').read()
    lines = block(readme, kind)
    if kind == 'unix':
        script = unix(lines, version, os_, arch)
    elif kind == 'windows':
        script = windows(lines, version, arch)
    else:
        sys.exit('kind must be unix or windows')
    open(out_path, 'w', encoding='utf-8', newline='\n').write('\n'.join(script) + '\n')
    print('\n'.join(script))


if __name__ == '__main__':
    main()
