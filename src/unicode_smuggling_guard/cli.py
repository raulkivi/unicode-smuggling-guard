"""Command line: scan files, print findings, exit non-zero if any are found."""

import argparse
import os
import sys
import traceback
from collections.abc import Sequence

from . import __version__
from .agent_files import is_agent_file
from .categories import Category
from .escaped import scan_escaped_osc
from .files import STDIN, Skipped, iter_files, read_text
from .report import (
    NotScanned,
    escape_path,
    format_github,
    format_not_scanned_github,
    format_not_scanned_text,
    format_text,
    summary_markdown,
)
from .scanner import Finding, scan
from .tokens import scan_control_tokens

PROG = 'unicode-smuggling-guard'

# EXIT_ERROR shares EXIT_USAGE's value: both mean the scan did not complete, so findings (1) stay distinct.
EXIT_CLEAN, EXIT_FOUND, EXIT_USAGE, EXIT_ERROR = 0, 1, 2, 2

_FORMATTERS = {'text': format_text, 'github': format_github}

# Unscanned files: GitHub annotations go to stdout with the findings, terminal warnings to stderr.
_NOT_SCANNED_OUTPUT = {
    'text': (format_not_scanned_text, lambda: sys.stderr),
    'github': (format_not_scanned_github, lambda: sys.stdout),
}

# Each preset keeps only the files it selects.
_PRESETS = {'agent-files': is_agent_file}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description='Detect invisible Unicode used to smuggle instructions into code, docs and AI agent files.',
    )
    parser.add_argument('paths', nargs='*', default=['.'], help='files or directories, - for stdin (default: .)')
    parser.add_argument('--format', choices=sorted(_FORMATTERS), default='text', help='output format')
    parser.add_argument(
        '--preset', choices=sorted(_PRESETS),
        help='scan only agent instruction, skill and MCP config files',
    )
    parser.add_argument(
        '--ignore', action='append', default=[], metavar='CATEGORY',
        choices=[c.value for c in Category],
        help='category to skip; repeatable. One of: %(choices)s',
    )
    parser.add_argument('--summary', metavar='FILE', help='append a Markdown report (e.g. $GITHUB_STEP_SUMMARY)')
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    return parser


def _plural(n: int, word: str) -> str:
    return f'{n} {word}' + ('' if n == 1 else 's')


def _tally(results: Sequence[tuple[str, Finding]], scanned: int, skipped: int) -> str:
    if not results:
        tally = f'{PROG}: no hidden Unicode in {_plural(scanned, "file")}'
    else:
        dirty = len({path for path, _ in results})
        tally = f'{PROG}: {_plural(len(results), "hidden run")} in {dirty} of {_plural(scanned, "file")}'
    return tally + (f', {_plural(skipped, "file")} not scanned' if skipped else '')


def _must_be_scanned(path: str, explicit: frozenset[str]) -> bool:
    """Files an attacker could hide behind an unreadable encoding: agent files and paths named by the user.

    Binary files met while walking a directory are expected and only warned about.
    """
    return path in explicit or is_agent_file(path)


def _findings(path: str, text: str) -> list[Finding]:
    findings = scan(text)
    if is_agent_file(path):
        # Elsewhere these are mostly prompt-formatting code for local models and scripts
        # that set a terminal title, not injection.
        findings += scan_control_tokens(text) + scan_escaped_osc(text)
    return sorted(findings, key=lambda f: (f.line, f.column))


def _tolerate_unencodable_output() -> None:
    """Escape what the stream's encoding cannot represent instead of aborting the scan.

    Piped Windows output uses the locale code page, and findings quote decoded payloads and file names.
    """
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(errors='backslashreplace')


def main(argv: list[str] | None = None) -> int:
    _tolerate_unencodable_output()
    args = _parser().parse_args(argv)
    try:
        return _run(args)
    except Exception as error:  # noqa: BLE001 - a crash must not look like findings (exit 1)
        traceback.print_exc()
        print(f'{PROG}: internal error: {type(error).__name__}: {error}', file=sys.stderr)
        return EXIT_ERROR


def _run(args: argparse.Namespace) -> int:
    missing = [p for p in args.paths if p != STDIN and not os.path.exists(p)]
    if missing:
        print(f'{PROG}: no such file or directory: {", ".join(map(escape_path, missing))}', file=sys.stderr)
        return EXIT_USAGE

    ignored = {Category(value) for value in args.ignore}
    formatter = _FORMATTERS[args.format]
    selected = _PRESETS.get(args.preset, lambda _: True)
    explicit = frozenset(os.path.normpath(p) if p != STDIN else p for p in args.paths if not os.path.isdir(p))
    format_not_scanned, stream = _NOT_SCANNED_OUTPUT[args.format]
    results: list[tuple[str, Finding]] = []
    not_scanned: list[NotScanned] = []
    scanned = 0
    for path in filter(selected, iter_files(args.paths)):
        text = read_text(path)
        if isinstance(text, Skipped):
            skipped = NotScanned(path, text.reason, fatal=_must_be_scanned(path, explicit))
            not_scanned.append(skipped)
            print(format_not_scanned(skipped), file=stream())
            continue
        scanned += 1
        for finding in _findings(path, text):
            if finding.category in ignored:
                continue
            results.append((path, finding))
            print(formatter(path, finding))

    if args.summary:
        with open(args.summary, 'a', encoding='utf-8') as fh:
            fh.write(summary_markdown(results, not_scanned))
    print(_tally(results, scanned, len(not_scanned)), file=sys.stderr)
    return EXIT_FOUND if results or any(s.fatal for s in not_scanned) else EXIT_CLEAN
