"""Renders findings and unscanned files as terminal lines, GitHub annotations and job summaries.

Decoded payloads are attacker-controlled, so every output escapes them for
its medium: control characters for terminals, workflow-command separators for
GitHub, and Markdown syntax for job summaries.
"""

import re
import unicodedata
from collections.abc import Sequence
from typing import NamedTuple

from .categories import Category
from .decode import decode
from .osc import parse as parse_osc
from .osc import parse_escaped as parse_escaped_osc
from .scanner import Finding

_PAYLOAD_PREVIEW = 120


def _codepoint(cp: int) -> str:
    return f'U+{cp:04X}'


def _escape_char(c: str) -> str:
    return c if c.isprintable() else c.encode('unicode_escape').decode('ascii')


def escape_path(path: str) -> str:
    """Escapes non-printable characters so a file name cannot drive the terminal or forge lines."""
    return ''.join(_escape_char(c) for c in path)


def _printable(text: str) -> str:
    escaped = ''.join(_escape_char(c) for c in text)
    return escaped if len(escaped) <= _PAYLOAD_PREVIEW else escaped[:_PAYLOAD_PREVIEW] + '\u2026'


# How each kind of OSC finding is read, and what to call it.
_OSC_KINDS = {
    Category.OSC: (parse_osc, 'terminal escape OSC'),
    Category.ESCAPED_OSC: (parse_escaped_osc, 'escaped terminal escape OSC'),
}


def _describe_osc(finding: Finding) -> str:
    parse, kind = _OSC_KINDS[finding.category]
    sequence = parse(finding.codepoints)
    found = ('' if sequence.terminated else 'unterminated ') + kind
    if sequence.command is not None:
        found += f' {sequence.command}' + (f' ({sequence.name})' if sequence.name else '')
    payload = decode(finding.category, finding.codepoints)
    decoded = f' decodes to "{_printable(payload)}"' if payload else ''
    return f'{finding.category.value}: {found} "{_printable(sequence.body)}"{decoded}; risk: {sequence.risk}'


def describe(finding: Finding) -> str:
    """One-line explanation: category, what was found, any decoded payload, and the risk of an OSC sequence."""
    cps = finding.codepoints
    if finding.category in _OSC_KINDS:
        return _describe_osc(finding)
    if finding.category is Category.CONTROL_TOKEN:
        return f'{finding.category.value}: chat-template token "{_printable("".join(map(chr, cps)))}"'
    if len(cps) == 1:
        name = unicodedata.name(chr(cps[0]), '')
        found = f'1 hidden character {_codepoint(cps[0])}' + (f' {name}' if name else '')
    else:
        found = f'{len(cps)} hidden characters {_codepoint(cps[0])}..{_codepoint(cps[-1])}'
    payload = decode(finding.category, cps)
    decoded = f' decode to "{_printable(payload)}"' if payload else ''
    return f'{finding.category.value}: {found}{decoded}'


def format_text(path: str, finding: Finding) -> str:
    return f'{escape_path(path)}:{finding.line}:{finding.column}: {describe(finding)}'


def _escape_command_data(text: str) -> str:
    return text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')


def _escape_command_property(text: str) -> str:
    return _escape_command_data(text).replace(':', '%3A').replace(',', '%2C')


def _escape_command_path(path: str) -> str:
    """Escapes what could drive a terminal showing the log; CR and LF stay for percent-encoding,
    which GitHub decodes, so the annotation still names the real file."""
    return ''.join(c if c in '\r\n' else _escape_char(c) for c in path)


_TITLES = {
    Category.CONTROL_TOKEN: 'Chat-template token',
    Category.OSC: 'Terminal escape',
    Category.ESCAPED_OSC: 'Terminal escape',
}


def _title(category: Category) -> str:
    return _TITLES.get(category, 'Hidden Unicode')


def format_github(path: str, finding: Finding) -> str:
    """A workflow ::error command, so the finding shows inline on the PR diff."""
    props = ','.join([
        f'file={_escape_command_property(_escape_command_path(path))}',
        f'line={finding.line}',
        f'col={finding.column}',
        f'title={_escape_command_property(f"{_title(finding.category)} ({finding.category.value})")}',
    ])
    return f'::error {props}::{_escape_command_data(describe(finding))}'


class NotScanned(NamedTuple):
    """A file that could not be read as text. Fatal when its contents must be checked."""

    path: str
    reason: str
    fatal: bool


def _level(skipped: NotScanned) -> str:
    return 'error' if skipped.fatal else 'warning'


def format_not_scanned_text(skipped: NotScanned) -> str:
    return f'{escape_path(skipped.path)}: {_level(skipped)}: not scanned: {skipped.reason}'


def format_not_scanned_github(skipped: NotScanned) -> str:
    """A workflow ::warning (or ::error when fatal), so an unscanned file cannot pass unnoticed."""
    path = _escape_command_path(skipped.path)
    props = f'file={_escape_command_property(path)},title=Not scanned'
    return f'::{_level(skipped)} {props}::{_escape_command_data(f"{path}: {skipped.reason}")}'


_MARKDOWN_SYNTAX = re.compile(r'([\\`*_\[\]()!<>|~#&])')


def _escape_markdown(text: str) -> str:
    return _MARKDOWN_SYNTAX.sub(r'\\\1', text)


def _markdown_path(path: str) -> str:
    return _escape_markdown(escape_path(path))


def _findings_markdown(results: Sequence[tuple[str, Finding]]) -> str:
    if not results:
        return '### Hidden Unicode: none found\n'
    rows = [
        f'| {_markdown_path(path)} | {f.line}:{f.column} | {f.category.value} | {_escape_markdown(describe(f))} |'
        for path, f in results
    ]
    header = ['### Hidden Unicode found', '', '| File | Line:Col | Category | Detail |', '|---|---|---|---|']
    return '\n'.join(header + rows) + '\n'


def _not_scanned_markdown(skipped: Sequence[NotScanned]) -> str:
    if not skipped:
        return ''
    rows = [f'| {_markdown_path(s.path)} | {_level(s)} | {_escape_markdown(s.reason)} |' for s in skipped]
    header = ['', '### Not scanned', '', '| File | Level | Reason |', '|---|---|---|']
    return '\n'.join(header + rows) + '\n'


def summary_markdown(results: Sequence[tuple[str, Finding]], skipped: Sequence[NotScanned] = ()) -> str:
    """Markdown tables for $GITHUB_STEP_SUMMARY: findings, then files that could not be scanned."""
    return _findings_markdown(results) + _not_scanned_markdown(skipped)
