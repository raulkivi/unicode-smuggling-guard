"""Rendering findings for terminals, GitHub annotations and job summaries."""

from unicode_smuggling_guard.categories import Category
from unicode_smuggling_guard.report import (
    NotScanned,
    describe,
    escape_path,
    format_github,
    format_not_scanned_github,
    format_not_scanned_text,
    format_text,
    summary_markdown,
)
from unicode_smuggling_guard.scanner import Finding


def _tag_finding(text, line=3, column=7):
    return Finding(line, column, Category.TAG, tuple(0xE0000 + ord(c) for c in text))


ZWSP = Finding(1, 4, Category.ZERO_WIDTH, (0x200B,))


def test_single_character_is_named():
    assert describe(ZWSP) == 'zero-width: 1 hidden character U+200B ZERO WIDTH SPACE'


def test_run_shows_range_and_decoded_payload():
    assert describe(_tag_finding('Hi')) == 'tag: 2 hidden characters U+E0048..U+E0069 decode to "Hi"'


def test_decoded_payload_escapes_control_characters():
    message = describe(_tag_finding('a\x1b'))
    assert '\x1b' not in message


def test_decoded_newlines_are_escaped():
    vs_newline = Finding(1, 1, Category.VARIATION_SELECTOR, (0xE0100 + ord('a') - 16, 0xFE0A, 0xE0100 + ord('b') - 16))
    assert describe(vs_newline).endswith('decode to "a\\nb"')


def test_long_payload_is_truncated():
    message = describe(_tag_finding('x' * 500))
    assert message.endswith('\u2026"')
    assert len(message) < 250


def test_text_format_is_compiler_style():
    assert format_text('docs/a.md', ZWSP) == 'docs/a.md:1:4: zero-width: 1 hidden character U+200B ZERO WIDTH SPACE'


def test_github_format_is_error_annotation():
    assert format_github('docs/a.md', ZWSP) == (
        '::error file=docs/a.md,line=1,col=4,title=Hidden Unicode (zero-width)::'
        'zero-width: 1 hidden character U+200B ZERO WIDTH SPACE'
    )


def test_github_format_cannot_be_broken_by_payload():
    # A smuggled newline must not start a new workflow command.
    finding = _tag_finding('x\n::set-env name=A::b')
    line = format_github('a.md', finding)
    assert '\n' not in line and '\r' not in line
    assert line.startswith('::error ')


def test_github_format_escapes_percent_in_message():
    assert '%25' in format_github('a.md', _tag_finding('100%'))


def test_github_format_escapes_property_separators_in_path():
    assert format_github('a,b:c%.md', ZWSP).startswith('::error file=a%2Cb%3Ac%25.md,')


def test_summary_lists_each_finding_in_a_table():
    summary = summary_markdown([('a.md', ZWSP), ('b.md', _tag_finding('Hi'))])
    assert summary.startswith('### Hidden Unicode found\n')
    assert '| a.md | 1:4 | zero-width |' in summary
    assert '| b.md | 3:7 | tag |' in summary


def test_summary_neutralises_markdown_in_payload():
    summary = summary_markdown([('a.md', _tag_finding('![x](https://evil.test/p.png)|'))])
    assert '![x](' not in summary
    assert '\\|' in summary


def test_empty_summary_reports_clean_scan():
    assert summary_markdown([]) == '### Hidden Unicode: none found\n'


IM_START = Finding(2, 5, Category.CONTROL_TOKEN, tuple(map(ord, '<|im_start|>')))


def test_control_token_is_quoted():
    assert describe(IM_START) == 'control-token: chat-template token "<|im_start|>"'


def test_control_token_annotation_has_its_own_title():
    assert format_github('SKILL.md', IM_START).startswith(
        '::error file=SKILL.md,line=2,col=5,title=Chat-template token (control-token)::'
    )


def test_control_token_is_escaped_in_summary():
    assert '\\<\\|im\\_start\\|\\>' in summary_markdown([('SKILL.md', IM_START)])


BINARY = NotScanned('a.bin', 'contains NUL bytes', fatal=False)
AGENT = NotScanned('SKILL.md', 'contains NUL bytes', fatal=True)


def test_not_scanned_text_is_a_warning_or_an_error():
    assert format_not_scanned_text(BINARY) == 'a.bin: warning: not scanned: contains NUL bytes'
    assert format_not_scanned_text(AGENT) == 'SKILL.md: error: not scanned: contains NUL bytes'


def test_not_scanned_github_annotation_level_follows_fatality():
    assert format_not_scanned_github(BINARY) == '::warning file=a.bin,title=Not scanned::a.bin: contains NUL bytes'
    assert format_not_scanned_github(AGENT).startswith('::error file=SKILL.md,title=Not scanned::')


def test_not_scanned_github_annotation_escapes_path():
    line = format_not_scanned_github(NotScanned('a,b:\n::error::x', 'r', fatal=False))
    assert '\n' not in line
    assert line.startswith('::warning file=a%2Cb%3A%0A%3A%3Aerror%3A%3Ax,')


def test_summary_lists_files_not_scanned():
    summary = summary_markdown([], [BINARY, AGENT])
    assert summary.startswith('### Hidden Unicode: none found\n')
    assert '### Not scanned' in summary
    assert '| a.bin | warning | contains NUL bytes |' in summary
    assert '| SKILL.md | error | contains NUL bytes |' in summary


def test_summary_escapes_markdown_in_skipped_path():
    assert '| \\[x\\]\\(y\\) |' in summary_markdown([], [NotScanned('[x](y)', 'r', fatal=False)])


def test_text_format_escapes_terminal_escape_in_path():
    line = format_text('x\x1b[31m.txt', ZWSP)
    assert '\\x1b' in line
    assert '\x1b' not in line


def test_text_format_escapes_newline_in_path():
    # A raw newline would let a file name forge extra output lines.
    line = format_text('a\nb.txt', ZWSP)
    assert '\\n' in line
    assert '\n' not in line


def test_text_format_escapes_bidi_control_in_path():
    assert '\\u202e' in format_text('a\u202eb.txt', ZWSP)


def test_text_format_keeps_printable_path_unchanged():
    detail = ': zero-width: 1 hidden character U+200B ZERO WIDTH SPACE'
    assert format_text('\u00fcber/\u4e00.md', ZWSP) == '\u00fcber/\u4e00.md:1:4' + detail
    assert format_text('dir name/a.md', ZWSP) == 'dir name/a.md:1:4' + detail


def test_not_scanned_text_escapes_terminal_escape_in_path():
    line = format_not_scanned_text(NotScanned('x\x1b[31m.bin', 'contains NUL bytes', fatal=False))
    assert '\\x1b' in line
    assert '\x1b' not in line


def test_escape_path_leaves_printable_text_and_does_not_truncate():
    path = 'dir name/\u00fcber/' + 'x' * 300
    assert escape_path(path) == path


def test_escape_path_uses_unicode_escapes_for_non_printable():
    assert escape_path('a\x00\u200fb') == 'a\\x00\\u200fb'


def test_github_format_path_is_unchanged_for_plain_path():
    assert format_github('docs/a.md', ZWSP).startswith('::error file=docs/a.md,line=1,col=4,')


def test_github_format_escapes_terminal_escape_in_path():
    line = format_github('x\x1b]0;t\x07.md', ZWSP)
    assert line.startswith('::error file=x\\x1b]0;t\\x07.md,')
    assert '\x1b' not in line and '\x07' not in line


def test_github_format_keeps_line_breaks_in_path_percent_encoded():
    # GitHub decodes %0A, so the annotation still names the real file.
    assert format_github('a\nb.md', ZWSP).startswith('::error file=a%0Ab.md,')


def test_not_scanned_github_annotation_escapes_terminal_escape_in_path():
    line = format_not_scanned_github(NotScanned('x\x1b[31m.bin', 'contains NUL bytes', fatal=False))
    assert line == '::warning file=x\\x1b[31m.bin,title=Not scanned::x\\x1b[31m.bin: contains NUL bytes'


def test_summary_escapes_control_characters_in_path():
    # A raw newline would end the table row and let a file name inject Markdown.
    summary = summary_markdown([('a\nb\x1b.md', ZWSP)], [NotScanned('c\nd\x1b.bin', 'r', fatal=False)])
    assert '\x1b' not in summary
    assert '| a\\\\nb\\\\x1b.md | 1:4 |' in summary
    assert '| c\\\\nd\\\\x1b.bin | warning |' in summary


HYPERLINK_RISK = '; risk: the visible link text can open a different address'
CLIPBOARD_RISK = '; risk: writes the clipboard, so the next paste can run a command'
TITLE_RISK = '; risk: sets the window title, which can show misleading text'
GENERIC_RISK = '; risk: makes the terminal act instead of printing text'


def _osc_finding(text):
    return Finding(1, 2, Category.OSC, tuple(map(ord, text)))


def test_osc_names_the_command_and_quotes_the_body():
    message = describe(_osc_finding('\x1b]8;;http://e.test\x1b\\'))
    assert message == 'osc: terminal escape OSC 8 (hyperlink) "8;;http://e.test"' + HYPERLINK_RISK


def test_osc_clipboard_payload_is_decoded():
    message = describe(_osc_finding('\x1b]52;c;cm0gLXJmIC8=\x07'))
    assert message == (
        'osc: terminal escape OSC 52 (clipboard) "52;c;cm0gLXJmIC8=" decodes to "rm -rf /"' + CLIPBOARD_RISK
    )


def test_osc_unknown_command_shows_only_its_number():
    assert describe(_osc_finding('\x1b]999;x\x07')) == 'osc: terminal escape OSC 999 "999;x"' + GENERIC_RISK


def test_osc_without_a_command_number():
    assert describe(_osc_finding('\x1b]abc\x07')) == 'osc: terminal escape OSC "abc"' + GENERIC_RISK


def test_osc_unterminated_is_marked():
    message = describe(_osc_finding('\x1b]0;a'))
    assert message == 'osc: unterminated terminal escape OSC 0 (window title) "0;a"' + TITLE_RISK


def test_osc_body_is_escaped_and_truncated():
    message = describe(_osc_finding('\x1b]0;a\x00' + 'x' * 500 + '\x07'))
    assert message.isprintable()
    assert '\\x00' in message
    assert message.endswith('\u2026"' + TITLE_RISK)


def test_osc_annotation_has_its_own_title():
    line = format_github('a.md', _osc_finding('\x1b]0;t\x07'))
    assert line.startswith('::error file=a.md,line=1,col=2,title=Terminal escape (osc)::osc: ')
    assert '\x1b' not in line and '\x07' not in line


def _escaped_osc_finding(text):
    return Finding(1, 2, Category.ESCAPED_OSC, tuple(map(ord, text)))


def test_escaped_osc_names_the_command_and_quotes_the_body():
    message = describe(_escaped_osc_finding(r'\033]8;;http://e.test\033\\'))
    assert message == 'escaped-osc: escaped terminal escape OSC 8 (hyperlink) "8;;http://e.test"' + HYPERLINK_RISK


def test_escaped_osc_clipboard_payload_is_decoded():
    message = describe(_escaped_osc_finding(r'\e]52;c;cm0gLXJmIC8=\a'))
    assert message == (
        'escaped-osc: escaped terminal escape OSC 52 (clipboard) "52;c;cm0gLXJmIC8=" decodes to "rm -rf /"'
        + CLIPBOARD_RISK
    )


def test_escaped_osc_unterminated_is_marked():
    message = describe(_escaped_osc_finding(r'\e]0;a'))
    assert message == 'escaped-osc: unterminated escaped terminal escape OSC 0 (window title) "0;a"' + TITLE_RISK


def test_escaped_osc_annotation_has_the_terminal_escape_title():
    line = format_github('SKILL.md', _escaped_osc_finding(r'\e]0;t\a'))
    assert line.startswith('::error file=SKILL.md,line=1,col=2,title=Terminal escape (escaped-osc)::escaped-osc: ')


def test_osc_clipboard_query_has_its_own_risk():
    message = describe(_osc_finding('\x1b]52;c;?\x07'))
    assert message == (
        'osc: terminal escape OSC 52 (clipboard) "52;c;?"'
        '; risk: asks the terminal to send the clipboard contents back as input'
    )


def test_osc_risk_follows_a_truncated_body():
    message = describe(_osc_finding('\x1b]8;;http://e.test/' + 'x' * 500 + '\x07'))
    assert message.endswith('\u2026"' + HYPERLINK_RISK)
