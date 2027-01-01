"""Property-based (fuzz) tests: invariants that must hold for any input."""

import string

from hypothesis import assume, given
from hypothesis import strategies as st

from unicode_smuggling_guard.categories import Category, classify
from unicode_smuggling_guard.decode import decode
from unicode_smuggling_guard.escaped import scan_escaped_osc
from unicode_smuggling_guard.report import describe, format_github, format_text, summary_markdown
from unicode_smuggling_guard.scanner import Finding, scan
from unicode_smuggling_guard.tokens import scan_control_tokens

ASCII_PREFIX = st.text(alphabet=string.ascii_letters + string.digits + ' .,', max_size=40)
# Tag characters mirror ASCII only, so tag payloads are drawn from U+0000-007F.
ASCII_TEXT = st.text(alphabet=st.characters(max_codepoint=0x7F))
# Random text almost never holds a run of selectors from different blocks.
SELECTOR_RUNS = st.text(alphabet=[chr(cp) for cp in [0xFE00, 0xFE0F, 0xE0100, 0xE01EF, 0x180B, 0x180F]] + ['a'])
# Scripts whose rendering never depends on ZWJ/ZWNJ: Latin, Greek, Cyrillic, Hebrew, CJK, Hangul.
NON_JOINING_LETTERS = st.one_of(
    st.characters(min_codepoint=lo, max_codepoint=hi, categories=['L'])
    for lo, hi in [(0x41, 0x24F), (0x370, 0x3FF), (0x400, 0x4FF), (0x5D0, 0x5EA), (0x4E00, 0x9FFF), (0xAC00, 0xD7A3)]
)


def _tags(text):
    return ''.join(chr(0xE0000 + ord(c)) for c in text)


def _variation_selectors(data):
    return ''.join(chr(0xFE00 + b) if b < 16 else chr(0xE0100 + b - 16) for b in data)


def _char_at(text, line, column):
    return text.split('\n')[line - 1][column - 1]


@given(st.characters())
def test_classify_accepts_every_code_point(ch):
    assert classify(ch) is None or isinstance(classify(ch), Category)


@given(st.text())
def test_findings_point_at_the_characters_they_report(text):
    for finding in scan(text):
        for offset, cp in enumerate(finding.codepoints):
            assert ord(_char_at(text, finding.line, finding.column + offset)) == cp
            # An OSC finding quotes the whole sequence, printable body included.
            assert finding.category is Category.OSC or classify(chr(cp)) is finding.category


@given(st.text())
def test_text_without_hidden_characters_is_clean(text):
    assume(all(classify(c) is None for c in text))
    assert scan(text) == []


@given(NON_JOINING_LETTERS, st.sampled_from(['\u200c', '\u200d']), NON_JOINING_LETTERS)
def test_joiner_between_letters_of_non_joining_scripts_is_flagged(before, joiner, after):
    assert scan(before + joiner + after) == [Finding(1, 2, Category.ZERO_WIDTH, (ord(joiner),))]


@given(ASCII_PREFIX, st.text(alphabet=string.ascii_letters + string.digits + string.punctuation + ' ', min_size=1))
def test_tag_smuggled_ascii_is_found_and_decoded(prefix, payload):
    assume(payload.strip())
    [finding] = scan(prefix + _tags(payload))
    assert finding.category is Category.TAG
    assert decode(finding.category, finding.codepoints) == payload


@given(ASCII_PREFIX, st.text(min_size=2))
def test_variation_selector_smuggled_text_is_found_and_decoded(prefix, payload):
    assume(any(c.isprintable() and not c.isspace() for c in payload))
    [finding] = scan(prefix + '\U0001F600' + _variation_selectors(payload.encode('utf-8')))
    assert finding.category is Category.VARIATION_SELECTOR
    assert decode(finding.category, finding.codepoints) == payload


@given(st.text(), ASCII_TEXT)
def test_github_annotation_is_always_a_single_command(path, payload):
    for finding in scan('x' + _tags(payload) + '\u202e' + _variation_selectors(payload.encode('utf-8'))):
        line = format_github(path, finding)
        assert '\n' not in line and '\r' not in line
        assert line.startswith('::error file=')


@given(ASCII_TEXT)
def test_terminal_output_has_no_control_characters_from_payload(payload):
    for finding in scan('x' + _tags(payload)):
        assert all(c.isprintable() for c in format_text('a.md', finding))


@given(ASCII_TEXT)
def test_summary_row_count_matches_findings(payload):
    findings = [('a.md', f) for f in scan('x' + _tags(payload) + '\u200b')]
    table_rows = [r for r in summary_markdown(findings).split('\n') if r.startswith('| a.md |')]
    assert len(table_rows) == len(findings)


@given(st.text() | SELECTOR_RUNS)
def test_describe_never_raises(text):
    for finding in scan(text):
        assert describe(finding).startswith(finding.category.value + ':')


OSC_BODY = st.text(alphabet=st.characters(exclude_characters='\x07\x18\x1a\x1b\x9c\r\n'))


@given(ASCII_PREFIX, st.sampled_from(['\x1b]', '\x9d']), OSC_BODY, st.sampled_from(['\x07', '\x1b\\', '\x9c']))
def test_osc_sequence_is_found_whole(prefix, introducer, body, terminator):
    sequence = introducer + body + terminator
    assert scan(prefix + sequence + 'x')[0] == Finding(1, len(prefix) + 1, Category.OSC, tuple(map(ord, sequence)))


@given(st.text(alphabet=st.sampled_from('\x1b]\x9d\x9c\x07\\;052ab\n')))
def test_osc_output_is_single_line_and_printable(text):
    for finding in scan(text):
        assert format_text('a.md', finding).isprintable()
        assert format_github('a.md', finding).isprintable()


ESCAPED_OSC_TEXT = st.text(alphabet=st.sampled_from('\\e]x1b037a;52u{}\n '))


@given(st.text() | ESCAPED_OSC_TEXT)
def test_escaped_osc_points_at_the_text_it_reports(text):
    for finding in scan_escaped_osc(text):
        sequence = ''.join(map(chr, finding.codepoints))
        line = text.split('\n')[finding.line - 1]
        assert line[finding.column - 1:finding.column - 1 + len(sequence)] == sequence


@given(st.text() | ESCAPED_OSC_TEXT)
def test_escaped_osc_output_is_single_line_and_printable(text):
    for finding in scan_escaped_osc(text):
        assert describe(finding).startswith('escaped-osc: ')
        assert format_text('a.md', finding).isprintable()
        assert format_github('a.md', finding).isprintable()


@given(st.text())
def test_control_tokens_point_at_the_text_they_report(text):
    for finding in scan_control_tokens(text):
        token = ''.join(map(chr, finding.codepoints))
        line = text.split('\n')[finding.line - 1]
        assert line[finding.column - 1:finding.column - 1 + len(token)] == token


@given(st.text(), st.text())
def test_control_token_output_is_single_line_and_printable(prefix, name):
    for finding in scan_control_tokens(prefix + '<\uff5c' + name + '\uff5c>'):
        assert all(c.isprintable() for c in format_text('a.md', finding))
        assert '\n' not in format_github('a.md', finding)
