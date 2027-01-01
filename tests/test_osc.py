"""Recognizing OSC terminal escape sequences and reading their command."""

import pytest

from unicode_smuggling_guard.osc import find_escaped_sequences, find_sequences, parse, parse_escaped


def _cps(text):
    return tuple(map(ord, text))


def test_finds_sequence_ended_by_bel():
    assert list(find_sequences('a\x1b]0;title\x07b')) == [(1, 11)]


def test_finds_sequence_ended_by_string_terminator():
    assert list(find_sequences('\x1b]8;;http://e.test\x1b\\x')) == [(0, 20)]


def test_finds_c1_introducer_and_terminator():
    assert list(find_sequences('a\x9d52;c;Zm9v\x9cb')) == [(1, 12)]


def test_finds_each_of_two_adjacent_sequences():
    assert list(find_sequences('\x1b]0;a\x07\x1b]0;b\x07')) == [(0, 6), (6, 12)]


def test_unterminated_sequence_ends_at_the_line_break():
    assert list(find_sequences('\x1b]0;a\nb')) == [(0, 5)]


def test_unterminated_sequence_ends_where_another_escape_aborts_it():
    assert list(find_sequences('\x1b]0;a\x1b[0m')) == [(0, 5)]


def test_other_escape_sequences_are_not_osc():
    assert list(find_sequences('\x1b[31mred\x1b[0m \x1bP1$r\x1b\\')) == []


def test_parse_reads_command_number_and_body():
    sequence = parse(_cps('\x1b]8;;http://e.test\x1b\\'))
    assert (sequence.command, sequence.body, sequence.terminated) == (8, '8;;http://e.test', True)
    assert sequence.name == 'hyperlink'


def test_parse_c1_form():
    sequence = parse(_cps('\x9d52;c;Zm9v\x9c'))
    assert (sequence.command, sequence.body, sequence.terminated) == (52, '52;c;Zm9v', True)
    assert sequence.name == 'clipboard'


def test_parse_unterminated():
    sequence = parse(_cps('\x1b]0;a'))
    assert (sequence.command, sequence.body, sequence.terminated) == (0, '0;a', False)


def test_parse_unknown_command_has_no_name():
    assert parse(_cps('\x1b]999;x\x07')).name is None


def test_parse_body_without_a_number_has_no_command():
    sequence = parse(_cps('\x1b]abc\x07'))
    assert (sequence.command, sequence.body, sequence.name) == (None, 'abc', None)


def test_parse_huge_command_number_is_not_a_command():
    assert parse(_cps('\x1b]' + '9' * 5000 + '\x07')).command is None


def _escaped_spans(text):
    return list(find_escaped_sequences(text))


@pytest.mark.parametrize('escape', [
    r'\033', r'\33', r'\0033', r'\x1b', r'\x1B', r'\e', r'\E', r'\u001b', r'\u001B', r'\U0000001b', r'\u{1b}',
    r'\x{1B}', r'\\033', r'\\x1b', r'\\u001b',
])
def test_finds_escaped_sequence_for_each_spelling_of_escape(escape):
    text = 'printf "' + escape + r']0;t\a"'
    assert _escaped_spans(text) == [(8, len(text) - 1)]


@pytest.mark.parametrize('bel', [r'\a', r'\007', r'\7', r'\x07', r'\u0007', r'\\a', r'\\x07', '\x07'])
def test_escaped_sequence_ends_at_each_spelling_of_bel(bel):
    text = r'\e]0;t' + bel + 'x'
    assert _escaped_spans(text) == [(0, len(text) - 1)]


@pytest.mark.parametrize('terminator', [r'\e\\', r'\033\\', r'\x1b\\', r'\e\\\\', r'\x1b\x5c', r'\033\134'])
def test_escaped_sequence_ends_at_escaped_string_terminator(terminator):
    text = r'\e]8;;http://e.test' + terminator + 'x'
    assert _escaped_spans(text) == [(0, len(text) - 1)]


def test_finds_each_of_two_escaped_sequences_on_a_line():
    text = r'\e]8;;http://e.test\e\\docs\e]8;;\e\\'
    assert _escaped_spans(text) == [(0, 23), (27, 37)]


def test_unterminated_escaped_sequence_ends_at_the_line_break():
    assert _escaped_spans('\\e]0;a\nb') == [(0, 6)]


def test_unterminated_escaped_sequence_ends_where_another_escape_aborts_it():
    assert _escaped_spans(r'\e]0;a\e[0m') == [(0, 6)]


@pytest.mark.parametrize('text', [
    r'\e[31mred\e[0m',  # CSI
    r'\x1b\]',  # a regex for the introducer, not the introducer
    r'\0331]',  # octal 331, not ESC
    r'\x1bc]',  # hex 1bc
    r'\u001b1]',
    r'\end]',
    'e]0;t',
    '\x1b]0;t\x07',  # the real sequence is the scanner's finding
])
def test_not_an_escaped_osc(text):
    assert _escaped_spans(text) == []


def test_parse_escaped_reads_command_number_and_body():
    sequence = parse_escaped(_cps(r'\033]8;;http://e.test\033\\'))
    assert (sequence.command, sequence.body, sequence.terminated) == (8, '8;;http://e.test', True)
    assert sequence.name == 'hyperlink'


def test_parse_escaped_bel_terminated():
    sequence = parse_escaped(_cps(r'\\x1b]52;c;Zm9v\\x07'))
    assert (sequence.command, sequence.body, sequence.terminated) == (52, '52;c;Zm9v', True)


def test_parse_escaped_unterminated():
    sequence = parse_escaped(_cps(r'\e]0;a'))
    assert (sequence.command, sequence.body, sequence.terminated) == (0, '0;a', False)


@pytest.mark.parametrize(('command', 'risk'), [
    (0, 'sets the window title, which can show misleading text'),
    (1, 'sets the icon name, which can show misleading text'),
    (2, 'sets the window title, which can show misleading text'),
    (4, 'changes terminal colors, which can make text invisible'),
    (7, 'changes the working directory the terminal reports'),
    (8, 'the visible link text can open a different address'),
    (9, 'shows a desktop notification with text the file chooses'),
    (10, 'changes terminal colors, which can make text invisible'),
    (11, 'changes terminal colors, which can make text invisible'),
    (12, 'changes terminal colors, which can make text invisible'),
    (52, 'writes the clipboard, so the next paste can run a command'),
    (777, 'shows a desktop notification with text the file chooses'),
    (1337, 'runs an iTerm2 command, such as a file transfer'),
])
def test_each_named_command_states_its_risk(command, risk):
    sequence = parse(_cps(f'\x1b]{command};x\x07'))
    assert sequence.name is not None
    assert sequence.risk == risk


def test_unknown_command_and_missing_number_have_the_general_risk():
    general = 'makes the terminal act instead of printing text'
    assert parse(_cps('\x1b]999;x\x07')).risk == general
    assert parse(_cps('\x1b]abc\x07')).risk == general


def test_clipboard_query_risk_differs_from_clipboard_write():
    assert parse(_cps('\x1b]52;c;?\x07')).risk == 'asks the terminal to send the clipboard contents back as input'
    assert parse_escaped(_cps(r'\e]52;c;?\a')).risk == 'asks the terminal to send the clipboard contents back as input'
