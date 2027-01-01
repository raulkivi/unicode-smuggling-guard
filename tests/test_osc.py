"""Recognizing OSC terminal escape sequences and reading their command."""

from unicode_smuggling_guard.osc import find_sequences, parse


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
