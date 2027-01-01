"""Finding OSC terminal escape sequences written as source text."""

from unicode_smuggling_guard.categories import Category
from unicode_smuggling_guard.escaped import scan_escaped_osc
from unicode_smuggling_guard.scanner import Finding


def _finding(line, column, text):
    return Finding(line, column, Category.ESCAPED_OSC, tuple(map(ord, text)))


def test_escaped_osc_is_one_finding_with_its_text():
    command = r'\033]52;c;cm0gLXJmIC8=\a'
    assert scan_escaped_osc('Run: printf "' + command + '"') == [_finding(1, 14, command)]


def test_escaped_osc_positions_across_lines():
    text = 'a\n\nbb \\e]0;x\\a and \\e]0;y\\a\n\\x1b]0;z\\x07'
    assert scan_escaped_osc(text) == [
        _finding(3, 4, r'\e]0;x\a'),
        _finding(3, 17, r'\e]0;y\a'),
        _finding(4, 1, r'\x1b]0;z\x07'),
    ]


def test_text_without_escaped_osc_is_clean():
    assert scan_escaped_osc('plain text with \\n and \\e[31m colors') == []
