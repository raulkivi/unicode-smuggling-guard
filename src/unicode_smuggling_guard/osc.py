"""Recognizes OSC (Operating System Command) terminal escape sequences.

An OSC makes the terminal act instead of print: set the window title, write the
clipboard (OSC 52), or turn the following text into a hyperlink to another address
(OSC 8). Its body is printable, so only the introducer and terminator are hidden.
"""

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

# ESC ] or the C1 control U+009D opens the sequence; BEL, ESC \ or the C1 control
# U+009C closes it. CAN, SUB or another ESC abort it, and a line break ends the
# match so that an unterminated sequence stays a one-line finding.
_SEQUENCE = re.compile(r'(?:\x1b\]|\x9d)[^\x07\x18\x1a\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)?')
_INTRODUCER = re.compile(r'\x1b\]|\x9d')
_TERMINATOR = re.compile(r'(?:\x07|\x1b\\|\x9c)\Z')

# The same sequence written as source text, which a shell, printf or a JSON parser
# turns into the real one: ESC as \033, \x1b, \e or \u001b, BEL as \a, \007 or \x07,
# and ESC \ as an escaped ESC and one to four backslashes. Up to four backslashes may
# open an escape (\\033 inside a JSON string); the bound keeps matching linear.
_ESC = r'\\{1,4}(?:0{0,2}33|x1[bB]|x\{0*1[bB]\}|u001[bB]|u\{0*1[bB]\}|U0000001[bB]|[eE])'
_BEL = r'(?:\\{1,4}(?:0{0,2}7(?![0-7])|x07|x\{0*7\}|u0007|u\{0*7\}|U00000007|a)|\x07)'
_ST = _ESC + r'(?:\\{1,4}(?:x5[cC]|0{0,2}134|u005[cC])|\\{1,4})'
_ESCAPED_INTRODUCER = re.compile(_ESC + r'\]')
_ESCAPED_TERMINATOR = re.compile(f'(?:{_BEL}|{_ST})\\Z')
_ESCAPED_SEQUENCE = re.compile(
    f'{_ESC}\\](?:(?!{_ESC}|{_BEL})[^\\x18\\x1a\\x1b\\x9c\\r\\n])*(?:{_BEL}|{_ST})?'
)
# Real command numbers have at most four digits; longer digit strings are just body text.
_COMMAND = re.compile(r'[0-9]{1,4}(?![0-9])')

_TITLE_RISK = 'sets the window title, which can show misleading text'
_COLOR_RISK = 'changes terminal colors, which can make text invisible'
_NOTIFICATION_RISK = 'shows a desktop notification with text the file chooses'
_GENERAL_RISK = 'makes the terminal act instead of printing text'
_CLIPBOARD_QUERY_RISK = 'asks the terminal to send the clipboard contents back as input'

# Command number: what it is called, and what it lets a file do to the reader's terminal.
_COMMANDS = {
    0: ('window title', _TITLE_RISK),
    1: ('icon name', 'sets the icon name, which can show misleading text'),
    2: ('window title', _TITLE_RISK),
    4: ('color palette', _COLOR_RISK),
    7: ('working directory', 'changes the working directory the terminal reports'),
    8: ('hyperlink', 'the visible link text can open a different address'),
    9: ('notification', _NOTIFICATION_RISK),
    10: ('text color', _COLOR_RISK),
    11: ('background color', _COLOR_RISK),
    12: ('cursor color', _COLOR_RISK),
    52: ('clipboard', 'writes the clipboard, so the next paste can run a command'),
    777: ('notification', _NOTIFICATION_RISK),
    1337: ('iTerm2 command', 'runs an iTerm2 command, such as a file transfer'),
}

CLIPBOARD = 52


@dataclass(frozen=True)
class OscSequence:
    """One sequence: its command number if it has one, its body, and whether it was closed."""

    command: int | None
    body: str
    terminated: bool

    @property
    def name(self) -> str | None:
        """What the command does, for the ones that matter to a reviewer."""
        return _COMMANDS.get(self.command, (None, _GENERAL_RISK))[0]

    @property
    def risk(self) -> str:
        """What the sequence lets a file do to the reader's terminal."""
        if self.command == CLIPBOARD and self.body.endswith(';?'):
            return _CLIPBOARD_QUERY_RISK
        return _COMMANDS.get(self.command, (None, _GENERAL_RISK))[1]


def find_sequences(text: str) -> Iterator[tuple[int, int]]:
    """Yield the (start, end) of every OSC sequence in *text*, in order."""
    return (match.span() for match in _SEQUENCE.finditer(text))


def find_escaped_sequences(text: str) -> Iterator[tuple[int, int]]:
    """Yield the (start, end) of every OSC sequence written as source text in *text*, in order."""
    return (match.span() for match in _ESCAPED_SEQUENCE.finditer(text))


def _parse(codepoints: Sequence[int], introducer: re.Pattern[str], terminator: re.Pattern[str]) -> OscSequence:
    text = ''.join(map(chr, codepoints))
    end = terminator.search(text)
    body = text[introducer.match(text).end():end.start() if end else len(text)]
    command = _COMMAND.match(body)
    return OscSequence(int(command.group()) if command else None, body, end is not None)


def parse(codepoints: Sequence[int]) -> OscSequence:
    """Split the code points of one sequence, as found by find_sequences."""
    return _parse(codepoints, _INTRODUCER, _TERMINATOR)


def parse_escaped(codepoints: Sequence[int]) -> OscSequence:
    """Split the code points of one sequence, as found by find_escaped_sequences."""
    return _parse(codepoints, _ESCAPED_INTRODUCER, _ESCAPED_TERMINATOR)
