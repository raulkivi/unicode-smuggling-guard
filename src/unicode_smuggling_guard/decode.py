"""Recovers the text an attacker encoded into a run of hidden characters or an OSC sequence."""

import base64
import binascii
from collections.abc import Sequence

from . import osc
from .categories import Category

_TAG_BASE = 0xE0000
_TAG_PRINTABLE = (0xE0020, 0xE007E)


def _decode_tags(codepoints: Sequence[int]) -> str:
    lo, hi = _TAG_PRINTABLE
    return ''.join(chr(cp - _TAG_BASE) for cp in codepoints if lo <= cp <= hi)


def _variation_selector_byte(cp: int) -> int | None:
    # VS1-16 carry bytes 0-15, VS17-256 carry bytes 16-255.
    # Mongolian free variation selectors (U+180B-180F) have no byte encoding.
    if 0xFE00 <= cp <= 0xFE0F:
        return cp - 0xFE00
    if 0xE0100 <= cp <= 0xE01EF:
        return cp - 0xE0100 + 16
    return None


def _decode_variation_selectors(codepoints: Sequence[int]) -> str | None:
    data = [_variation_selector_byte(cp) for cp in codepoints]
    if None in data:
        return None
    try:
        return bytes(data).decode('utf-8')
    except UnicodeDecodeError:
        return None


def _decode_osc_clipboard(sequence: osc.OscSequence) -> str | None:
    """The text an OSC 52 sequence puts on the clipboard: its third field, in base64."""
    fields = sequence.body.split(';')
    if sequence.command != osc.CLIPBOARD or len(fields) != 3:
        return None
    try:
        return base64.b64decode(fields[2], validate=True).decode('utf-8')
    except (binascii.Error, UnicodeDecodeError):
        return None


_DECODERS = {
    Category.TAG: _decode_tags,
    Category.VARIATION_SELECTOR: _decode_variation_selectors,
    Category.OSC: lambda codepoints: _decode_osc_clipboard(osc.parse(codepoints)),
    Category.ESCAPED_OSC: lambda codepoints: _decode_osc_clipboard(osc.parse_escaped(codepoints)),
}


def _has_readable_text(text: str) -> bool:
    return any(c.isprintable() and not c.isspace() for c in text)


def decode(category: Category, codepoints: Sequence[int]) -> str | None:
    """Return the hidden text, or None if the run encodes nothing readable."""
    decoder = _DECODERS.get(category)
    if decoder is None:
        return None
    text = decoder(codepoints)
    return text if text and _has_readable_text(text) else None
