"""Finds OSC terminal escape sequences written as source text, such as \\033]52;... in a printf command.

The text is visible and harmless until something interprets the escapes. An agent
that runs the command an instruction file gives it does exactly that.
"""

from .categories import Category
from .osc import find_escaped_sequences
from .scanner import Finding, locate


def scan_escaped_osc(text: str) -> list[Finding]:
    """Return every OSC sequence written as source text in *text*, in order."""
    return locate(text, find_escaped_sequences(text), Category.ESCAPED_OSC)
