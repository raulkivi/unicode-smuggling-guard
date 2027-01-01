# Changelog

Last changed: 2027-01-01 · Source: <https://github.com/raulkivi/unicode-smuggling-guard>

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

## [1.5.0] - 2027-01-01

### Added
- New category `osc`: an OSC terminal escape sequence (`ESC ]` or U+009D, a body, then BEL, `ESC \` or U+009C) is reported as one finding that names the command and quotes its body, for example `osc: terminal escape OSC 8 (hyperlink) "8;;http://example.test"; risk: the visible link text can open a different address`. An OSC 52 clipboard payload is decoded from base64. Each finding ends with the risk of its command. An unterminated sequence is reported up to the end of its line.
- New category `escaped-osc`, for agent files and standard input: an OSC sequence written as source text, such as `printf '\033]52;c;…\a'`, is reported like `osc`. ESC may be spelled `\033`, `\x1b`, `\e`, `\u001b` and their variants (`\33`, `\0033`, `\x{1b}`, `\E`, `\u{1b}`, `\U0000001b`), each with up to four backslashes, as inside a JSON string. Other files are not checked, because scripts set terminal titles this way on purpose.

### Changed
- The escape and terminator characters of an OSC sequence are reported as one `osc` finding instead of separate `control` findings. `--ignore control` no longer hides them; add `--ignore osc` to skip them.

### Security
- GitHub annotations and the job summary escape control and format characters in file names, as text output already did. Before, a file named with terminal escape sequences reached the workflow log unescaped, and a newline in a file name could break the job summary table. CR and LF in annotation file names stay percent-encoded.

## [1.4.0] - 2026-11-19

### Changed
- The PyPI classifier is now "Development Status :: 4 - Beta" instead of "5 - Production/Stable".

### Fixed
- Unassigned default-ignorable code points U+E0080–E00FF and U+E01F0–E0FFF, which render blank, are reported as `invisible`.
- A file that exists but cannot be read (permissions, removed mid-scan) is reported as not scanned. Before, the scanner crashed with a traceback and exit `1`, which looked like findings. The usual rules apply: an error for agent files, standard input and named paths, a warning for files found in a directory.
- Unexpected internal errors, such as an unwritable `--summary` path, print a traceback and exit `2`. Before, they exited `1`, so `fail-on-findings: false` turned a crashed scan into a passing step.
- The Action checks for Python 3.10 or later and fails with exit `2` and an error annotation if it is missing or older. Before, Python 3.9 crashed on import with exit `1`, and a missing interpreter gave an unclear failure.
- On Windows, findings with non-ASCII text (decoded payloads, DeepSeek tokens, file names) no longer crash the scan when output goes to a pipe, as in the Action and pre-commit; unencodable characters are printed as `\uXXXX` escapes.
- ZWJ and ZWNJ are allowed only where they shape rendering: ZWJ inside emoji ZWJ sequences, and either joiner between two characters of one cursive or conjunct-forming script (Arabic, Syriac, Thaana, N'Ko, Mongolian, the Indic scripts, Tibetan, Myanmar, Khmer). Before, a joiner was allowed between any two non-ASCII characters, so text could split keywords and hide about 1.58 bits per letter gap in accented Latin, Cyrillic, Greek or CJK text (e.g. `café`+ZWNJ+`é` or `при`+ZWJ+`вет`).

### Security
- Text output escapes control and format characters in file names. Before, a file named with terminal escape sequences or a newline could rewrite or forge terminal output.

## [1.3.0] - 2026-10-12

### Added
- Community health files: `CODE_OF_CONDUCT.md`, issue forms and a pull request template.

### Changed
- The `invisible` category also reports U+17B4 and U+17B5 (Khmer inherent vowels), U+2800 (braille pattern blank) and U+FFFC (object replacement character), which render blank.

### Security
- The Action runs Python in isolated mode and imports the scanner only from its own directory. Before, a pull request could add a `unicode_smuggling_guard/` package to the repository root and replace the scanner with code that reports nothing.

### Fixed
- Tag sequences after a black flag are allowed only for the England, Scotland and Wales flags (`gbeng`, `gbsct`, `gbwls`). Before, any 1-6 lowercase tag letters or digits were allowed, so text could hide in a row of flags six characters at a time.
- Files that cannot be scanned no longer pass silently. UTF-16 and UTF-32 files with a byte order mark are decoded and scanned. Any other skipped file (NUL byte, over 10 MB) is reported as a warning on stderr, a `::warning` annotation and a "Not scanned" table in the job summary. An unscanned agent file, standard input or file named on the command line is an error and exits `1`.
- Variation selectors are allowed only in the sequences they exist for: U+FE0E/U+FE0F after an emoji or keycap base, U+E0100–E01EF after a CJK unified ideograph. Before, any of the 256 selectors was allowed once after a digit, `#`, `*` or any non-ASCII character, so a payload could hide one byte per character (e.g. `0`+selector+`1`+selector, or after Cyrillic letters).
- The Action's `fail-on-findings` input is case-insensitive, and values other than `true` or `false` fail the step instead of silently disabling failure.
- Mongolian free variation selectors (U+180B-180D, U+180F) are reported as `variation-selector`.
- Unassigned default-ignorable code points U+2065 and U+FFF0-FFF8 are reported as `invisible`.
- `.coverage` is no longer tracked.

## [1.2.0] - 2026-09-26

### Added
- `--preset agent-files` (Action input `preset`, pre-commit hook `unicode-smuggling-guard-agent-files`) scans only agent instruction, skill and MCP config files: `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.claude/`, `.cursor/`, `.cursorrules`, Copilot instruction and prompt files, `mcp.json` and others.
- `control-token` category: chat-template tokens such as `<|im_start|>`, `<start_of_turn>` and `[INST]` that forge conversation turns. Reported in agent files and standard input only.
- `-` as a path reads standard input, e.g. MCP tool descriptions piped from `tools/list`.

## [1.1.0] - 2026-09-26

### Added
- Python 3.14 support.
- Release assets (wheel and sdist) are attached to each GitHub release with Sigstore signatures (`*.sigstore.json`).

### Removed
- Python 3.9 support; it reached end of life in October 2025.

## [1.0.1] - 2026-09-25

### Fixed
- Shortened the Action description to under 125 characters so the Action can be listed on GitHub Marketplace.

## [1.0.0] - 2026-09-25

### Added
- Scanner for six categories of hidden Unicode: tags, variation selectors, bidi controls, zero-width, control and other invisible characters.
- Decoding of tag (ASCII smuggling) and variation-selector (byte smuggling) payloads in reports.
- Legitimate-use rules for emoji presentation, keycaps, emoji ZWJ sequences, non-Latin ZWNJ/ZWJ, subdivision flags and a leading BOM.
- CLI (`unicode-smuggling-guard`, alias `usguard`) with text and GitHub annotation output, `--ignore` and `--summary`.
- Composite GitHub Action with PR annotations and a job summary table.
- pre-commit hook.
