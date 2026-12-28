# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/OpenChargingCloud/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""Whitespace as section 3 of the token format specification lists it.

Not ``str.strip()`` and ``str.isspace()``: Python treats U+0085 (next line) and
U+001C..U+001F (file/group/record/unit separators) as whitespace, C# and Rust
treat U+0085 as whitespace and U+FEFF as an ordinary character, and JavaScript
has it the other way round. One shared secret yielded different tokens.
"""

from __future__ import annotations

# Trimmed from both ends of a shared secret, of an alphabet and of a login.
WHITESPACE: str = (
    "\u0009\u000A\u000B\u000C\u000D\u0020\u00A0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A"
    "\u2028\u2029\u202F\u205F\u3000"
)

# Whitespace to some languages and an ordinary character to others: the next
# line character and the byte order mark. Never trimmed, but rejected wherever
# they stand.
AMBIGUOUS_WHITESPACE: str = "\u0085\uFEFF"

_WHITESPACE_SET: frozenset[str] = frozenset(WHITESPACE)
_AMBIGUOUS_WHITESPACE_SET: frozenset[str] = frozenset(AMBIGUOUS_WHITESPACE)
_FORBIDDEN_WHITESPACE_SET: frozenset[str] = _WHITESPACE_SET | _AMBIGUOUS_WHITESPACE_SET


def trim_whitespace(text: str) -> str:
    """Trim the 24 specification whitespace characters from both ends."""
    return text.strip(WHITESPACE)


def contains_whitespace(text: str) -> bool:
    """Whether ``text`` contains any specification whitespace, U+0085 or U+FEFF."""
    return any(character in _FORBIDDEN_WHITESPACE_SET for character in text)


def contains_ambiguous_whitespace(text: str) -> bool:
    """Whether ``text`` contains U+0085 or U+FEFF."""
    return any(character in _AMBIGUOUS_WHITESPACE_SET for character in text)
