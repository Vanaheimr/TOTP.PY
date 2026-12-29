# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/Vanaheimr/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""The standalone ``TOTP`` HTTP request header (totp-http-authentication.md, section 6).

Syntax::

    TOTP: <0|1> <token>

``0`` denotes a raw token, ``1`` a TLS v1.3 channel-bound token.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from .errors import TotpHeaderError


class TotpHeaderType(IntEnum):
    """The type digit of a standalone ``TOTP`` HTTP request header (section 6.1)."""

    RAW = 0
    TLS_CHANNEL_BINDING = 1


@dataclass(frozen=True, repr=False)
class TotpHeader:
    """A parsed standalone ``TOTP`` HTTP request header."""

    header_type: TotpHeaderType
    value: str

    def __repr__(self) -> str:
        return f"TotpHeader(header_type={self.header_type!r}, value='<redacted>')"


def _is_vchar_string(value: str) -> bool:
    return bool(value) and all(0x21 <= ord(ch) <= 0x7E for ch in value)


def format_totp_header(header_type: TotpHeaderType | int, value: str) -> str:
    """Format a standalone ``TOTP`` HTTP request header value (``0 <token>`` or ``1 <token>``)."""
    if isinstance(header_type, bool) or header_type not in (0, 1):
        raise TotpHeaderError("The TOTP HTTP header type must be 0 or 1!")

    resolved_type = TotpHeaderType(int(header_type))

    if not isinstance(value, str) or not _is_vchar_string(value):
        raise TotpHeaderError(
            "The TOTP HTTP header value must be a non-empty visible ASCII (VCHAR) string!"
        )

    return f"{int(resolved_type)} {value}"


def parse_totp_header(header: str) -> TotpHeader:
    """Parse a standalone ``TOTP`` HTTP request header value (section 6.1)."""
    if not isinstance(header, str):
        raise TotpHeaderError("The TOTP HTTP header value is empty or too short!")

    text = header.strip(" \t")

    if len(text) < 3:
        raise TotpHeaderError("The TOTP HTTP header value is empty or too short!")

    type_char = text[0]
    if type_char == "0":
        header_type = TotpHeaderType.RAW
    elif type_char == "1":
        header_type = TotpHeaderType.TLS_CHANNEL_BINDING
    else:
        raise TotpHeaderError("The TOTP HTTP header type must be 0 or 1!")

    if text[1] != " ":
        raise TotpHeaderError(
            "The TOTP HTTP header must separate type and value with a single space!"
        )

    value = text[2:]
    if not _is_vchar_string(value):
        raise TotpHeaderError(
            "The TOTP HTTP header value must be a non-empty visible ASCII (VCHAR) string!"
        )

    return TotpHeader(header_type=header_type, value=value)
