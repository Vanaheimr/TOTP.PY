# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/OpenChargingCloud/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""The ``Authorization: TOTP`` scheme (totp-http-authentication.md, section 5).

RFC 9110 auth-params::

    TOTP login="<b64>", totp="<b64>"

Whether the token is bound to the TLS session is not part of the header: the
login's configuration says so, on both sides. ``tlscb``, the binding flag of
earlier drafts, is ignored like any other unknown parameter.

Where the specification leaves a detail open, this follows TOTP.ts, TOTP.rs,
and the C# ``HTTPTOTPAuthentication`` in Vanaheimr Hermod, so that all parsers
accept and reject the same headers.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from .errors import AuthorizationError
from .whitespace import contains_ambiguous_whitespace, trim_whitespace

_BASE64_VALUE: dict[str, int] = {
    character: index
    for index, character in enumerate(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    )
}
_OWS = (" ", "\t")
# RFC 9110 section 5.6.2 token character (tchar).
_TCHARS: frozenset[str] = frozenset(
    "!#$%&'*+-.^_`|~0123456789"
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)


@dataclass(frozen=True, repr=False)
class TotpCredentials:
    """The credentials of an ``Authorization: TOTP`` header."""

    login: str
    totp: str

    def __repr__(self) -> str:
        # Without the token: it is a credential while it lasts.
        return f"TotpCredentials(login={self.login!r}, totp='<redacted>')"


def _to_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _from_base64(text: str) -> bytes | None:
    """RFC 4648 section 4, padded or unpadded; rejects empty and unused bits."""
    if text.endswith("=="):
        data = text[:-2]
    elif text.endswith("="):
        data = text[:-1]
    else:
        data = text

    if not data or len(data) % 4 == 1:
        return None

    if len(data) != len(text) and len(text) % 4 != 0:
        return None

    out = bytearray()
    buffer = 0
    bits = 0

    for character in data:
        value = _BASE64_VALUE.get(character)
        if value is None:
            return None
        buffer = (buffer << 6) | value
        bits += 6
        if bits >= 8:
            bits -= 8
            out.append((buffer >> bits) & 0xFF)

    # What is left of the last character encodes nothing and has to be zero, so
    # that a value has one encoding: RFC 4648 section 3.5 leaves the check to
    # the decoder, the specification demands it.
    if (buffer & ((1 << bits) - 1)) != 0:
        return None

    return bytes(out)


def _from_base64_utf8(text: str) -> str | None:
    raw = _from_base64(text)
    if raw is None:
        return None
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None


def _parse_auth_params(text: str) -> dict[str, str]:
    """Parse a comma-separated list of RFC 9110 auth-params (1*tchar / quoted-string)."""
    parameters: dict[str, str] = {}
    i = 0
    length = len(text)

    while i < length and text[i] in _OWS:
        i += 1
    if i >= length:
        raise AuthorizationError(
            "The TOTP authorization header contains an auth-param without a name!"
        )

    while True:
        name_start = i
        while i < length and text[i] in _TCHARS:
            i += 1
        name = text[name_start:i]

        if not name:
            raise AuthorizationError(
                "The TOTP authorization header contains an auth-param without a name!"
            )

        while i < length and text[i] in _OWS:
            i += 1

        if i >= length or text[i] != "=":
            raise AuthorizationError(
                f"The auth-param '{name}' of the TOTP authorization header has no value!"
            )
        i += 1

        while i < length and text[i] in _OWS:
            i += 1

        if i < length and text[i] == '"':
            i += 1
            chars: list[str] = []
            closed = False
            while i < length:
                character = text[i]
                i += 1
                if character == "\\":
                    if i >= length:
                        break
                    chars.append(text[i])
                    i += 1
                elif character == '"':
                    closed = True
                    break
                else:
                    chars.append(character)

            if not closed:
                raise AuthorizationError(
                    f"The quoted value of the auth-param '{name}' of the TOTP authorization header is not terminated!"
                )
            value = "".join(chars)
        else:
            value_start = i
            while i < length and text[i] in _TCHARS:
                i += 1
            value = text[value_start:i]
            if not value:
                raise AuthorizationError(
                    f"The auth-param '{name}' of the TOTP authorization header has no value!"
                )

        lowered = name.lower()
        if lowered in parameters:
            raise AuthorizationError(
                f"The TOTP authorization header contains the auth-param '{name}' more than once!"
            )
        parameters[lowered] = value

        while i < length and text[i] in _OWS:
            i += 1

        if i >= length:
            break

        if text[i] != ",":
            raise AuthorizationError(
                "The auth-params of the TOTP authorization header must be separated by commas!"
            )
        i += 1

        while i < length and text[i] in _OWS:
            i += 1
        if i >= length:
            raise AuthorizationError(
                "The TOTP authorization header contains an auth-param without a name!"
            )

    return parameters


def format_totp_authorization(login: str, totp: str) -> str:
    """Build the canonical value of an ``Authorization: TOTP`` header.

    Login and token are encoded as quoted Base64 strings of their UTF-8 bytes.
    A bound token travels identically to a raw one. Whitespace around ``login``
    is trimmed.

    Raises :class:`AuthorizationError` when ``login`` or ``totp`` is empty, or
    when ``login`` contains U+0085 or U+FEFF.
    """
    if not isinstance(login, str):
        raise AuthorizationError("The given login must not be null or empty!")

    trimmed_login = trim_whitespace(login)

    if not trimmed_login:
        raise AuthorizationError("The given login must not be null or empty!")

    if contains_ambiguous_whitespace(trimmed_login):
        raise AuthorizationError("The login must not contain U+0085 or U+FEFF!")

    if not isinstance(totp, str) or not totp:
        raise AuthorizationError("The given TOTP must not be null or empty!")

    try:
        login_bytes = trimmed_login.encode("utf-8")
        totp_bytes = totp.encode("utf-8")
    except UnicodeEncodeError as error:
        raise AuthorizationError(
            "The login and TOTP must be valid Unicode!"
        ) from error

    return f'TOTP login="{_to_base64(login_bytes)}", totp="{_to_base64(totp_bytes)}"'


def parse_totp_authorization(header: str) -> TotpCredentials:
    """Parse the value of an ``Authorization: TOTP`` header.

    Scheme and parameter names are case-insensitive, parameters may appear in
    any order, and unknown parameters (including ``tlscb`` of earlier drafts)
    are ignored. Verifies nothing: that is up to whoever knows the login's
    configuration.

    Raises :class:`AuthorizationError` on everything the specification calls
    malformed.
    """
    if not isinstance(header, str):
        raise AuthorizationError(
            "The given header is not a TOTP authorization header!"
        )

    text = header.strip(" \t")
    scheme_end = -1
    for index, character in enumerate(text):
        if character in _OWS:
            scheme_end = index
            break

    if scheme_end < 0 or text[:scheme_end].lower() != "totp":
        raise AuthorizationError(
            "The given header is not a TOTP authorization header!"
        )

    parameters = _parse_auth_params(text[scheme_end:])

    login_b64 = parameters.get("login")
    totp_b64 = parameters.get("totp")

    if login_b64 is None:
        raise AuthorizationError("The TOTP authorization header has no login!")

    if totp_b64 is None:
        raise AuthorizationError("The TOTP authorization header has no totp!")

    decoded_login = _from_base64_utf8(login_b64)
    if decoded_login is None:
        raise AuthorizationError(
            "The login of the TOTP authorization header is not the Base64 of a non-empty UTF-8 text!"
        )

    login = trim_whitespace(decoded_login)
    if not login:
        raise AuthorizationError(
            "The login of the TOTP authorization header is not the Base64 of a non-empty UTF-8 text!"
        )

    if contains_ambiguous_whitespace(login):
        raise AuthorizationError("The login must not contain U+0085 or U+FEFF!")

    totp = _from_base64_utf8(totp_b64)
    if totp is None:
        raise AuthorizationError(
            "The totp of the TOTP authorization header is not the Base64 of a non-empty UTF-8 text!"
        )

    return TotpCredentials(login=login, totp=totp)
