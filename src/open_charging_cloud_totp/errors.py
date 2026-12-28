# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/Vanaheimr/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""Error types raised by TOTP.PY."""

from __future__ import annotations


class TotpError(ValueError):
    """Raised when no tokens can be generated due to invalid options or timestamp.

    The error messages are those of section 5 of the token format specification,
    shared verbatim by all implementations.
    """


class AuthorizationError(ValueError):
    """Raised when an ``Authorization: TOTP`` header cannot be built or is malformed.

    Never carries a shared secret, login, or token value.
    """


class TotpHeaderError(ValueError):
    """Raised when a standalone ``TOTP`` HTTP request header cannot be built or is malformed.

    Never carries untrusted header data or a token value.
    """


class TlsExporterError(ValueError):
    """Raised when a TLS connection cannot provide TLS v1.3 keying material."""
