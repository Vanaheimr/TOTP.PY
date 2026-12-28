# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/OpenChargingCloud/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""Open Charging Technology Time-based One-Time Passwords (TOTP).

This package implements the frozen Open Charging Technology TOTP token format
(v1.0), TLS v1.3 channel binding, constant-time verification, and the
``Authorization: TOTP`` HTTP authentication scheme (draft).

These are **not** RFC 6238 authenticator-app codes.
"""

from __future__ import annotations

from .errors import AuthorizationError, TlsExporterError, TotpError
from .generator import (
    DEFAULT_ALPHABET,
    DEFAULT_HASH_ALGORITHM,
    DEFAULT_TOTP_LENGTH,
    DEFAULT_VALIDITY_TIME,
    HashAlgorithm,
    TotpOptions,
    Totps,
    generate_totps,
    generate_totps_at,
)
from .http_authentication import (
    TotpCredentials,
    format_totp_authorization,
    parse_totp_authorization,
)
from .tls import (
    TLS_EXPORTER_LABEL,
    TLS_EXPORTER_LENGTH,
    TlsExporter,
    tls_exporter_material_of,
)
from .verification import verify_totp, verify_totp_at

__version__ = "0.1.0"

__all__ = [
    "AuthorizationError",
    "DEFAULT_ALPHABET",
    "DEFAULT_HASH_ALGORITHM",
    "DEFAULT_TOTP_LENGTH",
    "DEFAULT_VALIDITY_TIME",
    "HashAlgorithm",
    "TLS_EXPORTER_LABEL",
    "TLS_EXPORTER_LENGTH",
    "TlsExporter",
    "TlsExporterError",
    "TotpCredentials",
    "TotpError",
    "TotpOptions",
    "Totps",
    "__version__",
    "format_totp_authorization",
    "generate_totps",
    "generate_totps_at",
    "parse_totp_authorization",
    "tls_exporter_material_of",
    "verify_totp",
    "verify_totp_at",
]
