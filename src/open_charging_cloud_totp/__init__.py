# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/Vanaheimr/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""Open Charging Technology Time-based One-Time Passwords (TOTP).

This package implements the frozen Open Charging Technology TOTP token format
(v1.0), TLS v1.3 channel binding, constant-time verification, and the
``Authorization: TOTP`` HTTP authentication scheme (v1.0).

These are **not** RFC 6238 authenticator-app codes.
"""

from __future__ import annotations

from .config import TotpConfig
from .errors import AuthorizationError, TlsExporterError, TotpError, TotpHeaderError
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
from .http_header import (
    TotpHeader,
    TotpHeaderType,
    format_totp_header,
    parse_totp_header,
)
from .tls import (
    TLS_EXPORTER_LABEL,
    TLS_EXPORTER_LENGTH,
    TlsExporter,
    tls_exporter_material_of,
)
from .url_template import TotpUrlResult, generate_url, process_url_template
from .verification import verify_totp, verify_totp_at

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_ALPHABET",
    "DEFAULT_HASH_ALGORITHM",
    "DEFAULT_TOTP_LENGTH",
    "DEFAULT_VALIDITY_TIME",
    "TLS_EXPORTER_LABEL",
    "TLS_EXPORTER_LENGTH",
    "AuthorizationError",
    "HashAlgorithm",
    "TlsExporter",
    "TlsExporterError",
    "TotpConfig",
    "TotpCredentials",
    "TotpError",
    "TotpHeader",
    "TotpHeaderError",
    "TotpHeaderType",
    "TotpOptions",
    "TotpUrlResult",
    "Totps",
    "__version__",
    "format_totp_authorization",
    "format_totp_header",
    "generate_totps",
    "generate_totps_at",
    "generate_url",
    "parse_totp_authorization",
    "parse_totp_header",
    "process_url_template",
    "tls_exporter_material_of",
    "verify_totp",
    "verify_totp_at",
]
