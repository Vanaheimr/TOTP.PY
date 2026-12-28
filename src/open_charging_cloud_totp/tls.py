# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/OpenChargingCloud/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""TLS v1.3 channel binding helpers (token format specification, section 6)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from .errors import TlsExporterError

# The TLS exporter label for TOTP channel binding (RFC 8446 section 7.5).
TLS_EXPORTER_LABEL: str = "EXPORTER-Time-Based-One-Time-Password-v1"

# The RECOMMENDED length of the TLS exporter material, in bytes.
TLS_EXPORTER_LENGTH: int = 32


@runtime_checkable
class TlsExporter(Protocol):
    """The part of a TLS connection that channel binding needs.

    Structurally typed so that this library stays free of third-party TLS
    dependencies. ``OpenSSL.SSL.Connection`` from pyOpenSSL provides both
    methods natively.
    """

    def get_protocol_version_name(self) -> str | None:
        """Return the negotiated TLS protocol name (e.g. ``"TLSv1.3"``)."""
        ...

    def export_keying_material(
        self,
        label: bytes,
        olen: int,
        context: bytes | None = None,
    ) -> bytes:
        """Export ``olen`` bytes of keying material under ``label`` and ``context``."""
        ...


def tls_exporter_material_of(
    connection: TlsExporter,
    length: int = TLS_EXPORTER_LENGTH,
) -> bytes:
    """Derive TLS exporter material for channel binding from a TLS connection.

    Uses :data:`TLS_EXPORTER_LABEL`, an empty context (``None`` under RFC 8446
    section 7.5), and :data:`TLS_EXPORTER_LENGTH` (32) bytes by default. Both
    ends of the connection derive the same bytes.

    Raises :class:`TlsExporterError` unless the connection negotiated TLS v1.3
    (earlier versions lack the exporter properties channel binding relies on,
    and a verifier that cannot bind MUST reject a bound token rather than
    verify it as raw), or when ``length`` is not a positive integer, or when
    the underlying TLS library refuses the export.
    """
    if isinstance(length, bool) or not isinstance(length, int) or length <= 0:
        raise TlsExporterError(
            "The length of the TLS exporter material must be a positive integer number of bytes!"
        )

    try:
        protocol = connection.get_protocol_version_name()
    except Exception as error:
        raise TlsExporterError(
            f"The TLS protocol version could not be determined: {error}"
        ) from error

    if protocol != "TLSv1.3":
        actual = protocol if protocol else "no TLS"
        raise TlsExporterError(
            f"TLS channel binding requires TLS v1.3, but the connection uses {actual}!"
        )

    # None is the empty context under TLS v1.3 (RFC 8446 section 7.5).
    try:
        material = connection.export_keying_material(
            TLS_EXPORTER_LABEL.encode("ascii"),
            length,
            None,
        )
    except Exception as error:
        raise TlsExporterError(
            f"The TLS exporter material could not be derived: {error}"
        ) from error

    if not isinstance(material, (bytes, bytearray, memoryview)):
        raise TlsExporterError(
            "The TLS exporter material returned by the connection must be bytes!"
        )

    result = bytes(material)
    if len(result) != length:
        raise TlsExporterError(
            f"The TLS exporter returned {len(result)} bytes instead of the requested {length}!"
        )

    return result
