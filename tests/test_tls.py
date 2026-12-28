# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/OpenChargingCloud/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""TLS v1.3 channel binding exporter helper tests."""

from __future__ import annotations

import unittest

from open_charging_cloud_totp import (
    TLS_EXPORTER_LABEL,
    TLS_EXPORTER_LENGTH,
    TlsExporter,
    TlsExporterError,
    tls_exporter_material_of,
)


class _FakeTlsConnection:
    def __init__(
        self,
        protocol: str | None,
        result: bytes | Exception = bytes(range(32)),
    ) -> None:
        self.protocol = protocol
        self.result = result
        self.calls: list[tuple[bytes, int, bytes | None]] = []

    def get_protocol_version_name(self) -> str | None:
        return self.protocol

    def export_keying_material(
        self,
        label: bytes,
        olen: int,
        context: bytes | None = None,
    ) -> bytes:
        self.calls.append((label, olen, context))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class TlsExporterTest(unittest.TestCase):
    def test_frozen_constants(self) -> None:
        self.assertEqual(
            TLS_EXPORTER_LABEL, "EXPORTER-Time-Based-One-Time-Password-v1"
        )
        self.assertEqual(TLS_EXPORTER_LENGTH, 32)

    def test_exports_material_over_tls_1_3(self) -> None:
        expected = bytes(range(32))
        conn = _FakeTlsConnection("TLSv1.3", expected)
        self.assertIsInstance(conn, TlsExporter)

        material = tls_exporter_material_of(conn)
        self.assertEqual(material, expected)
        self.assertEqual(
            conn.calls,
            [(TLS_EXPORTER_LABEL.encode("ascii"), 32, None)],
        )

    def test_supports_custom_length(self) -> None:
        expected = b"\xAA" * 64
        conn = _FakeTlsConnection("TLSv1.3", expected)
        self.assertEqual(tls_exporter_material_of(conn, length=64), expected)
        self.assertEqual(
            conn.calls,
            [(TLS_EXPORTER_LABEL.encode("ascii"), 64, None)],
        )

    def test_rejects_non_tls_1_3(self) -> None:
        for protocol in ("TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3", "", None):
            with self.subTest(protocol=protocol):
                conn = _FakeTlsConnection(protocol)
                with self.assertRaises(TlsExporterError):
                    tls_exporter_material_of(conn)
                self.assertEqual(conn.calls, [])

    def test_rejects_invalid_length(self) -> None:
        conn = _FakeTlsConnection("TLSv1.3")
        for bad in (0, -1, 1.5, True, False):
            with self.subTest(length=bad):
                with self.assertRaises(TlsExporterError):
                    tls_exporter_material_of(conn, length=bad)  # type: ignore[arg-type]

    def test_wraps_library_errors_and_wrong_returned_length(self) -> None:
        failing = _FakeTlsConnection("TLSv1.3", RuntimeError("handshake incomplete"))
        with self.assertRaises(TlsExporterError):
            tls_exporter_material_of(failing)

        short = _FakeTlsConnection("TLSv1.3", b"\x00" * 16)
        with self.assertRaises(TlsExporterError):
            tls_exporter_material_of(short)


if __name__ == "__main__":
    unittest.main()
