# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/OpenChargingCloud/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""Rules of the Authorization: TOTP scheme beyond the vendored vectors."""

from __future__ import annotations

import unittest

from open_charging_cloud_totp import (
    AuthorizationError,
    format_totp_authorization,
    parse_totp_authorization,
)

TOTP_PARAM = 'totp="Q042M3k1MDJtYVZo"'


class HttpAuthenticationTest(unittest.TestCase):
    def test_trims_login_and_refuses_empty_credentials(self) -> None:
        self.assertEqual(
            format_totp_authorization("  station-1 ", "CN63y502maVh"),
            format_totp_authorization("station-1", "CN63y502maVh"),
        )
        for bad_login in ("", "   ", None):
            with self.assertRaises(AuthorizationError):
                format_totp_authorization(bad_login, "CN63y502maVh")  # type: ignore[arg-type]
        for bad_totp in ("", None):
            with self.assertRaises(AuthorizationError):
                format_totp_authorization("station-1", bad_totp)  # type: ignore[arg-type]

    def test_refuses_ambiguous_whitespace_in_login(self) -> None:
        for ch in ("\u0085", "\uFEFF"):
            for login in (
                ch,
                f"{ch}station-1",
                f"station-1{ch}",
                f" {ch} station-1",
                f"station{ch}-1",
            ):
                with self.subTest(login=login):
                    with self.assertRaises(AuthorizationError) as ctx:
                        format_totp_authorization(login, "CN63y502maVh")
                    self.assertEqual(
                        str(ctx.exception),
                        "The login must not contain U+0085 or U+FEFF!",
                    )

    def test_round_trips_beyond_ascii_and_redacts_repr(self) -> None:
        for login, totp in (
            ("EVSE:DE*GEF*E1234*1", "CN63y502maVh"),
            ("Ladesäule-Süd-01", "äöü€"),
            ("station-\U0001F50C", "\u26A1" * 4),
            ("a", "ab"),
            ("abc", "abcd"),
        ):
            header = format_totp_authorization(login, totp)
            credentials = parse_totp_authorization(header)
            self.assertEqual((credentials.login, credentials.totp), (login, totp))
            self.assertNotIn(totp, repr(credentials))

    def test_matches_parameter_names_case_insensitively_duplicates_included(self) -> None:
        parsed = parse_totp_authorization(
            'tOtP LOGIN="c3RhdGlvbi0x", ToTp="Q042M3k1MDJtYVZo"'
        )
        self.assertEqual(parsed.login, "station-1")
        with self.assertRaises(AuthorizationError):
            parse_totp_authorization(
                f'TOTP login="c3RhdGlvbi0x", Login="c3RhdGlvbi0x", {TOTP_PARAM}'
            )

    def test_accepts_unpadded_base64_and_rejects_bad_padding(self) -> None:
        for login_val in ("QQ", '"QQ"', '"QQ=="'):
            parsed = parse_totp_authorization(
                f"TOTP login={login_val}, {TOTP_PARAM}"
            )
            self.assertEqual(parsed.login, "A")

        for bad in (
            "",
            "QQ=",
            "QUJD==",
            "Q",
            "=",
            "==",
            "QQ=A",
            "Q Q",
            "QQ===",
            "QQ-_",
            "Qä",
            "QR==",  # non-zero unused bits
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(AuthorizationError):
                    parse_totp_authorization(f'TOTP login="{bad}", {TOTP_PARAM}')

    def test_rejects_invalid_utf8(self) -> None:
        with self.assertRaises(AuthorizationError):
            parse_totp_authorization(f'TOTP login="/w==", {TOTP_PARAM}')
        with self.assertRaises(AuthorizationError):
            parse_totp_authorization('TOTP login="c3RhdGlvbi0x", totp="/w=="')

    def test_unescapes_quoted_pairs_and_accepts_tabs(self) -> None:
        parsed = parse_totp_authorization(
            f'TOTP login="c3Rhd\\Glvbi0x", {TOTP_PARAM}, foo="a \\"quoted\\", value"'
        )
        self.assertEqual(parsed.login, "station-1")
        parsed_tabs = parse_totp_authorization(
            f'  TOTP\tlogin\t=\t"c3RhdGlvbi0x"\t,\t{TOTP_PARAM}  '
        )
        self.assertEqual(parsed_tabs.login, "station-1")

    def test_rejects_malformed_headers(self) -> None:
        for header in (
            None,
            "",
            "TOTP",
            "Basic QTpC",
            "TOTPS login=QQ, totp=QQ",
            "TOTP =QQ",
            "TOTP ,login=QQ",
            "TOTP login",
            "TOTP login=",
            "TOTP login=, totp=QQ",
            'TOTP login="QQ',
            'TOTP login="QQ\\',
            'TOTP login="QQ\\"',
            "TOTP login=QQ totp=QQ",
            'TOTP login="QQ"totp=QQ',
            "TOTP totp=QQ",
            "TOTP login=QQ",
            'TOTP login="ICAg", totp=QQ',
        ):
            with self.subTest(header=header):
                with self.assertRaises(AuthorizationError):
                    parse_totp_authorization(header)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
