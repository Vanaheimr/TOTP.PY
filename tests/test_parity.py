# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/Vanaheimr/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for TOTP request header (section 6), TotpConfig (Appendix B), and URL templates."""

from __future__ import annotations

import unittest

from open_charging_cloud_totp import (
    HashAlgorithm,
    TotpConfig,
    TotpError,
    TotpHeaderError,
    TotpHeaderType,
    TotpOptions,
    format_totp_header,
    generate_url,
    parse_totp_header,
    process_url_template,
)


class HttpHeaderTests(unittest.TestCase):
    def test_format_and_parse(self) -> None:
        self.assertEqual(
            format_totp_header(TotpHeaderType.RAW, "CN63y502maVh"),
            "0 CN63y502maVh",
        )
        self.assertEqual(
            format_totp_header(TotpHeaderType.TLS_CHANNEL_BINDING, "gAzxPfYtmRgd"),
            "1 gAzxPfYtmRgd",
        )

        parsed = parse_totp_header(" \t1 gAzxPfYtmRgd\t ")
        self.assertEqual(parsed.header_type, TotpHeaderType.TLS_CHANNEL_BINDING)
        self.assertEqual(parsed.value, "gAzxPfYtmRgd")
        self.assertNotIn("gAzxPfYtmRgd", repr(parsed))

    def test_rejects_malformed(self) -> None:
        for bad in [
            "",
            "0",
            "0 ",
            "2 CN63y502maVh",
            "0\tCN63y502maVh",
            "0  CN63y502maVh",
            "0 CN63 y502",
            "0 CN63ä",
            "\n0 CN63y502maVh",
        ]:
            with self.subTest(bad=bad), self.assertRaises(TotpHeaderError):
                parse_totp_header(bad)

        with self.assertRaises(TotpHeaderError):
            format_totp_header(2, "CN63y502maVh")
        with self.assertRaises(TotpHeaderError):
            format_totp_header(TotpHeaderType.RAW, "")
        with self.assertRaises(TotpHeaderError):
            format_totp_header(TotpHeaderType.RAW, "a b")


class ConfigTests(unittest.TestCase):
    def test_roundtrip_and_legacy_totp_length(self) -> None:
        cfg = TotpConfig(
            shared_secret="secure!Charging!",
            validity_time=60,
            length=16,
            alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
            tls_channel_binding=True,
            hash_algorithm=HashAlgorithm.SHA512,
        )
        self.assertNotIn("secure!Charging!", repr(cfg))
        parsed = TotpConfig.from_json(cfg.to_json())
        self.assertEqual(parsed, cfg)
        self.assertEqual(parsed.to_options().totp_length, 16)

        legacy = TotpConfig.from_dict({"sharedSecret": "secure!Charging!", "totpLength": 8})
        self.assertEqual(legacy.length, 8)

        with self.assertRaises(TotpError):
            TotpConfig.from_dict(
                {"sharedSecret": "secure!Charging!", "length": 8, "totpLength": 8}
            )
        with self.assertRaises(TotpError):
            TotpConfig.from_dict({"sharedSecret": "\u0085secure!Charging!"})


class UrlTemplateTests(unittest.TestCase):
    def test_process_and_generate_url(self) -> None:
        url = process_url_template(
            "https://qr.example.com/{chargingstationid}/{evse}/{totp}?v={version}&kw={maxPower}&cur={currency}",
            "CN63y502maVh",
            charging_station_id="CS1000",
            evse_id="1",
            version="v1",
            max_power=22,
            currency="EUR",
        )
        self.assertEqual(
            url, "https://qr.example.com/CS1000/1/CN63y502maVh?v=v1&kw=22&cur=EUR"
        )

        res = generate_url(
            "https://qr.example.com/{chargingstationid}/{TOTP}",
            TotpOptions("secure!Charging!"),
            timestamp=1_716_423_785_000,
            charging_station_id="CS1000",
        )
        self.assertEqual(res.current, "https://qr.example.com/CS1000/CN63y502maVh")
        self.assertEqual(res.remaining_time, 25)
        self.assertEqual(res.end_time, 1_716_423_810)


if __name__ == "__main__":
    unittest.main()
