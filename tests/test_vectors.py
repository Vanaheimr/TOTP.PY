# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/Vanaheimr/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""The canonical conformance vectors, vendored from the normative annex of the
specification. Never edited here: they are regenerated via
https://github.com/Vanaheimr/TOTPConformanceTests.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any

from vanaheimr_totp import (
    DEFAULT_ALPHABET,
    DEFAULT_HASH_ALGORITHM,
    DEFAULT_TOTP_LENGTH,
    DEFAULT_VALIDITY_TIME,
    AuthorizationError,
    TotpConfig,
    TotpError,
    TotpHeaderError,
    TotpHeaderType,
    TotpOptions,
    Totps,
    format_totp_authorization,
    format_totp_header,
    generate_totps,
    generate_totps_at,
    parse_totp_authorization,
    parse_totp_header,
    process_url_template,
)

VECTORS_DIR = Path(__file__).resolve().parent / "vectors"
IMPLEMENTATION_NAME = "totp.py"
CAPABILITIES = frozenset({"tlsChannelBinding", "httpAuthentication", "httpTotpHeader"})


def _load(file_name: str) -> dict[str, Any]:
    return json.loads((VECTORS_DIR / file_name).read_text(encoding="utf-8"))


def _generate_via_options(inp: dict[str, Any]) -> Totps:
    material_hex = inp.get("tlsExporterMaterialHex")
    material = bytes.fromhex(material_hex) if material_hex is not None else None
    options = TotpOptions(
        shared_secret=inp["sharedSecret"],
        validity_time=(inp.get("validityTimeSeconds", DEFAULT_VALIDITY_TIME)),
        totp_length=(inp.get("totpLength", DEFAULT_TOTP_LENGTH)),
        alphabet=inp.get("alphabet", DEFAULT_ALPHABET),
        hash_algorithm=(inp.get("hashAlgorithm", DEFAULT_HASH_ALGORITHM)),
        tls_exporter_material=material,
    )
    return generate_totps_at(options, inp["unixTimestampMillis"])


def _generate_via_positional(inp: dict[str, Any]) -> Totps:
    material_hex = inp.get("tlsExporterMaterialHex")
    material = bytes.fromhex(material_hex) if material_hex is not None else None
    return generate_totps(
        inp["sharedSecret"],
        inp.get("validityTimeSeconds"),
        inp.get("totpLength"),
        inp.get("alphabet"),
        inp["unixTimestampMillis"],
        inp.get("hashAlgorithm"),
        material,
    )


class VendoredVectorsTest(unittest.TestCase):
    def _assert_known_capabilities(self, requires: list[str]) -> None:
        unknown = [cap for cap in requires if cap not in CAPABILITIES]
        self.assertEqual(unknown, [], f"unknown capabilities: {unknown}")

    def test_generation_vectors(self) -> None:
        data = _load("totp-test-vectors.json")
        self.assertGreaterEqual(len(data["vectors"]), 41)
        self._assert_known_capabilities(data.get("requires", []))

        for vector in data["vectors"]:
            with self.subTest(vector=vector["id"]):
                self._assert_known_capabilities(vector.get("requires", []))
                expected = vector["expected"]

                for runner in (_generate_via_options, _generate_via_positional):
                    totps = runner(vector["input"])
                    self.assertEqual(totps.previous, expected["previous"])
                    self.assertEqual(totps.current, expected["current"])
                    self.assertEqual(totps.next, expected["next"])
                    self.assertEqual(totps.remaining_time, expected["remainingTimeSeconds"])
                    self.assertEqual(totps.end_time, expected["endTimeUnixSeconds"])

    def test_invalid_input_vectors(self) -> None:
        data = _load("totp-invalid-inputs.json")
        self.assertGreaterEqual(len(data["vectors"]), 32)
        self._assert_known_capabilities(data.get("requires", []))

        for vector in data["vectors"]:
            with self.subTest(vector=vector["id"]):
                self.assertNotIn(
                    IMPLEMENTATION_NAME,
                    vector.get("knownDeviations", []),
                    "this implementation has no deviations",
                )
                self.assertNotIn(
                    IMPLEMENTATION_NAME,
                    vector.get("notApplicable", []),
                    "Python can represent every invalid input vector",
                )

                for runner in (_generate_via_options, _generate_via_positional):
                    with self.assertRaises(TotpError) as ctx:
                        runner(vector["input"])
                    self.assertEqual(str(ctx.exception), vector["expectedError"])

    def test_http_authentication_vectors(self) -> None:
        data = _load("totp-http-auth-vectors.json")
        self._assert_known_capabilities(data.get("requires", []))
        self.assertGreaterEqual(len(data["vectors"]), 5)
        self.assertGreaterEqual(len(data["parseVectors"]), 10)
        self.assertGreaterEqual(len(data["invalidHeaders"]), 16)

        for vector in data["vectors"]:
            with self.subTest(round_trip=vector["id"]):
                login = vector["input"]["login"]
                totp = vector["input"]["totp"]
                header = format_totp_authorization(login, totp)
                self.assertEqual(header, vector["expected"]["header"])

                parsed = parse_totp_authorization(header)
                self.assertEqual(parsed.login, login)
                self.assertEqual(parsed.totp, totp)

        for vector in data["parseVectors"]:
            with self.subTest(parse=vector["id"]):
                parsed = parse_totp_authorization(vector["header"])
                self.assertEqual(parsed.login, vector["expected"]["login"])
                self.assertEqual(parsed.totp, vector["expected"]["totp"])

        for vector in data["invalidHeaders"]:
            with self.subTest(invalid=vector["id"]), self.assertRaises(AuthorizationError):
                parse_totp_authorization(vector["header"])

        for vector in data.get("invalidInputs", []):
            with self.subTest(invalid_input=vector["id"]), self.assertRaises(AuthorizationError):
                format_totp_authorization(vector["input"]["login"], vector["input"]["totp"])

    def test_http_header_vectors(self) -> None:
        data = _load("totp-http-header-vectors.json")
        self._assert_known_capabilities(data.get("requires", []))
        self.assertGreaterEqual(len(data["vectors"]), 4)
        self.assertGreaterEqual(len(data["parseVectors"]), 3)
        self.assertGreaterEqual(len(data["invalidHeaders"]), 10)
        self.assertGreaterEqual(len(data["invalidInputs"]), 4)

        for vector in data["vectors"]:
            with self.subTest(round_trip=vector["id"]):
                header_type = TotpHeaderType(vector["input"]["type"])
                value = vector["input"]["value"]
                header = format_totp_header(header_type, value)
                self.assertEqual(header, vector["expected"]["header"])
                parsed = parse_totp_header(header)
                self.assertEqual(parsed.header_type, header_type)
                self.assertEqual(parsed.value, value)

        for vector in data["parseVectors"]:
            with self.subTest(parse=vector["id"]):
                parsed = parse_totp_header(vector["header"])
                self.assertEqual(parsed.header_type, TotpHeaderType(vector["expected"]["type"]))
                self.assertEqual(parsed.value, vector["expected"]["value"])

        for vector in data["invalidHeaders"]:
            with self.subTest(invalid=vector["id"]), self.assertRaises(TotpHeaderError):
                parse_totp_header(vector["header"])

        for vector in data["invalidInputs"]:
            with self.subTest(invalid_input=vector["id"]), self.assertRaises(TotpHeaderError):
                format_totp_header(vector["input"]["type"], vector["input"]["value"])

    def test_config_vectors(self) -> None:
        data = _load("totp-config-vectors.json")
        self.assertGreaterEqual(len(data["vectors"]), 10)
        for vector in data["vectors"]:
            with self.subTest(config=vector["id"]):
                if vector["expected"] is None:
                    with self.assertRaises(TotpError):
                        TotpConfig.from_json(vector["json"])
                else:
                    parsed = TotpConfig.from_json(vector["json"])
                    self.assertEqual(parsed.to_dict(), vector["expected"])

    def test_url_template_and_ocpp_v1_vectors(self) -> None:
        url_vectors = _load("totp-url-template-vectors.json")["vectors"]
        ocpp_vectors = _load("totp-ocpp-v1-vectors.json")["vectors"]
        self.assertGreaterEqual(len(url_vectors), 3)
        self.assertGreaterEqual(len(ocpp_vectors), 2)
        for vector in [*url_vectors, *ocpp_vectors]:
            with self.subTest(url=vector["id"]):
                cfg = TotpConfig.from_dict(vector["config"])
                token = generate_totps_at(cfg.to_options(), vector["timestamp"]).current
                params = vector["params"]
                actual = process_url_template(
                    vector["template"],
                    token,
                    version=params.get("version"),
                    charging_station_id=params.get("chargingStationId"),
                    evse_id=params.get("evseId"),
                    connector_id=params.get("connectorId"),
                    ev_roaming_evse_id=params.get("evRoamingEVSEId"),
                )
                self.assertEqual(actual, vector["expected"])


if __name__ == "__main__":
    unittest.main()
