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

from open_charging_cloud_totp import (
    DEFAULT_ALPHABET,
    DEFAULT_HASH_ALGORITHM,
    DEFAULT_TOTP_LENGTH,
    DEFAULT_VALIDITY_TIME,
    AuthorizationError,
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
        validity_time=(
            inp["validityTimeSeconds"]
            if "validityTimeSeconds" in inp
            else DEFAULT_VALIDITY_TIME
        ),
        totp_length=(
            inp["totpLength"] if "totpLength" in inp else DEFAULT_TOTP_LENGTH
        ),
        alphabet=inp["alphabet"] if "alphabet" in inp else DEFAULT_ALPHABET,
        hash_algorithm=(
            inp["hashAlgorithm"]
            if "hashAlgorithm" in inp
            else DEFAULT_HASH_ALGORITHM
        ),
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
                    self.assertEqual(
                        totps.remaining_time, expected["remainingTimeSeconds"]
                    )
                    self.assertEqual(
                        totps.end_time, expected["endTimeUnixSeconds"]
                    )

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
            with self.subTest(invalid=vector["id"]):
                with self.assertRaises(AuthorizationError):
                    parse_totp_authorization(vector["header"])

        for vector in data.get("invalidInputs", []):
            with self.subTest(invalid_input=vector["id"]):
                with self.assertRaises(AuthorizationError):
                    format_totp_authorization(
                        vector["input"]["login"], vector["input"]["totp"]
                    )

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
                self.assertEqual(
                    parsed.header_type, TotpHeaderType(vector["expected"]["type"])
                )
                self.assertEqual(parsed.value, vector["expected"]["value"])

        for vector in data["invalidHeaders"]:
            with self.subTest(invalid=vector["id"]):
                with self.assertRaises(TotpHeaderError):
                    parse_totp_header(vector["header"])

        for vector in data["invalidInputs"]:
            with self.subTest(invalid_input=vector["id"]):
                with self.assertRaises(TotpHeaderError):
                    format_totp_header(vector["input"]["type"], vector["input"]["value"])


if __name__ == "__main__":
    unittest.main()
