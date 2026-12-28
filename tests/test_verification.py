# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/OpenChargingCloud/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""The verifier's side: which tokens are accepted, and which are not."""

from __future__ import annotations

import unittest

from open_charging_cloud_totp import (
    TotpError,
    TotpOptions,
    generate_totps,
    generate_totps_at,
    verify_totp,
    verify_totp_at,
)

NOW = 1_716_423_785_000
SLOT = 30_000
SECRET = "secure!Charging!"


def _totp_at(options: TotpOptions, timestamp: int) -> str:
    return generate_totps_at(options, timestamp).current


class VerificationTest(unittest.TestCase):
    def test_accepts_adjacent_slots_and_nothing_beyond(self) -> None:
        options = TotpOptions(SECRET)
        accepted = [
            verify_totp_at(_totp_at(options, NOW + n * SLOT), options, NOW)
            for n in (-2, -1, 0, 1, 2)
        ]
        self.assertEqual(accepted, [False, True, True, True, False])

    def test_counts_window_in_configured_slots(self) -> None:
        slow = TotpOptions(SECRET, validity_time=60)
        self.assertTrue(verify_totp_at(_totp_at(slow, NOW - 60_000), slow, NOW))
        self.assertFalse(verify_totp_at(_totp_at(slow, NOW - 120_000), slow, NOW))

    def test_single_different_character_is_wrong(self) -> None:
        options = TotpOptions(SECRET)
        totp = _totp_at(options, NOW)
        for index in range(len(totp)):
            wrong = totp[:index] + "-" + totp[index + 1 :]
            self.assertFalse(verify_totp_at(wrong, options, NOW), wrong)

    def test_compares_exactly(self) -> None:
        options = TotpOptions(SECRET)
        totp = _totp_at(options, NOW)
        for wrong in (
            "",
            totp[:-1],
            f"{totp}A",
            f"{totp}\0",
            totp * 2,
            f" {totp}",
            f"{totp}\n",
            totp.lower(),
            None,
            12345,
        ):
            self.assertFalse(
                verify_totp_at(wrong, options, NOW),  # type: ignore[arg-type]
                repr(wrong),
            )

    def test_non_ascii_alphabet_verified(self) -> None:
        options = TotpOptions(SECRET, alphabet="äöüß€")
        totp = _totp_at(options, NOW)
        self.assertTrue(verify_totp_at(totp, options, NOW))

        first = "ö" if totp[0] == "ä" else "ä"
        self.assertFalse(verify_totp_at(first + totp[1:], options, NOW))

    def test_holds_token_to_bound_tls_session(self) -> None:
        raw_opts = TotpOptions(SECRET)
        bound_1 = TotpOptions(SECRET, tls_exporter_material=bytes([1] * 32))
        bound_2 = TotpOptions(SECRET, tls_exporter_material=bytes([2] * 32))

        raw = _totp_at(raw_opts, NOW)
        bound = _totp_at(bound_1, NOW)

        self.assertTrue(verify_totp_at(bound, bound_1, NOW))
        self.assertFalse(verify_totp_at(bound, bound_2, NOW))
        self.assertFalse(verify_totp_at(raw, bound_1, NOW))
        self.assertFalse(verify_totp_at(bound, raw_opts, NOW))

    def test_never_verifies_bound_login_as_raw(self) -> None:
        strict_none = TotpOptions(SECRET, tls_channel_binding=True)
        strict_empty = TotpOptions(
            SECRET, tls_exporter_material=b"", tls_channel_binding=True
        )
        strict_bound = TotpOptions(
            SECRET, tls_exporter_material=bytes([1] * 32), tls_channel_binding=True
        )
        unbound = TotpOptions(SECRET, tls_channel_binding=False)

        raw = _totp_at(unbound, NOW)
        bound = _totp_at(strict_bound, NOW)

        for candidate in (raw, bound):
            self.assertFalse(verify_totp_at(candidate, strict_none, NOW))
            self.assertFalse(verify_totp_at(candidate, strict_empty, NOW))

        self.assertTrue(verify_totp_at(bound, strict_bound, NOW))
        self.assertFalse(verify_totp_at(raw, strict_bound, NOW))
        self.assertTrue(verify_totp_at(raw, unbound, NOW))

    def test_channel_binding_hides_no_invalid_configuration(self) -> None:
        with self.assertRaises(TotpError) as ctx:
            verify_totp_at(
                "CN63y502maVh",
                TotpOptions("short", tls_channel_binding=True),
                NOW,
            )
        self.assertEqual(
            str(ctx.exception),
            "The length of the given shared secret must be at least 16 characters!",
        )

    def test_invalid_configuration_is_error_whatever_the_token(self) -> None:
        with self.assertRaises(TotpError):
            verify_totp_at("CN63y502maVh", TotpOptions("short"), NOW)
        with self.assertRaises(TotpError):
            verify_totp_at("CN63y502maVh", TotpOptions(SECRET), -1)

    def test_system_clock_and_direct_call_style(self) -> None:
        options = TotpOptions(SECRET)
        totp = generate_totps(options).current
        self.assertTrue(verify_totp(totp, options))
        self.assertTrue(verify_totp(totp, SECRET))
        self.assertFalse(verify_totp(_totp_at(options, NOW), options))
        self.assertFalse(
            verify_totp(totp, TotpOptions(SECRET, tls_channel_binding=True))
        )


if __name__ == "__main__":
    unittest.main()
