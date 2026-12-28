# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/Vanaheimr/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""Structural properties of the frozen token format and Python API edges."""

from __future__ import annotations

import math
import time
import unittest
from datetime import datetime, timedelta, timezone

from open_charging_cloud_totp import (
    DEFAULT_ALPHABET,
    DEFAULT_HASH_ALGORITHM,
    DEFAULT_TOTP_LENGTH,
    DEFAULT_VALIDITY_TIME,
    HashAlgorithm,
    TotpError,
    TotpOptions,
    generate_totps,
    generate_totps_at,
)

SECRET = "secure!Charging!"
NOW = 1_718_611_200_000


class TokenFormatTest(unittest.TestCase):
    def test_reads_the_hash_as_a_ring_buffer(self) -> None:
        sha256 = generate_totps_at(TotpOptions(SECRET, totp_length=64), NOW)
        self.assertEqual(sha256.current, "akF3c7qY2uiuO4rpyU0SC0W8VFE6nvxz" * 2)

        sha512 = generate_totps_at(
            TotpOptions(SECRET, totp_length=64, hash_algorithm=HashAlgorithm.SHA512),
            NOW,
        )
        self.assertNotEqual(sha512.current[:32], sha512.current[32:])

    def test_wraps_the_previous_slot_within_the_first_one_after_the_epoch(self) -> None:
        totps = generate_totps_at(TotpOptions(SECRET), 0)
        self.assertEqual(totps.previous, "SzcwtcR5qcY7")
        self.assertEqual(totps.current, "u5CoKdo5HUS1")
        self.assertEqual(totps.next, "tVGiyLys7Y1V")
        self.assertEqual(totps.remaining_time, 30)
        self.assertEqual(totps.end_time, 30)

    def test_defaults_are_those_of_the_specification(self) -> None:
        implicit = generate_totps_at(TotpOptions(SECRET), NOW)
        explicit = generate_totps_at(
            TotpOptions(
                SECRET,
                validity_time=DEFAULT_VALIDITY_TIME,
                totp_length=DEFAULT_TOTP_LENGTH,
                alphabet=DEFAULT_ALPHABET,
                hash_algorithm=DEFAULT_HASH_ALGORITHM,
                tls_exporter_material=b"",
            ),
            NOW,
        )
        self.assertEqual(implicit, explicit)

    def test_adjacent_slots_overlap(self) -> None:
        options = TotpOptions(SECRET)
        nxt = generate_totps_at(options, NOW).next
        self.assertEqual(generate_totps_at(options, NOW + 30_000).current, nxt)
        self.assertEqual(generate_totps_at(options, NOW + 60_000).previous, nxt)

    def test_channel_binding_binds_every_token(self) -> None:
        material = bytes(range(32))
        raw = generate_totps_at(TotpOptions(SECRET), NOW)
        empty = generate_totps_at(TotpOptions(SECRET, tls_exporter_material=b""), NOW)
        bound = generate_totps_at(
            TotpOptions(SECRET, tls_exporter_material=material), NOW
        )
        self.assertEqual(empty, raw)
        self.assertNotEqual(bound.previous, raw.previous)
        self.assertNotEqual(bound.current, raw.current)
        self.assertNotEqual(bound.next, raw.next)
        self.assertEqual(bound.remaining_time, raw.remaining_time)
        self.assertEqual(bound.end_time, raw.end_time)

    def test_validity_time_accepts_whole_seconds_and_timedelta_only(self) -> None:
        self.assertEqual(
            generate_totps_at(TotpOptions(SECRET, validity_time=timedelta(seconds=60)), NOW),
            generate_totps_at(TotpOptions(SECRET, validity_time=60), NOW),
        )
        for bad in (
            0,
            -1,
            0.5,
            30.5,
            math.nan,
            math.inf,
            True,
            False,
            timedelta(0),
            timedelta(seconds=-30),
            timedelta(milliseconds=500),
            timedelta(seconds=30, microseconds=1),
        ):
            with self.subTest(validity_time=bad):
                with self.assertRaises(TotpError) as ctx:
                    generate_totps_at(TotpOptions(SECRET, validity_time=bad), NOW)  # type: ignore[arg-type]
                self.assertEqual(
                    str(ctx.exception),
                    "The validity time must be a positive integer number of seconds!",
                )

    def test_length_rejects_booleans_and_non_integers(self) -> None:
        for bad in (0, 3, 256, 12.5, math.nan, math.inf, True, False):
            with self.subTest(totp_length=bad):
                with self.assertRaises(TotpError) as ctx:
                    generate_totps_at(TotpOptions(SECRET, totp_length=bad), NOW)  # type: ignore[arg-type]
                self.assertEqual(
                    str(ctx.exception),
                    "The expected length of the TOTP must be between 4 and 255 characters!",
                )

    def test_timestamp_accepts_datetime_and_rejects_invalid(self) -> None:
        dt = datetime(2024, 5, 23, 0, 23, 5, 999_000, tzinfo=timezone.utc)
        self.assertEqual(
            generate_totps_at(TotpOptions(SECRET), dt),
            generate_totps_at(TotpOptions(SECRET), 1_716_423_785_999),
        )
        y9999 = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
        self.assertEqual(
            generate_totps_at(TotpOptions(SECRET), y9999).end_time,
            253_402_300_800,
        )
        for bad in (
            -1,
            -0.1,
            math.nan,
            math.inf,
            True,
            False,
            datetime(1969, 12, 31, 23, 59, 59, tzinfo=timezone.utc),
        ):
            with self.subTest(timestamp=bad):
                with self.assertRaises(TotpError) as ctx:
                    generate_totps_at(TotpOptions(SECRET), bad)  # type: ignore[arg-type]
                self.assertEqual(
                    str(ctx.exception),
                    "The timestamp must be a non-negative Unix timestamp in milliseconds!",
                )

    def test_utf16_code_unit_length_for_shared_secret(self) -> None:
        # 8 astral characters = 8 Python str code points, but 16 UTF-16 code units.
        eight_astral = "\U0001F50C" * 8
        totps = generate_totps_at(TotpOptions(eight_astral), NOW)
        self.assertEqual(len(totps.current), 12)

        seven_astral = "\U0001F50C" * 7
        with self.assertRaises(TotpError) as ctx:
            generate_totps_at(TotpOptions(seven_astral), NOW)
        self.assertEqual(
            str(ctx.exception),
            "The length of the given shared secret must be at least 16 characters!",
        )

    def test_whitespace_is_the_list_of_the_specification(self) -> None:
        spec_ws = frozenset(
            "\u0009\u000A\u000B\u000C\u000D\u0020\u00A0\u1680"
            "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A"
            "\u2028\u2029\u202F\u205F\u3000"
        )
        ambiguous = frozenset("\u0085\uFEFF")
        plain = generate_totps_at(TotpOptions(SECRET), NOW)
        expected_error = (
            "The given shared secret must not contain any whitespace characters!"
        )

        for codepoint in range(0x10000):
            if 0xD800 <= codepoint <= 0xDFFF:
                continue
            character = chr(codepoint)
            if character.isalnum():
                continue

            around_secret = f"{character}{SECRET}{character}"
            within_secret = f"secure!{character}Charging!"

            if character in spec_ws:
                self.assertEqual(
                    generate_totps_at(TotpOptions(around_secret), NOW),
                    plain,
                    f"U+{codepoint:04X} around",
                )
                with self.assertRaises(TotpError) as ctx:
                    generate_totps_at(TotpOptions(within_secret), NOW)
                self.assertEqual(str(ctx.exception), expected_error)
            elif character in ambiguous:
                for candidate in (around_secret, within_secret):
                    with self.assertRaises(TotpError) as ctx:
                        generate_totps_at(TotpOptions(candidate), NOW)
                    self.assertEqual(str(ctx.exception), expected_error)
            else:
                self.assertNotEqual(
                    generate_totps_at(TotpOptions(around_secret), NOW),
                    plain,
                    f"U+{codepoint:04X} around",
                )
                generate_totps_at(TotpOptions(within_secret), NOW)

    def test_hash_algorithms_have_canonical_names_only(self) -> None:
        for alg in (
            HashAlgorithm.SHA256,
            HashAlgorithm.SHA384,
            HashAlgorithm.SHA512,
            HashAlgorithm.SHA3_256,
            HashAlgorithm.SHA3_384,
            HashAlgorithm.SHA3_512,
        ):
            self.assertEqual(HashAlgorithm.parse(str(alg)), alg)
        for bad in ("", "SHA256", "sha-256", " sha256", "sha1", "md5"):
            with self.assertRaises(TotpError):
                HashAlgorithm.parse(bad)

    def test_repr_shows_no_secret_and_no_token(self) -> None:
        options = TotpOptions(SECRET, tls_exporter_material=b"exporter-secret-bytes")
        totps = generate_totps_at(options, NOW)
        rendered = f"{options!r} {totps!r}"
        for sensitive in (
            SECRET,
            "exporter-secret-bytes",
            totps.previous,
            totps.current,
            totps.next,
        ):
            self.assertNotIn(sensitive, rendered)

    def test_system_clock_says_which_slot_it_is(self) -> None:
        options = TotpOptions(SECRET)
        before = generate_totps_at(options, time.time_ns() // 1_000_000).current
        totps = generate_totps(options)
        after = generate_totps_at(options, time.time_ns() // 1_000_000).current
        self.assertIn(totps.current, (before, after))

    def test_invalid_exporter_material_type_raises(self) -> None:
        with self.assertRaises(TotpError):
            generate_totps_at(
                TotpOptions(SECRET, tls_exporter_material="deadbeef"),  # type: ignore[arg-type]
                NOW,
            )


if __name__ == "__main__":
    unittest.main()
