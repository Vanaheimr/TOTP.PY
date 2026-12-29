# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/Vanaheimr/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""Token verification (token format specification, section 7)."""

from __future__ import annotations

import hmac
import time
from datetime import datetime, timedelta
from typing import overload

from .generator import (
    DEFAULT_ALPHABET,
    DEFAULT_HASH_ALGORITHM,
    DEFAULT_TOTP_LENGTH,
    DEFAULT_VALIDITY_TIME,
    HashAlgorithm,
    TotpOptions,
    Totps,
    generate_totps_at,
)


def _is_one_of(totp: object, totps: Totps) -> bool:
    """Compare with all three slots, always, in constant time."""
    if not isinstance(totp, str):
        return False

    presented = totp.encode("utf-8", "surrogatepass")
    # Bitwise '|' evaluates all three slots unconditionally: which one matched
    # must not show, nor how much of a guess was right.
    matched = (
        hmac.compare_digest(totps.previous.encode("utf-8"), presented)
        | hmac.compare_digest(totps.current.encode("utf-8"), presented)
        | hmac.compare_digest(totps.next.encode("utf-8"), presented)
    )
    return bool(matched)


def _is_accepted(totp: str, totps: Totps, options: TotpOptions) -> bool:
    # A login that takes bound tokens only takes none where there is nothing to
    # bind them to. Options have already been validated by generate_totps_at().
    cannot_bind = bool(options.tls_channel_binding) and not options.tls_exporter_material
    matched = _is_one_of(totp, totps)
    return (not cannot_bind) and matched


def verify_totp_at(
    totp: str,
    options: TotpOptions,
    unix_timestamp_millis: int | float | datetime,
) -> bool:
    """Whether ``totp`` is the previous, current, or next slot at ``unix_timestamp_millis``.

    This is the acceptance window of the specification, which MUST NOT be wider.
    The token is compared exactly (nothing is trimmed, case matters) and in
    constant time across all three slots.

    With ``options.tls_exporter_material`` only a token bound to that TLS
    session is accepted, without it only a raw one. Set
    ``options.tls_channel_binding=True`` for a login configured for channel
    binding so that a connection without exporter material gets nobody in,
    instead of downgrading the login to raw tokens.

    Raises :class:`TotpError` when ``options`` or ``unix_timestamp_millis`` is
    invalid — never because of the presented token.

    An accepted token stays valid until its slot has left the window. Where
    replay matters and the token is not bound, remember it that long; and limit
    the rate of failed attempts. Both need state this function does not keep.
    """
    totps = generate_totps_at(options, unix_timestamp_millis)
    return _is_accepted(totp, totps, options)


@overload
def verify_totp(
    totp: str,
    shared_secret_or_options: TotpOptions,
    *,
    timestamp: int | float | datetime | None = None,
) -> bool: ...


@overload
def verify_totp(
    totp: str,
    shared_secret_or_options: str,
    validity_time: int | float | timedelta | None = None,
    totp_length: int | float | None = None,
    alphabet: str | None = None,
    timestamp: int | float | datetime | None = None,
    hash_algorithm: HashAlgorithm | str | None = None,
    tls_exporter_material: bytes | bytearray | memoryview | None = None,
    tls_channel_binding: bool = False,
) -> bool: ...


@overload
def verify_totp(
    totp: str,
    *,
    options: TotpOptions,
    timestamp: int | float | datetime | None = None,
) -> bool: ...


@overload
def verify_totp(
    totp: str,
    *,
    shared_secret: str,
    validity_time: int | float | timedelta | None = None,
    totp_length: int | float | None = None,
    alphabet: str | None = None,
    timestamp: int | float | datetime | None = None,
    hash_algorithm: HashAlgorithm | str | None = None,
    tls_exporter_material: bytes | bytearray | memoryview | None = None,
    tls_channel_binding: bool = False,
) -> bool: ...


def verify_totp(
    totp: str,
    shared_secret_or_options: str | TotpOptions | None = None,
    validity_time: int | float | timedelta | None = None,
    totp_length: int | float | None = None,
    alphabet: str | None = None,
    timestamp: int | float | datetime | None = None,
    hash_algorithm: HashAlgorithm | str | None = None,
    tls_exporter_material: bytes | bytearray | memoryview | None = None,
    tls_channel_binding: bool = False,
    *,
    options: TotpOptions | None = None,
    shared_secret: str | None = None,
) -> bool:
    """Whether ``totp`` is valid for the current system time (or ``timestamp``).

    See :func:`verify_totp_at`.
    """
    if sum(value is not None for value in (shared_secret_or_options, options, shared_secret)) != 1:
        raise TypeError("Pass exactly one options object or shared secret")
    if shared_secret_or_options is not None:
        if isinstance(shared_secret_or_options, TotpOptions):
            options = shared_secret_or_options
        else:
            shared_secret = shared_secret_or_options
    if options is None:
        assert shared_secret is not None
        options = TotpOptions(
            shared_secret=shared_secret,
            validity_time=(
                DEFAULT_VALIDITY_TIME if validity_time is None else validity_time
            ),
            totp_length=DEFAULT_TOTP_LENGTH if totp_length is None else totp_length,
            alphabet=DEFAULT_ALPHABET if alphabet is None else alphabet,
            hash_algorithm=(
                DEFAULT_HASH_ALGORITHM if hash_algorithm is None else hash_algorithm
            ),
            tls_exporter_material=tls_exporter_material,
            tls_channel_binding=tls_channel_binding,
        )

    effective_timestamp = (
        time.time_ns() // 1_000_000 if timestamp is None else timestamp
    )
    return verify_totp_at(totp, options, effective_timestamp)
