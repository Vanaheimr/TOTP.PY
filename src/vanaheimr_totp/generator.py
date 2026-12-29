# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/Vanaheimr/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""Token generation (token format specification, sections 3-6)."""

from __future__ import annotations

import hmac
import math
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import overload

from .errors import TotpError
from .whitespace import contains_whitespace, trim_whitespace

# The default validity time of a token: 30 seconds.
DEFAULT_VALIDITY_TIME: int = 30

# The default length of a token, in characters.
DEFAULT_TOTP_LENGTH: int = 12

# The default alphabet: digits, lowercase letters, uppercase letters.
DEFAULT_ALPHABET: str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

_MASK64: int = 0xFFFF_FFFF_FFFF_FFFF
_UNIX_EPOCH: datetime = datetime(1970, 1, 1, tzinfo=timezone.utc)


class HashAlgorithm(str, Enum):
    """The hash algorithm of the HMAC. SHA-1 and MD5 are not part of the format."""

    SHA256 = "sha256"
    """HMAC-SHA256, the default and the one OCPP 2.1 uses."""

    SHA384 = "sha384"
    """HMAC-SHA384."""

    SHA512 = "sha512"
    """HMAC-SHA512."""

    SHA3_256 = "sha3-256"
    """HMAC-SHA3-256."""

    SHA3_384 = "sha3-384"
    """HMAC-SHA3-384."""

    SHA3_512 = "sha3-512"
    """HMAC-SHA3-512."""

    def __str__(self) -> str:
        return self.value

    @classmethod
    def parse(cls, name: str) -> HashAlgorithm:
        """Parse a canonical algorithm name: ``sha256``, ``sha384``, ``sha512``, ``sha3-256``, ``sha3-384`` or ``sha3-512``."""
        if isinstance(name, cls):
            return name
        if isinstance(name, str):
            for algorithm in cls:
                if algorithm.value == name:
                    return algorithm
        raise TotpError(
            "The hash algorithm must be one of: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512!"
        )


_HASHLIB_NAMES: dict[HashAlgorithm, str] = {
    HashAlgorithm.SHA256: "sha256",
    HashAlgorithm.SHA384: "sha384",
    HashAlgorithm.SHA512: "sha512",
    HashAlgorithm.SHA3_256: "sha3_256",
    HashAlgorithm.SHA3_384: "sha3_384",
    HashAlgorithm.SHA3_512: "sha3_512",
}


DEFAULT_HASH_ALGORITHM: HashAlgorithm = HashAlgorithm.SHA256


@dataclass(frozen=True, repr=False)
class TotpOptions:
    """A shared secret, and how tokens are made of it.

    Both ends have to agree on every option: nothing of it is part of a token.
    The ``repr()`` output redacts ``shared_secret`` and ``tls_exporter_material``
    so that secrets do not end up in logs.
    """

    shared_secret: str
    validity_time: int | float | timedelta = DEFAULT_VALIDITY_TIME
    totp_length: int | float = DEFAULT_TOTP_LENGTH
    alphabet: str = DEFAULT_ALPHABET
    hash_algorithm: HashAlgorithm | str = DEFAULT_HASH_ALGORITHM
    tls_exporter_material: bytes | bytearray | memoryview | None = None
    tls_channel_binding: bool = False

    def __repr__(self) -> str:
        has_material = bool(self.tls_exporter_material)
        material_repr = "<redacted>" if has_material else "none"
        return (
            f"TotpOptions("
            f"shared_secret='<redacted>', "
            f"validity_time={self.validity_time!r}, "
            f"totp_length={self.totp_length!r}, "
            f"alphabet={self.alphabet!r}, "
            f"hash_algorithm={self.hash_algorithm!r}, "
            f"tls_exporter_material={material_repr}, "
            f"tls_channel_binding={self.tls_channel_binding!r})"
        )


@dataclass(frozen=True, repr=False)
class Totps:
    """The tokens of three adjacent time slots.

    A client sends ``current``; a verifier takes any of the three, which
    tolerates clocks that disagree by up to one validity time. The ``repr()``
    output omits the tokens so that credentials do not end up in logs.
    """

    previous: str
    current: str
    next: str
    remaining_time: int
    end_time: int

    def __repr__(self) -> str:
        return (
            f"Totps(remaining_time={self.remaining_time!r}, "
            f"end_time={self.end_time!r}, ...)"
        )


def _utf16_length(text: str) -> int:
    # Lengths count UTF-16 code units, matching C# and JavaScript.
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def _normalize_validity_time(validity_time: int | float | timedelta) -> int:
    if isinstance(validity_time, timedelta):
        if validity_time.microseconds != 0:
            raise TotpError(
                "The validity time must be a positive integer number of seconds!"
            )
        seconds = validity_time.days * 86_400 + validity_time.seconds
        if seconds <= 0:
            raise TotpError(
                "The validity time must be a positive integer number of seconds!"
            )
        return seconds

    if isinstance(validity_time, bool):
        raise TotpError(
            "The validity time must be a positive integer number of seconds!"
        )

    if isinstance(validity_time, int):
        if validity_time <= 0:
            raise TotpError(
                "The validity time must be a positive integer number of seconds!"
            )
        return validity_time

    if isinstance(validity_time, float):
        if (
            not math.isfinite(validity_time)
            or not validity_time.is_integer()
            or validity_time <= 0
        ):
            raise TotpError(
                "The validity time must be a positive integer number of seconds!"
            )
        return int(validity_time)

    raise TotpError("The validity time must be a positive integer number of seconds!")


def _normalize_totp_length(totp_length: int | float) -> int:
    if isinstance(totp_length, bool):
        raise TotpError(
            "The expected length of the TOTP must be between 4 and 255 characters!"
        )

    if isinstance(totp_length, int):
        length = totp_length
    elif isinstance(totp_length, float):
        if not math.isfinite(totp_length) or not totp_length.is_integer():
            raise TotpError(
                "The expected length of the TOTP must be between 4 and 255 characters!"
            )
        length = int(totp_length)
    else:
        raise TotpError(
            "The expected length of the TOTP must be between 4 and 255 characters!"
        )

    if length < 4 or length > 255:
        raise TotpError(
            "The expected length of the TOTP must be between 4 and 255 characters!"
        )

    return length


def _normalize_timestamp_millis(
    timestamp: int | float | datetime | None,
) -> int:
    if timestamp is None:
        return time.time_ns() // 1_000_000

    if isinstance(timestamp, datetime):
        if timestamp.tzinfo is not None:
            delta = timestamp.astimezone(timezone.utc) - _UNIX_EPOCH
            millis = (delta.days * 86_400 + delta.seconds) * 1_000 + (
                delta.microseconds // 1_000
            )
        else:
            try:
                millis = math.floor(timestamp.timestamp() * 1_000)
            except (OSError, OverflowError, ValueError) as error:
                raise TotpError(
                    "The timestamp must be a non-negative Unix timestamp in milliseconds!"
                ) from error
        if millis < 0:
            raise TotpError(
                "The timestamp must be a non-negative Unix timestamp in milliseconds!"
            )
        return millis

    if isinstance(timestamp, bool):
        raise TotpError(
            "The timestamp must be a non-negative Unix timestamp in milliseconds!"
        )

    if isinstance(timestamp, int):
        if timestamp < 0:
            raise TotpError(
                "The timestamp must be a non-negative Unix timestamp in milliseconds!"
            )
        return timestamp

    if isinstance(timestamp, float):
        if not math.isfinite(timestamp) or timestamp < 0:
            raise TotpError(
                "The timestamp must be a non-negative Unix timestamp in milliseconds!"
            )
        return math.floor(timestamp)

    raise TotpError(
        "The timestamp must be a non-negative Unix timestamp in milliseconds!"
    )


def _normalize_exporter_material(
    material: bytes | bytearray | memoryview | None,
) -> bytes:
    if material is None:
        return b""
    if isinstance(material, (bytes, bytearray, memoryview)):
        return bytes(material)
    raise TotpError("The TLS exporter material must be bytes!")


def _totp_of_slot(
    slot: int,
    secret_bytes: bytes,
    totp_length: int,
    alphabet: str,
    hash_algorithm: HashAlgorithm,
    exporter_material: bytes,
) -> str:
    digestmod = _HASHLIB_NAMES[hash_algorithm]
    slot_bytes = (slot & _MASK64).to_bytes(8, "big")
    digest = hmac.new(secret_bytes, slot_bytes, digestmod).digest()

    # TLS channel binding: a second HMAC over the first digest, keyed with the
    # exporter material, with the same hash algorithm. Empty material means
    # "no binding", never an HMAC with an empty key.
    if exporter_material:
        digest = hmac.new(exporter_material, digest, digestmod).digest()

    offset = digest[-1] & 0x0F
    digest_len = len(digest)
    alphabet_len = len(alphabet)

    # Two properties of this mapping are frozen parts of the token format, and
    # deployed verifiers depend on them (see README, "Security notes"):
    #
    #  * "% alphabet_len" has a modulo bias: with the default 62 character
    #    alphabet, 256 = 4*62 + 8, so its first eight characters are 25% more
    #    likely than the rest. Do not "fix" this with rejection sampling - an
    #    alphabet whose length divides 256 has no bias at all.
    #
    #  * "% digest_len" reads the hash as a ring buffer: position i + length
    #    repeats position i, so tokens longer than 32/48/64 characters
    #    (sha256/sha384/sha512) gain no further entropy.
    return "".join(
        alphabet[digest[(offset + i) % digest_len] % alphabet_len]
        for i in range(totp_length)
    )


def generate_totps_at(
    options: TotpOptions,
    unix_timestamp_millis: int | float | datetime,
) -> Totps:
    """Generate the tokens for ``unix_timestamp_millis`` (Unix ms or ``datetime``).

    Raises :class:`TotpError` when an option is one section 5 of the token
    format specification rejects, or the timestamp lies before the Unix epoch.
    """
    if not isinstance(options, TotpOptions):
        raise TypeError("options must be a TotpOptions instance")

    if not isinstance(options.shared_secret, str):
        raise TotpError("The given shared secret must not be null or empty!")

    shared_secret = trim_whitespace(options.shared_secret)

    if not shared_secret:
        raise TotpError("The given shared secret must not be null or empty!")

    if contains_whitespace(shared_secret):
        raise TotpError(
            "The given shared secret must not contain any whitespace characters!"
        )

    if _utf16_length(shared_secret) < 16:
        raise TotpError(
            "The length of the given shared secret must be at least 16 characters!"
        )

    validity_seconds = _normalize_validity_time(options.validity_time)
    totp_length = _normalize_totp_length(options.totp_length)
    timestamp_millis = _normalize_timestamp_millis(unix_timestamp_millis)
    hash_algorithm = HashAlgorithm.parse(options.hash_algorithm)

    if not isinstance(options.alphabet, str):
        raise TotpError("The given alphabet must not be null or empty!")

    alphabet = trim_whitespace(options.alphabet)

    if not alphabet:
        raise TotpError("The given alphabet must not be null or empty!")

    if _utf16_length(alphabet) < 4:
        raise TotpError("The given alphabet must contain at least 4 characters!")

    # C# and JavaScript would make tokens of the halves of such a character.
    if any(
        ord(character) > 0xFFFF or 0xD800 <= ord(character) <= 0xDFFF
        for character in alphabet
    ):
        raise TotpError(
            "The given alphabet must not contain any characters outside the Basic Multilingual Plane!"
        )

    if len(set(alphabet)) != len(alphabet):
        raise TotpError("The given alphabet must not contain duplicate characters!")

    if contains_whitespace(alphabet):
        raise TotpError("The given alphabet must not contain any whitespace characters!")

    exporter_material = _normalize_exporter_material(options.tls_exporter_material)

    try:
        secret_bytes = shared_secret.encode("utf-8")
    except UnicodeEncodeError as error:
        raise TotpError(
            "The given shared secret must be valid Unicode!"
        ) from error

    unix_time = timestamp_millis // 1_000
    slot = unix_time // validity_seconds
    remaining_time = validity_seconds - (unix_time % validity_seconds)
    end_time = unix_time + remaining_time

    return Totps(
        # Unsigned 64 bit with wraparound is part of the format: within the
        # first slot after the Unix epoch the previous one is 2^64 - 1.
        previous=_totp_of_slot(
            (slot - 1) & _MASK64,
            secret_bytes,
            totp_length,
            alphabet,
            hash_algorithm,
            exporter_material,
        ),
        current=_totp_of_slot(
            slot,
            secret_bytes,
            totp_length,
            alphabet,
            hash_algorithm,
            exporter_material,
        ),
        next=_totp_of_slot(
            (slot + 1) & _MASK64,
            secret_bytes,
            totp_length,
            alphabet,
            hash_algorithm,
            exporter_material,
        ),
        remaining_time=remaining_time,
        end_time=end_time,
    )


@overload
def generate_totps(
    shared_secret_or_options: TotpOptions,
    *,
    timestamp: int | float | datetime | None = None,
) -> Totps: ...


@overload
def generate_totps(
    shared_secret_or_options: str,
    validity_time: int | float | timedelta | None = None,
    totp_length: int | float | None = None,
    alphabet: str | None = None,
    timestamp: int | float | datetime | None = None,
    hash_algorithm: HashAlgorithm | str | None = None,
    tls_exporter_material: bytes | bytearray | memoryview | None = None,
) -> Totps: ...


@overload
def generate_totps(
    *,
    options: TotpOptions,
    timestamp: int | float | datetime | None = None,
) -> Totps: ...


@overload
def generate_totps(
    *,
    shared_secret: str,
    validity_time: int | float | timedelta | None = None,
    totp_length: int | float | None = None,
    alphabet: str | None = None,
    timestamp: int | float | datetime | None = None,
    hash_algorithm: HashAlgorithm | str | None = None,
    tls_exporter_material: bytes | bytearray | memoryview | None = None,
) -> Totps: ...


def generate_totps(
    shared_secret_or_options: str | TotpOptions | None = None,
    validity_time: int | float | timedelta | None = None,
    totp_length: int | float | None = None,
    alphabet: str | None = None,
    timestamp: int | float | datetime | None = None,
    hash_algorithm: HashAlgorithm | str | None = None,
    tls_exporter_material: bytes | bytearray | memoryview | None = None,
    *,
    options: TotpOptions | None = None,
    shared_secret: str | None = None,
) -> Totps:
    """Generate the tokens of this moment (or ``timestamp``).

    Accepts either a :class:`TotpOptions` instance or a ``shared_secret`` with
    optional parameters. Raises :class:`TotpError` on invalid options or a
    timestamp before the Unix epoch.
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
        )

    effective_timestamp = (
        time.time_ns() // 1_000_000 if timestamp is None else timestamp
    )
    return generate_totps_at(options, effective_timestamp)
