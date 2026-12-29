# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTP.PY <https://github.com/Vanaheimr/TOTP.PY>
# SPDX-License-Identifier: Apache-2.0

"""JSON configuration representation (totp-token-format.md, Appendix B)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .errors import TotpError
from .generator import (
    DEFAULT_ALPHABET,
    DEFAULT_HASH_ALGORITHM,
    DEFAULT_TOTP_LENGTH,
    DEFAULT_VALIDITY_TIME,
    HashAlgorithm,
    TotpOptions,
)
from .whitespace import contains_ambiguous_whitespace, trim_whitespace


@dataclass(frozen=True, repr=False)
class TotpConfig:
    """A TOTP configuration object (token format specification, Appendix B)."""

    shared_secret: str
    validity_time: int | None = None
    length: int | None = None
    alphabet: str | None = None
    tls_channel_binding: bool | None = None
    hash_algorithm: HashAlgorithm | None = None

    def __repr__(self) -> str:
        return (
            f"TotpConfig(shared_secret='<redacted>', "
            f"validity_time={self.validity_time!r}, "
            f"length={self.length!r}, "
            f"alphabet={self.alphabet!r}, "
            f"tls_channel_binding={self.tls_channel_binding!r}, "
            f"hash_algorithm={self.hash_algorithm!r})"
        )

    def to_options(
        self,
        *,
        tls_exporter_material: bytes | bytearray | memoryview | None = None,
    ) -> TotpOptions:
        """Convert this configuration into a :class:`TotpOptions` instance."""
        return TotpOptions(
            shared_secret=self.shared_secret,
            validity_time=(
                DEFAULT_VALIDITY_TIME
                if self.validity_time is None
                else self.validity_time
            ),
            totp_length=DEFAULT_TOTP_LENGTH if self.length is None else self.length,
            alphabet=DEFAULT_ALPHABET if self.alphabet is None else self.alphabet,
            hash_algorithm=(
                DEFAULT_HASH_ALGORITHM
                if self.hash_algorithm is None
                else self.hash_algorithm
            ),
            tls_exporter_material=tls_exporter_material,
            tls_channel_binding=bool(self.tls_channel_binding),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a canonical Appendix B dictionary."""
        result: dict[str, Any] = {"sharedSecret": self.shared_secret}
        if self.validity_time is not None:
            result["validityTime"] = self.validity_time
        if self.length is not None:
            result["length"] = self.length
        if self.alphabet is not None:
            result["alphabet"] = self.alphabet
        if self.tls_channel_binding is not None:
            result["tlsChannelBinding"] = self.tls_channel_binding
        if self.hash_algorithm is not None:
            result["hashAlgorithm"] = self.hash_algorithm.value
        return result

    def to_json(self) -> str:
        """Serialize to a canonical Appendix B JSON string."""
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TotpConfig:
        """Parse from an Appendix B dictionary (supporting legacy ``totpLength``)."""
        if not isinstance(data, dict):
            raise TotpError("The given TOTP config must be a JSON object!")

        raw_secret = data.get("sharedSecret")
        if not isinstance(raw_secret, str):
            raise TotpError("The given shared secret must not be null or empty!")
        if contains_ambiguous_whitespace(raw_secret):
            raise TotpError(
                "The given shared secret must not contain any whitespace characters!"
            )
        shared_secret = trim_whitespace(raw_secret)
        if not shared_secret:
            raise TotpError("The given shared secret must not be null or empty!")

        validity_time: int | None = None
        if data.get("validityTime") is not None:
            raw_validity = data["validityTime"]
            # Older Hermod deployments wrote TimeSpan.TotalSeconds as a JSON float.
            if isinstance(raw_validity, float) and raw_validity.is_integer():
                raw_validity = int(raw_validity)
            if isinstance(raw_validity, bool) or not isinstance(raw_validity, int) or raw_validity <= 0:
                raise TotpError(
                    "The validity time must be a positive integer number of seconds!"
                )
            validity_time = raw_validity

        has_length = data.get("length") is not None
        has_totp_length = data.get("totpLength") is not None
        if has_length and has_totp_length:
            raise TotpError(
                "The given JSON object must not contain both 'length' and 'totpLength'!"
            )

        length: int | None = None
        if has_length or has_totp_length:
            raw_length = data["length"] if has_length else data["totpLength"]
            if isinstance(raw_length, bool) or not isinstance(raw_length, int) or not (4 <= raw_length <= 255):
                raise TotpError(
                    "The expected length of the TOTP must be between 4 and 255 characters!"
                )
            length = raw_length

        alphabet: str | None = None
        if data.get("alphabet") is not None:
            raw_alphabet = data["alphabet"]
            if not isinstance(raw_alphabet, str):
                raise TotpError("The given alphabet must be a string!")
            alphabet = raw_alphabet

        tls_channel_binding: bool | None = None
        if data.get("tlsChannelBinding") is not None:
            raw_binding = data["tlsChannelBinding"]
            if not isinstance(raw_binding, bool):
                raise TotpError("The tlsChannelBinding field must be a boolean!")
            tls_channel_binding = raw_binding

        hash_algorithm: HashAlgorithm | None = None
        if data.get("hashAlgorithm") is not None:
            raw_alg = data["hashAlgorithm"]
            if not isinstance(raw_alg, str):
                raise TotpError(
                    "The hash algorithm must be one of: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512!"
                )
            hash_algorithm = HashAlgorithm.parse(raw_alg)

        return cls(
            shared_secret=shared_secret,
            validity_time=validity_time,
            length=length,
            alphabet=alphabet,
            tls_channel_binding=tls_channel_binding,
            hash_algorithm=hash_algorithm,
        )

    @classmethod
    def from_json(cls, text: str) -> TotpConfig:
        """Parse from an Appendix B JSON string."""
        try:
            data = json.loads(text)
        except json.JSONDecodeError as error:
            raise TotpError("The given TOTP config is not valid JSON!") from error
        return cls.from_dict(data)
