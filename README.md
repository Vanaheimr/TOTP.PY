# Time-based One-Time Passwords (TOTPs) for Python

[![CI](https://github.com/Vanaheimr/TOTP.PY/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/TOTP.PY/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/TOTP.PY/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/TOTP.PY/actions/workflows/nightly.yml)

TOTP.py is a pure-Python library for creating Time-based One-Time Passwords
(TOTPs), a port of [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS) and
[TOTP.rs](https://github.com/Vanaheimr/TOTP.RS) with zero runtime
dependencies.

It can be used e.g. for Secure Dynamic QR-Codes in E-Mobility or a secure
alternative for legacy HTTP BASIC Authentication mechanisms using
`Authorization: TOTP login="<b64>", totp="<b64>"`.

> **The token format is frozen and independently specified.**
> [TOTP.NET](https://github.com/Vanaheimr/TOTP.NET) /
> [Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod) (C#/.NET),
> [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS) (TypeScript) and
> [TOTP.rs](https://github.com/Vanaheimr/TOTP.RS) (Rust)
> derive byte-identical tokens. The written specification and its normative
> test-vector annex live in
> [OpenChargingTechnology/Whitepapers → TimeBasedOneTimePasswords](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords),
> and all implementations are held to that annex by the conformance suite
> [TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests).
> The format was developed for **OCPP v2.1**, which specifies it in use case
> C25 *"Ad hoc payment via a QR code"* as *"TOTP algorithm, version 1"* —
> exactly this format with HMAC-SHA256 and the default Base62 alphabet.
>
> These are **not** the codes of an authenticator app (RFC 6238).

## Installation

The package is not on PyPI yet:

```sh
pip install "git+https://github.com/Vanaheimr/TOTP.PY.git"
```

It requires Python 3.10+, has **zero runtime dependencies** (Python standard
library only), and ships PEP 561 type annotations (`py.typed`).

## Usage

```python
from open_charging_cloud_totp import TotpOptions, generate_totps

totps = generate_totps(TotpOptions("secure!Charging!"))

print(totps.current)
print(totps.remaining_time)
```

Everything else has a default, and can be set on `TotpOptions` or passed
directly as arguments:

```python
from open_charging_cloud_totp import HashAlgorithm, TotpOptions, generate_totps_at

options = TotpOptions(
    shared_secret="secure!Charging!",
    validity_time=30,
    totp_length=12,
    alphabet="0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
    hash_algorithm=HashAlgorithm.SHA256,
)

# A Unix timestamp in milliseconds (or a datetime).
totps = generate_totps_at(options, 1_716_423_785_000)

assert totps.current == "CN63y502maVh"
assert totps.remaining_time == 25
assert totps.end_time == 1_716_423_810
```

## API

### `TotpOptions`

| Field | Description | Default |
| --- | --- | --- |
| `shared_secret` | Shared secret, at least 16 characters without whitespace. Surrounding whitespace is trimmed, but U+0085 and U+FEFF (a byte order mark) are rejected wherever they stand. | Required |
| `validity_time` | Slot duration: a positive whole number of seconds (`int` or `timedelta`). | `30` |
| `totp_length` | Generated token length, `4` to `255`. | `12` |
| `alphabet` | Alphabet used for token characters: at least 4, no duplicates, no whitespace, nothing outside the Basic Multilingual Plane (no emoji). | Digits, lowercase letters, and uppercase letters |
| `hash_algorithm` | HMAC hash algorithm: `HashAlgorithm.SHA256`, `SHA384`, `SHA512`, `SHA3_256`, `SHA3_384`, or `SHA3_512` (or `"sha256"`, `"sha384"`, `"sha512"`, `"sha3-256"`, `"sha3-384"`, `"sha3-512"`). | `HashAlgorithm.SHA256` |
| `tls_exporter_material` | TLS exporter material (`bytes`) binding the tokens to one TLS session, see below. Empty or `None` means no binding. | `None` |
| `tls_channel_binding` | For a verifier: the login takes tokens bound to the TLS session only. Without `tls_exporter_material` every token is refused, never verified as a raw one. | `False` |

Lengths count UTF-16 code units, as in C#, JavaScript, and Rust.

### `generate_totps(...)` and `generate_totps_at(options, unix_timestamp_millis)`

Generate the tokens of the previous, current, and next time slot:

```python
@dataclass(frozen=True)
class Totps:
    previous: str
    current: str
    next: str
    remaining_time: int  # whole seconds until `next` becomes `current`
    end_time: int        # the same instant as a Unix timestamp in seconds
```

Raises `TotpError` (a `ValueError` subclass) whose messages are those of
section 5 of the specification. Options are validated here, not when
constructing `TotpOptions`.

The `repr()` output of `TotpOptions`, `Totps`, and `TotpCredentials` omits the
shared secret, the exporter material, and the tokens so that they do not end
up in logs.

### `verify_totp(...)` and `verify_totp_at(totp, options, unix_timestamp_millis)`

The other end: whether a presented token matches the previous, current, or next
time slot. That is the acceptance window of the specification; it cannot be
widened — a deployment that needs more tolerance takes a longer `validity_time`.

```python
from open_charging_cloud_totp import TotpOptions, verify_totp_at

options = TotpOptions("secure!Charging!")

assert verify_totp_at("CN63y502maVh", options, 1_716_423_785_000) is True
assert verify_totp_at("CN63y502maVX", options, 1_716_423_785_000) is False
```

The token is compared exactly — nothing is trimmed, case matters — and in
constant time across all three slots (`hmac.compare_digest` with unconditional
evaluation). A wrong token returns `False`; an invalid configuration raises
`TotpError` even when `tls_channel_binding=True` and no exporter material is
present.

With `tls_exporter_material` only a token bound to that TLS session is
accepted, without it only a raw one; set `tls_channel_binding=True` for a login
configured for channel binding so that a connection without exporter material
never downgrades the login to raw tokens.

Two things require state and stay with the caller: **an accepted token can be
used again** until its slot has left the window, so where replay matters and
no TLS channel binding is in place, remember it that long — up to three
validity times, for a token of the next slot. And **limit the rate** of failed
attempts.

### TLS channel binding

A plain token is replayable by anyone who sees it until its slot ends. Over
TLS v1.3 a token can instead be **bound to the TLS session** it travels in
(section 6 of the [token format specification](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/TimeBasedOneTimePasswords/totp-token-format.md)):
both ends derive the same exporter material from their side of the connection,
the token is HMAC'ed once more with it, and a captured token is useless on any
other connection.

Python's standard `ssl` module does not expose RFC 8446 keying material export,
so `tls_exporter_material_of()` is typed against the structural `TlsExporter`
protocol — which matches `OpenSSL.SSL.Connection` from
[pyOpenSSL](https://www.pyopenssl.org/) natively:

```python
from open_charging_cloud_totp import TotpOptions, generate_totps, tls_exporter_material_of

def bound_totps(connection):
    material = tls_exporter_material_of(connection)
    return generate_totps(
        TotpOptions("secure!Charging!", tls_exporter_material=material)
    )
```

It **raises `TlsExporterError` unless the connection is TLS v1.3** — a verifier
that cannot bind must reject a bound token, never verify it as raw. With any
other TLS library, export `TLS_EXPORTER_LENGTH` (32) bytes under
`TLS_EXPORTER_LABEL` (`EXPORTER-Time-Based-One-Time-Password-v1`) with an empty
context, and verify the TLS version yourself.

### HTTP authentication: `Authorization: TOTP`

The native replacement for HTTP Basic Authentication, section 5 of the
[HTTP authentication specification](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/TimeBasedOneTimePasswords/totp-http-authentication.md):
login and token as RFC 9110 auth-params, each the Base64 of its
UTF-8 text — so a `:` in the login, Basic's classic ambiguity, is harmless.
Whether the token is bound to the TLS session is **not** in the header: the
login's configuration says so, on both sides, so a client cannot downgrade a
binding.

```python
from open_charging_cloud_totp import format_totp_authorization, parse_totp_authorization

header = format_totp_authorization("chargingstation-0001", "CN63y502maVh")
assert header == 'TOTP login="Y2hhcmdpbmdzdGF0aW9uLTAwMDE=", totp="Q042M3k1MDJtYVZo"'

credentials = parse_totp_authorization(header)
assert credentials.login == "chargingstation-0001"
assert credentials.totp == "CN63y502maVh"
```

`parse_totp_authorization()` is as lenient as the specification requires —
case-insensitive scheme and names, any parameter order, unknown parameters
ignored (`tlscb`, the binding flag of earlier drafts, among them), token or
quoted-string values, unpadded Base64 — and raises `AuthorizationError` on
everything the specification calls malformed: another scheme, a missing or
empty login or token, a login containing U+0085 or U+FEFF, invalid Base64
(including non-zero unused bits per RFC 4648 §3.5), invalid UTF-8, or duplicate
parameters.

On the server, look up the login's configuration and hand the token to
`verify_totp()`:

```python
from open_charging_cloud_totp import (
    AuthorizationError,
    TlsExporterError,
    TotpError,
    TotpOptions,
    parse_totp_authorization,
    tls_exporter_material_of,
    verify_totp,
)

def verify_request(authorization: str, connection, logins: dict[str, TotpOptions]) -> str | None:
    try:
        credentials = parse_totp_authorization(authorization)
    except AuthorizationError:
        return None

    base_options = logins.get(credentials.login)
    if base_options is None:
        return None

    material = None
    if base_options.tls_channel_binding:
        try:
            material = tls_exporter_material_of(connection)
        except TlsExporterError:
            return None

    options = TotpOptions(
        shared_secret=base_options.shared_secret,
        validity_time=base_options.validity_time,
        totp_length=base_options.totp_length,
        alphabet=base_options.alphabet,
        hash_algorithm=base_options.hash_algorithm,
        tls_exporter_material=material,
        tls_channel_binding=base_options.tls_channel_binding,
    )

    try:
        return credentials.login if verify_totp(credentials.totp, options) else None
    except TotpError:
        return None
```

Answer failures with `401` and `WWW-Authenticate: TOTP`, never telling an
unknown login from a wrong token. TOTP over Basic Authentication (section 4)
uses standard RFC 7617 encoding with `generate_totps()`/`verify_totp()`.

### Standalone `TOTP` request header (section 6)

```python
from open_charging_cloud_totp import TotpHeaderType, format_totp_header, parse_totp_header

header = format_totp_header(TotpHeaderType.RAW, "CN63y502maVh")
assert header == "0 CN63y502maVh"

parsed = parse_totp_header("1 gAzxPfYtmRgd")
assert parsed.header_type is TotpHeaderType.TLS_CHANNEL_BINDING
assert parsed.value == "gAzxPfYtmRgd"
```

### Configuration JSON (Appendix B) & URL templates

```python
from open_charging_cloud_totp import TotpConfig, generate_url, process_url_template

cfg = TotpConfig.from_json('{"sharedSecret": "secure!Charging!", "hashAlgorithm": "sha3-256"}')
res = generate_url(
    "https://qr.example.com/{chargingstationid}/{evse}/{TOTP}",
    cfg.to_options(),
    charging_station_id="CS1000",
    evse_id="1",
)
```

## Security notes

The format is frozen: neither of its two quirks can be "fixed" here without
breaking every deployed verifier.

- **Modulo bias.** A token character is `hash_byte % alphabet_length`. With
  the default 62 characters, `256 = 4·62 + 8`, so `0`–`7` are 25 % more likely
  than the rest: a default token carries about 68.1 bits of min-entropy
  instead of 71.5. An alphabet whose length divides 256 has no bias, such as
  the default one with `-` and `_` appended.
- **Token length vs. hash length.** The hash is read as a ring buffer, so
  character `i + hash_length` repeats character `i`. Beyond 32 (`SHA256` / `SHA3_256`),
  48 (`SHA384` / `SHA3_384`) or 64 characters (`SHA512` / `SHA3_512`) a token gains
  no security. For a longer token pick a longer hash.

## Development

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

The suite runs the canonical conformance vectors vendored under
`tests/vectors/` (`tests/test_vectors.py`). They come from the normative annex
of the specification and are regenerated via
[TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests),
never edited here.

## License

Apache License 2.0 — see [LICENSE](LICENSE).


Support options= and shared_secret= in generate_totps and verify_totp. Reject ambiguous combinations. Integral JSON validityTime values such as 30.0 are accepted and serialized as 30.
