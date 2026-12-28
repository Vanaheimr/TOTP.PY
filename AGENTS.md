# TOTP.py

The Python implementation of the Open Charging Technology TOTP token format,
a port of [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS) and
[TOTP.rs](https://github.com/Vanaheimr/TOTP.RS):
`generate_totps()`, `generate_totps_at()`, `verify_totp()`, `verify_totp_at()`,
`tls_exporter_material_of()`, and the `Authorization: TOTP` header. The package
is `open-charging-cloud-totp` (import name `open_charging_cloud_totp`); its API
is documented in `README.md`.

These are **not** the codes of an authenticator app (RFC 6238). Do not bring
the derivation in line with that RFC.

## Rules

- **The token derivation is frozen.** Deployed verifiers and printed QR codes
  depend on every byte of it. The modulo bias, the hash read as a ring buffer
  and the wraparound of the slot before the Unix epoch look like bugs and are
  part of the format: document them, never fix them.
- **The specification decides, not this code.** It lives in
  [Whitepapers → TimeBasedOneTimePasswords](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords):
  `totp-token-format.md` (final) and `totp-http-authentication.md` (final). C#
  ([TOTP.NET](https://github.com/Vanaheimr/TOTP.NET) / Vanaheimr Hermod), TypeScript (`TOTP.TS`) and Rust
  (`TOTP.RS`) implement the same. What is accepted or rejected here must be so
  there: change the specification and its vectors first, then all
  implementations.
- **Never edit `tests/vectors/*.json`.** They are generated in Whitepapers and
  copied here byte for byte, via
  [TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests),
  which fails when this copy drifts. Its `AGENTS.md` has the commands.
- **Zero runtime dependencies**: Python 3.10+ standard library only under `src/`.
- **Never `str.strip()` or `str.isspace()`** on a secret, an alphabet or a
  login: Python treats U+0085 and U+001C..U+001F as whitespace, C#/Rust treat
  U+0085 as whitespace, and JavaScript treats U+FEFF as whitespace. Use
  `src/open_charging_cloud_totp/whitespace.py`, which has the exact list of
  the specification.
- **Lengths count UTF-16 code units**, as in C#, JavaScript and Rust, not
  Unicode scalar values (`len(s)`) and not UTF-8 bytes.
- **The messages of `TotpError` are part of the vectors** (`expectedError`),
  the same in every implementation.
- **Tokens are compared in constant time**, with all three slots, always (via
  `hmac.compare_digest` combined with bitwise `|`, never short-circuiting `or`).
  And a login that takes bound tokens only is never verified with a raw one,
  while invalid options still raise `TotpError`.
- **No secrets in `repr()`**: not the shared secret, not the exporter material,
  not a token.
- Say **login**, not user: it is a role, not necessarily a person.

## Layout

| Path | What |
| --- | --- |
| `src/open_charging_cloud_totp/generator.py` | options and token generation |
| `src/open_charging_cloud_totp/verification.py` | constant-time verification |
| `src/open_charging_cloud_totp/http_authentication.py` | formats and parses `Authorization: TOTP` |
| `src/open_charging_cloud_totp/tls.py` | exporter material protocol & helper |
| `src/open_charging_cloud_totp/whitespace.py` | whitespace as the specification lists it |
| `src/open_charging_cloud_totp/errors.py` | the errors and their messages |
| `tests/test_vectors.py` | the vendored vectors |
| `tests/test_*.py` | what no vector can say |

## Build and test

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

CI runs the tests on Ubuntu and Windows across Python 3.10 through 3.14, plus
`ruff check`, `mypy --strict`, and `python -m build`.

## Changes

- A new token value belongs into the vectors, not into a test here. Tests here
  are for properties no vector can express.
- Every change a caller can notice goes into `CHANGELOG.md` under
  `[Unreleased]`, breaking ones first. A changed token value is never one.
- Keep the README in step with the API, and the API in step with TOTP.ts and
  TOTP.rs where Python has no better way.
- After a change here, TOTPConformanceTests has to run its harness against it
  and move its pin.
