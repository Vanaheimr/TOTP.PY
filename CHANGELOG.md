# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
While the version number is below 1.0.0, breaking changes are released in minor
versions and are always listed first below.

**Token values are never a change.** The token format is frozen at v1.0 and is
verified against the vendored conformance vectors on every run.


## [Unreleased]

- Support options= and shared_secret= in generate_totps and verify_totp. Reject ambiguous combinations. Integral JSON validityTime values such as 30.0 are accepted and serialized as 30.

### Added

- The port of [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS) and
  [TOTP.rs](https://github.com/Vanaheimr/TOTP.RS) to Python (pure
  standard library, Python 3.10+): token generation with HMAC-SHA256/384/512
  and HMAC-SHA3-256/384/512, TLS v1.3 channel binding, strict RFC 9110
  `Authorization: TOTP` (section 5), and the standalone `TOTP` request header
  (`format_totp_header` / `parse_totp_header`, section 6).
- `TotpConfig` (Appendix B JSON serialization including legacy `totpLength`)
  and `process_url_template()` / `generate_url()` for OCPP dynamic QR URLs.
- `verify_totp()` and `verify_totp_at()`: whether a token is the one of the
  previous, the current or the next time slot, compared in constant time across
  all three slots. With `TotpOptions(tls_channel_binding=True)` a login takes
  bound tokens only.
- `tls_exporter_material_of()` and the structural `TlsExporter` protocol
  (natively matching pyOpenSSL's `OpenSSL.SSL.Connection`).
