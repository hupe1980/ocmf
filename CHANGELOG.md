# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] — 2026-12-30

**If you use session totals or `billable_readings`, upgrade**: 0.2.0 could give a number
where the record gives none.

### Security

- A field that was there and could not be read was filled in from the reading before it,
  so a reading with an unreadable meter state or error flag could count as billable. It
  now stays empty, `Reading::doubtful()` names it, and the reading is not billable. The
  same goes for a JSON key written twice.
- Session totals could pair readings that do not belong together, subtract Wh from kWh,
  round, or panic on extreme values. A total now needs exactly one begin and one end of
  the register in one unit, and is exact. Everything else is a finding.
- The container reader accepted a file that was cut short, dropped character references
  from a record and took the last of two repeated elements. All of these are errors now, and
  the writer escapes what a reader would otherwise change.
- A failure inside OpenSSL was reported as `NotVerified`, which means "not authentic". It
  is `VerifyError::Backend` now.
- The command-line tool printed control characters from a record to the terminal, and
  could exit 0 when a record had not been checked.
- `serde_json` 1.0.157 (RUSTSEC-2026-0649, -0650, -0659) in both lock files and as the
  lower bound. Only the command-line tool and the tests use it.

### Added

- Feature `cli`: the command-line tool is part of this crate.
  `cargo install ocmf --features cli`.
- `Reading::doubtful()`, `Explicit::is_empty()`.
- Session findings `RegisterBeginWithoutEnd`, `UnitChanged`, `DifferenceUnrepresentable`,
  `MeterStateMissing`, `TimeMissing`, `RegisterMissing`, `FieldDoubtful`, `RepeatedKey`.
- `PublicKey::from_text` reads PEM.
- `SignedMeterValue` reads a `signedMeterData` that holds the record as plain text, as
  some stations send it; `is_encoded()` tells the two apart. `signing_method_conflict()`
  reports an envelope that names another algorithm than the record.
- `ocmf session --key` checks the signatures as well as the sequence.
- `explain`, `verify`, `session` and `to-xml` take any number of files.
- `SECURITY.md`, and a CycloneDX bill of materials for each release binary.

### Changed

- **Breaking:** `ocmf-cli` is no longer published. Install `ocmf` with the `cli` feature.
- **Breaking:** the tool exits 2, not 1, when something could not be checked. `verify
  --json` and `explain --json` have one entry per record, with `label`, `verified`,
  `error` and `summary`. `session --json` has `signatures` and `records`.
- **Breaking:** `to-xml` and `to-ocpp` keep the key a record came with, and `to-ocpp`
  refuses more than one record.
- **Breaking:** `Finding::MultipleBegins`, `MultipleEnds` and `TimeWentBackwards` name the
  register.
- **Breaking:** `DeviationKind::DuplicateKey` is a breach of the specification;
  `Profile::Strict` refuses it.
- **Breaking:** more readings than `Limits::readings` is a `ParseError`. The list is no
  longer cut off.
- **Breaking:** `RecordBuilder` counts begin and end markers per register, and counts a
  marker a reading would inherit. It refuses `RU` without `RI`.
- **Breaking:** `KeyError`, `VerifyError` and `XmlError` have new variants.
- `encoding::base64_decode` refuses data after the padding.
- A number with an exponent (`1.5e3`) is read exactly.
- The conformance suite has 168 cases.

### Removed

- **Breaking:** `DeviationKind::ReadingsTruncated`.
- **Breaking:** `parse_decoded` and `from_parts` of the table types. `parse` remains.

## [0.2.0] — 2026-11-20

### Security

- The curve stack moved to the RustCrypto 0.14 line in one tree (`ecdsa` 0.17,
  `elliptic-curve` 0.14, `sha2` 0.11). The 0.13 line pulled `crypto-bigint` 0.5,
  flagged as RUSTSEC-2026-0387, into every consumer's build.

### Added

- brainpoolP256r1 and brainpoolP384r1 in pure Rust: features `curve-bp256` and
  `curve-bp384`, with `BrainpoolP256r1Signer` and `BrainpoolP384r1Signer`. A build
  without OpenSSL now checks six of the seven `[OCMF Tab. 22]` algorithms.
- `ocmf sign --curve brainpool-p256r1 | brainpool-p384r1`.
- `brew install hupe1980/tap/ocmf`.

### Changed

- **Breaking:** `curves-pure` enables six curves instead of four.
- **Breaking:** an `EVCCID` `ID` is well-formed when it is even-length hex of at most
  12 characters (≤ 6 bytes, ISO 15118-2), following the specification at `e0a26be`;
  it was "at most 6 characters". The conformance suite has 163 cases.
- `curve-p192` depends on `p192` 0.14.0-rc.15, the only pre-release in the graph;
  no other feature pulls it in.
- The OpenSSL backend is needed only for secp192k1.
- Releases publish to crates.io by Trusted Publishing.

## [0.1.0] — 2026-09-02

First release.

[Unreleased]: https://github.com/hupe1980/ocmf/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/hupe1980/ocmf/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hupe1980/ocmf/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/hupe1980/ocmf/releases/tag/v0.1.0
