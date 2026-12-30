# ocmf

[![crates.io](https://img.shields.io/crates/v/ocmf.svg)](https://crates.io/crates/ocmf)
[![docs.rs](https://img.shields.io/docsrs/ocmf)](https://docs.rs/ocmf)
[![license](https://img.shields.io/crates/l/ocmf.svg)](#licence)

**[Documentation](https://hupe1980.github.io/ocmf) · [API reference](https://docs.rs/ocmf) · [Conformance suite](conformance/)**

**Read, verify and sign Open Charge Metering Format (OCMF) records: a Rust
library and a command-line tool.**

OCMF is the signed record a certified meter in an EV charging station emits, so
that a driver can check later that the kilowatt-hours on the invoice are the ones
the meter measured. German calibration law (Mess- und Eichrecht) requires that
check. One record is one line:

```text
OCMF|{…payload JSON…}|{…signature JSON…}
```

> **Independent and unofficial.** Not affiliated with, endorsed by, or certified
> by S.A.F.E. e.V. or the Open Charge Alliance. Conformity assessment is a
> notified body's job.

## Install

```console
$ cargo add ocmf                                   # secp256r1, verify, sign, sessions
$ cargo add ocmf --features full                   # six curves in pure Rust, both transports
$ cargo add ocmf --features full,backend-openssl   # all seven curves
```

The command-line tool, with OpenSSL linked statically:

```console
$ brew install hupe1980/tap/ocmf
```

Or take a binary from any [release](https://github.com/hupe1980/ocmf/releases),
or build it: `cargo install ocmf --features cli` checks six curves in pure Rust,
`--features cli,backend-openssl` all seven.

## Quick start

```rust
use ocmf::{PublicKey, Record, verify};

let record = Record::parse(&text)?;
let key = PublicKey::from_text(&key_text, record.signature().curve())?;

let verified = verify(&record, &key)?;            // `Verified` has no public constructor
for reading in verified.payload().readings() {
    println!("{:?} {:?}", reading.time(), reading.value());  // exact decimals, never f64
}
for d in verified.deviations() {
    println!("{d}");                              // every departure from the specification
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

```console
$ ocmf explain record.ocmf                     # fields and deviations
$ ocmf verify container.xml                    # key taken from the container
$ ocmf session start.ocmf end.ocmf --key @key.pem   # the check-component rules
$ ocmf sign --key @test.hex --begin 0 --end 29.5
$ ocmf to-xml start.ocmf end.ocmf --key @key.hex > transparency.xml
```

The tool exits 0 when every check passed, 1 when one failed, and 2 when something
could not be checked.

## Status

In use, and before 1.0: a minor release may change the API, as the
[changelog](CHANGELOG.md) states.

**Proven**, by tests that run on every change:

- All 256 records of the S.A.F.E. reference corpus parse and print back byte for
  byte, and all 251 that have a verdict from OpenSSL get the same one here.
- Every table value, kind of deviation and algorithm has a case in the
  [conformance suite](conformance/).

**Not proven:**

- No third party has audited this crate, and no notified body has assessed it.
- The fiscal pagination context `F` has only seen generated records, and some
  curves only two real ones.
- Agreement with the Transparenzsoftware comes from its source and its test
  records, not from running both side by side.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Why this crate

- **The signed bytes are never rebuilt.** `Record::signed_bytes()` is a slice of
  the input and `record.to_string() == text`. A `|` inside a tariff text does not
  cut the record short.
- **It reads what meters emit.** Most real records omit a mandatory field. Each
  departure is a typed `Deviation` naming the value and the table it breaks, and a
  `Profile` (`Strict`, `Reference`, `Interop`) decides what is refused.
- **All seven algorithms** of `[OCMF Tab. 22]`: six in pure Rust, secp192k1
  through OpenSSL. "Cannot check" is never reported as "not authentic".
- **Sessions.** Pagination, begin and end, source, clock and error states. A total
  is given only where the records allow exactly one answer.
- **Signing.** RFC 6979, low-`s`, and every record read back under
  `Profile::Strict` and verified before it is returned. `ExternalSigner` connects
  an HSM.
- **Both transports.** OCPP `SignedMeterValueType` and the S.A.F.E. transparency
  XML.
- **Small.** `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, two mandatory
  dependencies, no I/O, clock or randomness. Money is never a float.

## Features

| Feature | Gives you |
|---|---|
| `std`, `verify`, `sign`, `session`, `curve-p256` | the defaults |
| `alloc` | the crate itself; enough for `no_std` |
| `curve-p384`, `curve-k256`, `curve-bp256`, `curve-bp384` | one pure-Rust curve each, verify and sign |
| `curve-p192` | secp192r1, verify only; compiles a pre-release of `p192`, which has no stable one |
| `curves-pure` | all six pure-Rust curves |
| `backend-openssl` | all seven algorithms against the system OpenSSL — needed for secp192k1 |
| `vendored-openssl` | the same, statically linked |
| `ocpp`, `xml` | the two transports |
| `serde` | `Serialize` on reports; quantities as exact text, never JSON numbers |
| `full` | the whole library except the OpenSSL backend |
| `cli` | the `ocmf` command-line tool; never part of a library build |

MSRV 1.88. Details in the [feature guide](https://hupe1980.github.io/ocmf/docs/feature-flags/).

## Compared with the reference verifier

The S.A.F.E. Transparenzsoftware is the verifier drivers are pointed to. Compared
with its source at `def928b`:

| | ocmf | Transparenzsoftware |
|---|---|---|
| Pipe inside `TT` | **read** | split mid-string |
| Bare `r‖s` signature, bare `X‖Y` key | **read** | refused |
| `RV` | **exact decimal** | Java `double` |
| `FV: "1.4"` | **read** | refused |
| Escaped table values (`\u006bWh`) | **read** | unknown unit |
| Deviation reporting | **yes** | no |
| Signing, conformance suite, `no_std` | **yes** | no |

## Sources

Fetched at pinned revisions by `cargo xtask spec-sync`, never redistributed:

- [OCMF specification](https://github.com/SAFE-eV/OCMF-Open-Charge-Metering-Format)
  revision 1.4.1 at `e0a26be` (CC BY-ND 4.0)
- [S.A.F.E. Transparenzsoftware](https://github.com/SAFE-eV/transparenzsoftware)
  at `def928b` (Apache-2.0) — its test records ship in `ocmf/tests/corpus/` with
  their `NOTICE`
- [OCA, *Signed Meter Values in OCPP* v1.0](https://openchargealliance.org/), 2025-02-10

## Licence

Licensed under either of [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT) at
your option.
