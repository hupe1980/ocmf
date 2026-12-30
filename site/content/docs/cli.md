+++
title = "CLI reference"
description = "The ocmf command: explain, verify, session, sign, to-xml, to-ocpp, from-ocpp, conformance and curves."
weight = 9

[extra]
seo_title = "ocmf command-line reference"
+++

## Install

```console
$ brew install hupe1980/tap/ocmf     # macOS or Linux; `brew info ocmf` shows where the conformance suite is
$ cargo install ocmf --features cli  # six curves; add `,backend-openssl` for all seven
```

Or download a self-contained binary from the
[releases](https://github.com/hupe1980/ocmf/releases). OpenSSL is linked
statically, so all seven `[Tab. 22]` algorithms work with nothing else
installed, and the conformance suite ships in the archive.

## Input

Every command that takes records accepts files of records, S.A.F.E.
transparency XML containers, or `-` for standard input. In a file, a record
starts at each line that begins with `OCMF|` and runs to the next one, so its
JSON may be spread over lines. Blank lines and `#` lines are skipped; anything
else is reported as unreadable.

Each record is named by where it starts: `fleet.ocmf:12`, or `file.xml[3]` for
the fourth value of a container.

## Exit status

| Status | Means |
|---|---|
| 0 | every check that was asked for ran and passed |
| 1 | a check failed: a signature that is not authentic, a session finding, a deviation the profile refuses |
| 2 | something could not be checked: an unreadable record, no key, an unsupported curve, a wrong argument |

Every record is processed whatever happened to the one before. When both occur,
the status is 1, because a proven failure is the stronger statement.

## Output

Fields of a record are text somebody else wrote. Control characters,
right-to-left overrides and other invisible characters are printed as `\u{…}`, so
a record cannot move the cursor or turn the digits of a reading around.

## `explain`

Prints a record's fields and every departure it makes from the specification,
with the table each one is measured against.

```console
$ ocmf explain record.ocmf
$ ocmf explain fleet.ocmf --profile reference   # would the official tool accept these?
$ ocmf explain record.ocmf --json               # the machine-readable report
```

`--profile` is `interop` (default), `reference` or `strict`. A record the profile
refuses is reported, and the exit status is 1.

With `--json` every record of the input has one entry:

```json
[
  { "label": "record.ocmf:1", "verified": null, "summary": { "record": "OCMF|…", … } },
  { "label": "record.ocmf:2", "verified": null, "error": "truncated record: …" }
]
```

`summary` carries the record verbatim plus everything derived from it, with
**every quantity as exact text**, never a JSON number. `verified` is `null` here
because `explain` does not check signatures.

## `verify`

```console
$ ocmf verify record.ocmf --key 3059301306072A8648CE3D02…
$ ocmf verify record.ocmf --key @key.hex
$ ocmf verify container.xml                # the key travels with the record
$ ocmf verify record.ocmf --key @key.hex --json
```

`--key` accepts hex, Base64, PEM, an `oca:` composite, or `@path` to read from a
file. `--profile` works as for `explain`.

| Output | `verified` | Means |
|---|---|---|
| `VERIFIED` | `true` | the key signed these bytes |
| `NOT VERIFIED` | `false` | it did not |
| `REFUSED` | `null` | the profile refuses the record, so its signature was not looked at |
| `NOT CHECKED` | `null` | nobody knows; `error` says why |

`--json` emits one entry per record, as for `explain`. The summary of a verified
record also carries **the key that gave the verdict** and the three deviations
only a signature check can find — `RawSignatureNotDer`, `NonCanonicalDer` and
`HighSSignature`.

A container value in another format (SML, ISA_EDL) is **skipped by name**
rather than reported as a record with no header.

## `session`

Runs the check-component rules over a transaction's records, in the order given,
and checks their signatures when there is a key: `--key`, or the keys a container
carries.

```console
$ ocmf session start.ocmf end.ocmf --key @key.pem
$ ocmf session transaction.ocmf --profile reference
$ ocmf session start.ocmf end.ocmf --json     # every quantity as exact text
```

Prints which rule set applies (transaction or fiscal), the per-register totals,
the weakest clock in the sequence, and every finding. Without a key it says
`signatures: not checked`, and a clean result is a statement about the sequence
alone. A sequence in which a record cannot be read is not judged. See
[Sessions](@/docs/sessions.md).

## `sign`

Builds and signs a record, for testing a pipeline end to end.

```console
$ ocmf sign --key @test.hex --begin 0.000 --end 29.500
$ ocmf sign --key @test.hex --curve secp384r1 --pagination 7
```

| Flag | Default |
|---|---|
| `--key` | required: the private scalar, hex or `@path` |
| `--curve` | `secp256r1`; also `secp384r1`, `secp256k1`, `brainpool-p256r1`, `brainpool-p384r1` |
| `--pagination` | `1` (`PG` = `T1`) |
| `--meter-serial` | `1TEST00000001` |
| `--obis` | `01-00:B1.08.00*FF` |
| `--begin` / `--end` | `0.000` / `1.000`, exact decimals in kWh |

The record goes to standard output and the public key to standard error. The
192-bit curves are verify-only, so `sign` does not offer them.

> [!WARNING]
> This takes a private scalar on the command line. Use it with test keys only.

## `to-xml`, `to-ocpp`, `from-ocpp`

```console
$ ocmf to-xml record.ocmf --key @key.hex > transparency.xml
$ ocmf to-ocpp record.ocmf --key @key.hex > smv.json
$ ocmf from-ocpp smv.json
```

`to-xml` takes any number of records. `to-ocpp` takes exactly one, because an
OCPP value carries one. In both, a record keeps the key it came with unless
`--key` names another, and nothing is written when a record cannot be read.

`from-ocpp` prints the record and checks it with the key that travelled with it;
without one the exit status is 2. It also reads a `signedMeterData` that holds
the record as plain text, and warns about that and about a `signingMethod` that
is not what the record says.

## `conformance`

Runs a conformance suite against this build.

```console
$ ocmf conformance conformance/suite.json
168 case(s): 168 passed, 0 failed, 0 skipped
$ ocmf conformance conformance/suite.json --verbose   # every case, not only failures
```

It checks all five stated expectations plus the deviation set. A case this build
cannot answer (an unsupported curve) is reported as *skipped*, not failed. See
[Conformance](@/docs/conformance.md).

## `curves`

Lists the signature algorithms this build can check.

```console
$ ocmf curves
Signature algorithms [OCMF Tab. 22] this build can check:

  yes  ECDSA-secp192k1-SHA256       secp192k1
  yes  ECDSA-secp256k1-SHA256       secp256k1
  yes  ECDSA-secp192r1-SHA256       secp192r1
  yes  ECDSA-secp256r1-SHA256       secp256r1
  yes  ECDSA-brainpool256r1-SHA256  brainpoolP256r1
  yes  ECDSA-secp384r1-SHA256       secp384r1
  yes  ECDSA-brainpool384r1-SHA256  brainpoolP384r1
```
