# Security policy

## Reporting a vulnerability

Report privately through
[GitHub's private vulnerability reporting](https://github.com/hupe1980/ocmf/security/advisories/new),
not in a public issue. Say which version, what input, and what happens; a record that shows
it helps most. Replace the `ID` field if it belongs to a person.

This project is maintained by one person in their spare time. You can expect an
acknowledgement within a week and an assessment within two. A fix is released with an
advisory that credits you, unless you prefer otherwise. Please keep the report private until
then, or for 90 days if no fix has appeared.

## Supported versions

The latest minor release receives fixes. Before 1.0, older ones do not.

## What ocmf defends against

Records, keys, OCPP messages and transparency files come from other parties. These are
defects of this crate:

| Input | Must hold |
|---|---|
| Any text at all, as a record, a key or a container | No panic, no undefined behaviour (`#![forbid(unsafe_code)]`), no unbounded recursion |
| A record or container larger than the `Limits` | An error naming the bound. Nothing is cut off to fit |
| A record that was changed after signing | `NotVerified`. The bytes checked are the bytes received |
| A curve, key or signature that cannot be checked | An error of its own, never "verified" and never "not authentic" |
| A key on another curve than the record names | An error, never a choice between the two |
| A JSON key written twice, a field that cannot be read | Reported; the reading is not billable and no other value takes its place |
| Records left out of, added to or repeated in a session | A finding |
| Readings whose difference is not one exact quantity | A finding, and no total |
| A container that is cut short, or has an element twice or in the wrong place | An error, never a file with fewer records |
| XML entities | Never expanded beyond the five of XML itself, never fetched |
| Control and bidirectional characters in any field | Escaped in everything the command-line tool prints. The exception is a record or container written to a file or pipe, which is the data itself |

## What it does not

- **It does not know whose key it was given.** A valid signature proves that the holder of
  one key signed these bytes. Binding that key to a charge point happens elsewhere: a
  register, the label on the meter, a contract.
- **It does not decide what may be billed.** That is law and tariffs.
- **It does not see a record nobody handed over** at the start or the end of a session. It
  sees gaps between the records it has.
- **It does not protect a private key.** The software signers hold it in ordinary memory. A
  meter should sign in a secure element, through `ExternalSigner`.
- **Reports are as confidential as records.** The `ID` field can identify a person.

## Dependencies

The library has two mandatory dependencies, `rust_decimal` and `thiserror`; the curve crates
are RustCrypto's, one feature each. Advisories are checked in CI over every lock file of the
repository with every feature on, and weekly between changes. Each release binary comes with a
CycloneDX bill of materials.
