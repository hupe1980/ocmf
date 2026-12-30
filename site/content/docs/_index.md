+++
title = "Documentation"
description = "Guides and reference for the ocmf crate and command-line tool: read, verify, sign and transport OCMF records."
sort_by = "weight"
template = "section.html"
page_template = "page.html"
weight = 1
+++

OCMF — the **Open Charge Metering Format** — is the container a certified meter
in an EV charging station puts a reading into and signs, so that a driver can
check months later that the kilowatt-hours on the invoice are the kilowatt-hours
the meter measured. One record is one line of text:

```text
OCMF|{…payload JSON…}|{…signature JSON…}
```

`ocmf` is an independent Rust implementation of that format. It reads records
deployed meters actually emit, says exactly how they depart from the
specification, verifies them against every algorithm the specification defines,
and builds and signs new ones the same way.

## Status

In use, and before 1.0: a minor release may change the API. No third party has
audited the crate and no notified body has assessed it. The
[README](https://github.com/hupe1980/ocmf#status) lists what the tests prove and
what they do not; [SECURITY.md](https://github.com/hupe1980/ocmf/blob/main/SECURITY.md)
says what counts as a vulnerability and how to report one.

## Where to start

If you are new here, read [Getting started](@/docs/getting-started.md) and then
[The signed-bytes rule](@/docs/the-signed-bytes-rule.md) — the second one
explains a constraint that every other page assumes.
