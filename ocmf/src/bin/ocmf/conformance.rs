//! `conformance`: the command another implementation would port.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context as _, Result};
use ocmf::{PublicKey, Record, VerifyError, verify};
use serde_json::Value;

use crate::Status;
use crate::term::line;

/// Runs every case of a suite.
pub fn run(path: &Path, verbose: bool) -> Result<Status> {
    let doc: Value =
        serde_json::from_str(&crate::input::read(path)?).context("reading the suite")?;
    let cases = doc
        .get("cases")
        .and_then(Value::as_array)
        .context("the suite has no `cases` array")?;

    let (mut passed, mut failed, mut skipped) = (0usize, 0usize, 0usize);
    for case in cases {
        let id = case
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("(unnamed)");
        let outcome = check(case).with_context(|| format!("case `{id}`"))?;
        if !outcome.problems.is_empty() {
            failed += 1;
            line!("FAIL {id}");
            for p in outcome.problems {
                line!("       {p}");
            }
        } else if let Some(algorithm) = outcome.unavailable {
            skipped += 1;
            if verbose {
                line!("SKIP {id} — {algorithm} is unavailable in this build");
            }
        } else {
            passed += 1;
            if verbose {
                line!("PASS {id}");
            }
        }
    }
    line!("");
    line!(
        "{} case(s): {passed} passed, {failed} failed, {skipped} skipped",
        cases.len()
    );
    Ok(if failed > 0 {
        Status::Failed
    } else {
        Status::Passed
    })
}

#[derive(Default)]
struct Outcome {
    problems: Vec<String>,
    unavailable: Option<&'static str>,
}

fn check(case: &Value) -> Result<Outcome> {
    let text = |k: &str| case.get(k).and_then(Value::as_str);
    let record_text = text("record").context("no `record`")?;
    let expect = case.get("expect").context("no `expect`")?;
    let flag = |k: &str| expect.get(k).and_then(Value::as_bool);

    let mut out = Outcome::default();
    let parsed = Record::parse(record_text);
    let want = flag("parses").unwrap_or(true);
    if parsed.is_ok() != want {
        out.problems.push(match &parsed {
            Ok(_) => "parses: expected false, got true".to_string(),
            Err(e) => format!("parses: expected true, got: {e}"),
        });
    }
    let Ok(record) = &parsed else { return Ok(out) };

    if flag("round_trips") == Some(true) && record.to_string() != record_text {
        out.problems
            .push("the round trip is not the identity".to_string());
    }
    let readings = record.payload().readings();
    let billable = readings.iter().filter(|r| r.is_billable()).count();
    for (key, got) in [
        ("readings", readings.len()),
        ("billable_readings", billable),
    ] {
        if let Some(want) = expect.get(key).and_then(Value::as_u64)
            && usize::try_from(want) != Ok(got)
        {
            out.problems
                .push(format!("{key}: expected {want}, got {got}"));
        }
    }

    let names = |deviations: &[ocmf::Deviation]| -> BTreeSet<String> {
        deviations
            .iter()
            .map(|d| d.kind.name().to_string())
            .collect()
    };
    let mut observed = names(record.deviations());
    if let Some(want) = flag("verifies") {
        let key = text("key").context("`verifies` without a `key`")?;
        match PublicKey::from_text(key, record.signature().curve()) {
            Ok(key) => match verify::verify(record, &key) {
                Err(VerifyError::Unsupported { algorithm, .. }) => {
                    out.unavailable = Some(algorithm);
                }
                Ok(v) => {
                    // Three deviations are only discoverable while checking a
                    // signature.
                    observed = names(v.deviations());
                    if !want {
                        out.problems
                            .push("verifies: expected false, got true".to_string());
                    }
                }
                Err(e) if want => out
                    .problems
                    .push(format!("verifies: expected true, got: {e}")),
                Err(_) => {}
            },
            Err(e) => out
                .problems
                .push(format!("the case's key does not read: {e}")),
        }
    }

    if let Some(want) = expect.get("deviations").and_then(Value::as_array) {
        let want: BTreeSet<String> = want
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect();
        // Equality where the case was fully checked, a subset where the
        // signature was not — the rule the suite's schema states.
        let ok = if out.unavailable.is_some() {
            observed.is_subset(&want)
        } else {
            observed == want
        };
        if !ok {
            let missing: Vec<_> = want.difference(&observed).collect();
            let extra: Vec<_> = observed.difference(&want).collect();
            out.problems.push(format!(
                "deviations: missing {missing:?}, unexpected {extra:?}"
            ));
        }
    }
    Ok(out)
}
