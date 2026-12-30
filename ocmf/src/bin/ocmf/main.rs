//! `ocmf` — read, check, explain and convert Open Charge Metering Format
//! records.
//!
//! The command this tool exists for is `explain`: it prints every departure a
//! record makes from the specification, with the table each one is measured
//! against. That is the check a meter manufacturer wants before a notified body
//! runs it.
//!
//! The exit status is part of the answer — see [`Status`].

mod conformance;
mod input;
mod report;
mod term;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context as _, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use ocmf::ocpp::{ENCODING_METHOD, MeterValueContext, SignedMeterValue};
use ocmf::{
    Curve, Profile, PublicKey, Record, RecordSummary, SessionReport, VerifyError, session, verify,
    xml,
};

use input::{Item, Unread, key_argument, load};
use term::{line, note};

/// What a command found out, in the order in which one answer outranks another:
/// a proven failure is the stronger statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// Every check that was asked for ran and passed. Exit 0.
    Passed,
    /// Something could not be checked. Exit 2.
    Unchecked,
    /// A check ran and failed. Exit 1.
    Failed,
}

#[derive(Parser)]
#[command(
    name = "ocmf",
    version,
    about = "Open Charge Metering Format: parse, explain, verify and convert signed meter records",
    after_help = "Exit status: 0 every check passed, 1 a check failed, 2 something could not be checked."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print a record's fields and every departure it makes from the
    /// specification.
    Explain {
        /// Files of records or transparency XML containers. `-` reads stdin.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// How strictly to read them.
        #[arg(long, value_enum, default_value_t = ProfileArg::Interop)]
        profile: ProfileArg,
        /// Emit the machine-readable report instead of the human one.
        #[arg(long)]
        json: bool,
    },
    /// Check signatures.
    Verify {
        /// Files of records, or transparency XML containers with their own
        /// keys. `-` reads stdin.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// The public key: hex, Base64, PEM, an `oca:` composite, or `@path`.
        #[arg(long)]
        key: Option<String>,
        /// How strictly to read the records before checking them.
        #[arg(long, value_enum, default_value_t = ProfileArg::Interop)]
        profile: ProfileArg,
        /// Emit the machine-readable report instead of the human one.
        #[arg(long)]
        json: bool,
    },
    /// Judge a transaction's records as a sequence, and their signatures when
    /// there is a key.
    Session {
        /// The records, in the order the station produced them.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// The public key. Without it, the keys the records came with are used.
        #[arg(long)]
        key: Option<String>,
        /// How strictly to read them.
        #[arg(long, value_enum, default_value_t = ProfileArg::Interop)]
        profile: ProfileArg,
        /// Emit the machine-readable report instead of the human one.
        #[arg(long)]
        json: bool,
    },
    /// Write records into a S.A.F.E. transparency XML container.
    ToXml {
        /// The records.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// The public key to embed. Without it, each record keeps the key it
        /// came with.
        #[arg(long)]
        key: Option<String>,
    },
    /// Package a record as an OCPP `SignedMeterValueType`.
    ToOcpp {
        /// Exactly one record.
        input: PathBuf,
        /// The public key to include. Without it, the key the record came with.
        #[arg(long)]
        key: Option<String>,
    },
    /// Read an OCPP `SignedMeterValueType` back into a record, and check it
    /// with the key that travelled with it.
    FromOcpp {
        /// A JSON object with `signedMeterData` and, usually, `publicKey`.
        input: PathBuf,
    },
    /// Build and sign a record, for testing a pipeline end to end.
    Sign {
        /// The private scalar, hex, or `@path`. **A test key, not a meter's.**
        #[arg(long)]
        key: String,
        /// The curve to sign on. The 192-bit curves are verify-only: they are
        /// not curves to build new hardware on.
        #[arg(long, value_enum, default_value_t = SignCurve::Secp256r1)]
        curve: SignCurve,
        /// `PG` counter value.
        #[arg(long, default_value_t = 1)]
        pagination: u64,
        /// `MS`, the meter serial.
        #[arg(long, default_value = "1TEST00000001")]
        meter_serial: String,
        /// `RI`, the register.
        #[arg(long, default_value = "01-00:B1.08.00*FF")]
        obis: String,
        /// The begin reading, exact decimal.
        #[arg(long, default_value = "0.000")]
        begin: String,
        /// The end reading, exact decimal.
        #[arg(long, default_value = "1.000")]
        end: String,
    },
    /// Run a conformance suite against this implementation.
    Conformance {
        /// `conformance/suite.json`, or another implementation's copy of it.
        suite: PathBuf,
        /// Print every case, not only the failures.
        #[arg(long)]
        verbose: bool,
    },
    /// List the signature algorithms this build can check.
    Curves,
}

/// The curves this build can *sign* on.
#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum SignCurve {
    /// secp256r1 — the OCMF default `[OCMF Tab. 22]`.
    Secp256r1,
    /// secp384r1, hashing with SHA-256 as the table requires.
    Secp384r1,
    /// secp256k1.
    Secp256k1,
    /// brainpoolP256r1.
    BrainpoolP256r1,
    /// brainpoolP384r1, hashing with SHA-256 as the table requires.
    BrainpoolP384r1,
}

#[derive(Copy, Clone, PartialEq, Eq, ValueEnum)]
enum ProfileArg {
    /// The specification as written; any deviation is an error.
    Strict,
    /// Bug-for-bug with the S.A.F.E. Transparenzsoftware.
    Reference,
    /// What meters actually emit; deviations are reported, not fatal.
    Interop,
}

impl From<ProfileArg> for Profile {
    fn from(p: ProfileArg) -> Self {
        match p {
            ProfileArg::Strict => Self::Strict,
            ProfileArg::Reference => Self::Reference,
            ProfileArg::Interop => Self::Interop,
        }
    }
}

fn main() -> ExitCode {
    let status = run(Cli::parse().command).unwrap_or_else(|e| {
        note!("error: {e:#}");
        Status::Unchecked
    });
    ExitCode::from(match status {
        Status::Passed => 0,
        Status::Failed => 1,
        Status::Unchecked => 2,
    })
}

fn run(command: Command) -> Result<Status> {
    match command {
        Command::Explain {
            inputs,
            profile,
            json,
        } => explain(&load(&inputs), profile.into(), json),
        Command::Verify {
            inputs,
            key,
            profile,
            json,
        } => {
            let key = key.as_deref().map(key_argument).transpose()?;
            verify_all(&load(&inputs), key.as_deref(), profile.into(), json)
        }
        Command::Session {
            inputs,
            key,
            profile,
            json,
        } => {
            let key = key.as_deref().map(key_argument).transpose()?;
            judge_session(&load(&inputs), key.as_deref(), profile.into(), json)
        }
        Command::ToXml { inputs, key } => {
            let key = key.as_deref().map(key_argument).transpose()?;
            to_xml(&load(&inputs), key.as_deref())
        }
        Command::ToOcpp { input, key } => {
            let key = key.as_deref().map(key_argument).transpose()?;
            to_ocpp(&load(&[input]), key.as_deref())
        }
        Command::FromOcpp { input } => from_ocpp(&input),
        Command::Sign {
            key,
            curve,
            pagination,
            meter_serial,
            obis,
            begin,
            end,
        } => sign(&key, curve, pagination, &meter_serial, &obis, &begin, &end),
        Command::Conformance { suite, verbose } => conformance::run(&suite, verbose),
        Command::Curves => {
            curves();
            Ok(Status::Passed)
        }
    }
}

/// One record in a `--json` list. Every record of the input has an entry.
#[derive(serde::Serialize)]
struct Entry {
    /// `file:line`, or `file[index]` in a container.
    label: String,
    /// Whether the signature is authentic; `null` when nobody asked, or it could
    /// not be checked.
    verified: Option<bool>,
    /// Why not, in the error's own words.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// The record and everything derived from it, when it could be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<RecordSummary>,
}

fn unread_status(e: &Unread) -> Status {
    match e {
        Unread::Refused(_) => Status::Failed,
        Unread::Unreadable(_) => Status::Unchecked,
    }
}

fn explain(items: &[Item], profile: Profile, json: bool) -> Result<Status> {
    let mut status = Status::Passed;
    let mut entries = Vec::new();
    for item in items {
        let record = item.record(profile);
        if let Err(e) = &record {
            status = status.max(unread_status(e));
        }
        if json {
            entries.push(Entry {
                label: item.label.clone(),
                verified: None,
                error: record.as_ref().err().map(|e| e.reason().to_string()),
                summary: record.ok().map(|r| r.summary()),
            });
            continue;
        }
        match record {
            Ok(record) => report::print(&item.label, &record),
            Err(e) => line!(
                "{}: NOT READ under the {} profile — {}",
                item.label,
                profile_name(profile),
                e.reason()
            ),
        }
    }
    if json {
        term::json(&entries)?;
    }
    Ok(status)
}

fn profile_name(profile: Profile) -> String {
    format!("{profile:?}").to_lowercase()
}

/// One record and what checking its signature said.
struct Checked<'i> {
    label: &'i str,
    record: Option<Record<'i>>,
    outcome: Outcome,
}

enum Outcome {
    Verified(Box<RecordSummary>),
    /// The signature is not authentic — the only outcome that says so.
    Rejected(String),
    /// The profile refuses the record.
    Refused(String),
    NotChecked(String),
}

impl Outcome {
    fn status(&self) -> Status {
        match self {
            Self::Verified(_) => Status::Passed,
            Self::Rejected(_) | Self::Refused(_) => Status::Failed,
            Self::NotChecked(_) => Status::Unchecked,
        }
    }

    fn verified(&self) -> Option<bool> {
        match self {
            Self::Verified(_) => Some(true),
            Self::Rejected(_) => Some(false),
            Self::Refused(_) | Self::NotChecked(_) => None,
        }
    }

    fn reason(&self) -> Option<&str> {
        match self {
            Self::Verified(_) => None,
            Self::Rejected(s) | Self::Refused(s) | Self::NotChecked(s) => Some(s),
        }
    }
}

const NO_KEY: &str = "no public key: pass --key, or use a container that carries one";

fn check<'i>(item: &'i Item, key: Option<&str>, profile: Profile) -> Checked<'i> {
    let (record, outcome) = match item.record(profile) {
        Err(Unread::Refused(e)) => (None, Outcome::Refused(e)),
        Err(Unread::Unreadable(e)) => (None, Outcome::NotChecked(e)),
        Ok(record) => {
            let outcome = match item.key(key, &record) {
                Err(e) => Outcome::NotChecked(e.to_string()),
                Ok(None) => Outcome::NotChecked(NO_KEY.to_string()),
                Ok(Some(key)) => match verify::verify(&record, &key) {
                    Ok(v) => Outcome::Verified(Box::new(v.summary())),
                    Err(e @ VerifyError::NotVerified) => Outcome::Rejected(e.to_string()),
                    Err(e) => Outcome::NotChecked(e.to_string()),
                },
            };
            (Some(record), outcome)
        }
    };
    Checked {
        label: &item.label,
        record,
        outcome,
    }
}

fn verify_all(items: &[Item], key: Option<&str>, profile: Profile, json: bool) -> Result<Status> {
    let mut status = Status::Passed;
    let mut entries = Vec::new();
    for item in items {
        let Checked {
            label,
            record,
            outcome,
        } = check(item, key, profile);
        status = status.max(outcome.status());
        if json {
            entries.push(Entry {
                label: label.to_string(),
                verified: outcome.verified(),
                error: outcome.reason().map(ToString::to_string),
                summary: match outcome {
                    Outcome::Verified(summary) => Some(*summary),
                    _ => record.map(|r| r.summary()),
                },
            });
            continue;
        }
        match outcome {
            Outcome::Verified(summary) => {
                line!(
                    "{label}: VERIFIED  {}  {} deviation(s)",
                    record
                        .and_then(|r| r.signature().algorithm())
                        .map_or("", ocmf::SignatureAlgorithm::as_str),
                    summary.deviations.len()
                );
                for d in &summary.deviations {
                    line!("    - {}", d.message);
                }
            }
            Outcome::Rejected(e) => line!("{label}: NOT VERIFIED — {e}"),
            Outcome::Refused(e) => line!("{label}: REFUSED — {e}"),
            Outcome::NotChecked(e) => line!("{label}: NOT CHECKED — {e}"),
        }
    }
    if json {
        term::json(&entries)?;
    }
    Ok(status)
}

/// The `--json` report of `session`.
#[derive(serde::Serialize)]
struct SessionJson {
    /// `verified`, `not_verified` or `not_checked`.
    signatures: &'static str,
    records: Vec<Entry>,
    /// Absent when a record could not be read: a sequence with a hole in it
    /// has no report.
    #[serde(flatten)]
    report: Option<SessionReport>,
}

fn judge_session(
    items: &[Item],
    key: Option<&str>,
    profile: Profile,
    json: bool,
) -> Result<Status> {
    let checked: Vec<Checked<'_>> = items.iter().map(|i| check(i, key, profile)).collect();
    let has_keys = key.is_some() || items.iter().any(Item::has_key);
    let mut status = Status::Passed;
    for c in &checked {
        // Nobody asked about signatures where there is no key at all.
        if has_keys || c.record.is_none() {
            status = status.max(c.outcome.status());
        }
    }
    let signatures = if checked.iter().any(|c| c.outcome.verified() == Some(false)) {
        "not_verified"
    } else if checked.iter().all(|c| c.outcome.verified() == Some(true)) {
        "verified"
    } else {
        "not_checked"
    };
    let records: Option<Vec<&Record<'_>>> = checked.iter().map(|c| c.record.as_ref()).collect();
    let report = records.map(|r| session::validate_refs(&r));
    if report.as_ref().is_some_and(|r| !r.is_clean()) {
        status = Status::Failed;
    }

    if json {
        term::json(&SessionJson {
            signatures,
            records: checked
                .iter()
                .map(|c| Entry {
                    label: c.label.to_string(),
                    verified: c.outcome.verified(),
                    error: c.outcome.reason().map(ToString::to_string),
                    summary: None,
                })
                .collect(),
            report,
        })?;
        return Ok(status);
    }

    line!("{} record(s)", items.len());
    if has_keys || report.is_none() {
        line!("signatures: {}", signatures.replace('_', " "));
        for c in &checked {
            if let Some(reason) = c.outcome.reason() {
                line!("  - {}: {reason}", c.label);
            }
        }
    } else {
        line!("signatures: not checked — {NO_KEY}");
    }
    match report {
        Some(report) => print_session(&report),
        None => line!("the sequence was not judged: not every record could be read"),
    }
    Ok(status)
}

fn print_session(report: &SessionReport) {
    line!(
        "judged as {}",
        match report.kind() {
            ocmf::SequenceKind::Transaction => "a transaction",
            // `[OCMF Tab. 2]`: fiscal readings are independent of transactions,
            // so the marker rules do not apply to them.
            _ => "fiscal readings (no transaction markers expected)",
        }
    );
    for t in report.totals() {
        line!(
            "  {:<20} {} → {}  Δ {} {}",
            t.obis,
            t.begin,
            t.end,
            t.delta,
            t.unit
        );
    }
    if let Some(c) = report.clock() {
        line!(
            "  clock            {} (the weakest in the sequence){}",
            c.letter(),
            if c.duration_is_billable() {
                ""
            } else {
                " — not fit for a duration"
            }
        );
    }
    line!("");
    if report.is_clean() {
        line!("Every check-component rule holds.");
        line!("(That is not a statement about billing: the key still has to be bound to");
        line!(" this charge point out of band.)");
    } else {
        line!("{} finding(s):", report.findings().len());
        for f in report.findings() {
            line!("  - {f}");
        }
    }
}

/// Reads every item, or stops: a conversion that leaves a record out is worse
/// than none.
fn read_all(items: &[Item]) -> Result<Vec<Record<'_>>> {
    items
        .iter()
        .map(|i| {
            i.record(Profile::Interop)
                .map_err(|e| anyhow!("{}: {}", i.label, e.reason()))
        })
        .collect()
}

fn to_xml(items: &[Item], key: Option<&str>) -> Result<Status> {
    let records = read_all(items)?;
    let keys: Vec<Option<PublicKey>> = items
        .iter()
        .zip(&records)
        .map(|(i, r)| i.key(key, r).with_context(|| i.label.clone()))
        .collect::<Result<_>>()?;
    let values = xml::Values::from_records(records.iter().zip(keys.iter().map(Option::as_ref)));
    term::data(&values.to_xml()?);
    Ok(Status::Passed)
}

fn to_ocpp(items: &[Item], key: Option<&str>) -> Result<Status> {
    let [item] = items else {
        bail!(
            "an OCPP value carries exactly one record, and the input holds {}",
            items.len()
        );
    };
    let records = read_all(items)?;
    let record = &records[0];
    let key = item.key(key, record)?;
    term::json(&SignedMeterValue::from_record(record, key.as_ref()))?;
    note!(
        "context: {}",
        MeterValueContext::for_record(record).as_str()
    );
    Ok(Status::Passed)
}

fn from_ocpp(path: &Path) -> Result<Status> {
    let smv: SignedMeterValue = serde_json::from_str(&input::read(path)?)
        .context("reading the SignedMeterValueType JSON")?;
    if !smv.encoding_method.is_empty() && smv.encoding_method != ENCODING_METHOD {
        note!(
            "warning: encodingMethod is `{}`, not `OCMF` — reading it as OCMF anyway",
            smv.encoding_method
        );
    }
    if !smv.is_encoded() {
        note!("warning: signedMeterData is the record's plain text, not Base64 of it");
    }
    let text = smv.record_text()?;
    let record = Record::parse(&text)?;
    if let Some(named) = smv.signing_method_conflict(&record) {
        note!("warning: signingMethod is `{named}`, which is not what the record says");
    }
    term::data(&format!("{}\n", text.trim()));

    let Some(key) = smv
        .key(record.signature().curve())
        .context("the publicKey field")?
    else {
        note!(
            "NOT CHECKED — no publicKey in the message; fetch it from \
             `MeterPublicKey[ConnectorID]` or your own registry"
        );
        return Ok(Status::Unchecked);
    };
    Ok(match verify::verify(&record, &key) {
        Ok(v) => {
            note!(
                "VERIFIED with the key that travelled with it ({})",
                v.algorithm()
            );
            Status::Passed
        }
        Err(e @ VerifyError::NotVerified) => {
            note!("NOT VERIFIED — {e}");
            Status::Failed
        }
        Err(e) => {
            note!("NOT CHECKED — {e}");
            Status::Unchecked
        }
    })
}

fn sign(
    key: &str,
    curve: SignCurve,
    pagination: u64,
    meter_serial: &str,
    obis: &str,
    begin: &str,
    end: &str,
) -> Result<Status> {
    use ocmf::sign::{
        BrainpoolP256r1Signer, BrainpoolP384r1Signer, ReadingSpec, RecordBuilder, Secp256k1Signer,
        Secp256r1Signer, Secp384r1Signer, Signer,
    };
    use ocmf::{IdentificationLevel, IdentificationType, Location, OcmfTime, Pagination, Unit};
    use rust_decimal::Decimal;

    fn finish<S: Signer>(builder: &RecordBuilder<'_>, signer: &S) -> Result<Status> {
        let record = builder.sign(signer)?;
        let key = signer.public_key()?;
        term::data(&format!("{record}\n"));
        note!(
            "public key (hex SPKI): {}",
            ocmf::encoding::hex_encode_upper(&key.to_spki())
        );
        Ok(Status::Passed)
    }

    let scalar = ocmf::encoding::hex_decode(&key_argument(key)?)
        .context("the private scalar must be hex")?;
    let reading = |time: &str, value: &str, option: &str| -> Result<ReadingSpec<'_>> {
        Ok(ReadingSpec::new(
            OcmfTime::parse(time, &Location::at(0), &mut Vec::new())
                .context("the built-in timestamp")?,
            Decimal::from_str_exact(value)
                .with_context(|| format!("{option} must be an exact decimal"))?,
            obis,
            Unit::KWh,
        ))
    };
    let builder = RecordBuilder::new()
        .gateway("ocmf", "CLI-1", env!("CARGO_PKG_VERSION"))
        .pagination(Pagination::transaction(pagination))
        .meter_serial(meter_serial)
        // `[OCMF Tab. 4]`: a transaction record says whether a user was
        // assigned, even when the answer is "nobody".
        .identification(
            false,
            IdentificationLevel::None,
            Vec::new(),
            IdentificationType::None,
            "",
        )
        .reading(reading("2024-03-01T08:00:00,000+0100 S", begin, "--begin")?.begin())
        .reading(reading("2024-03-01T09:30:00,000+0100 S", end, "--end")?.end());

    match curve {
        SignCurve::Secp256r1 => finish(&builder, &Secp256r1Signer::from_bytes(&scalar)?),
        SignCurve::Secp384r1 => finish(&builder, &Secp384r1Signer::from_bytes(&scalar)?),
        SignCurve::Secp256k1 => finish(&builder, &Secp256k1Signer::from_bytes(&scalar)?),
        SignCurve::BrainpoolP256r1 => {
            finish(&builder, &BrainpoolP256r1Signer::from_bytes(&scalar)?)
        }
        SignCurve::BrainpoolP384r1 => {
            finish(&builder, &BrainpoolP384r1Signer::from_bytes(&scalar)?)
        }
    }
}

fn curves() {
    line!("Signature algorithms [OCMF Tab. 22] this build can check:");
    line!("");
    for c in Curve::ALL {
        let mark = if verify::is_supported(c) {
            "yes"
        } else {
            "NO "
        };
        line!("  {mark}  {:<28} {}", c.algorithm().as_str(), c.name());
    }
    if !verify::is_supported(Curve::Secp192k1) {
        line!("");
        line!("secp192k1 needs OpenSSL: build with the `backend-openssl` feature.");
    }
}
