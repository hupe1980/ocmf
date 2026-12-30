//! The rules the specification assigns to a *check component*.
//!
//! > "The cohesion between several individual data records is ensured by
//! > continuous pagination. In addition to the signature, this must be verified
//! > by a check component. The first record must be marked as the start of a
//! > charging process, the last as the end of the charging process. In between,
//! > no data records may have been removed or added. Likewise, intermediate
//! > error conditions (error counters) and the detection of unusable variables
//! > must lead to an error during the test. Furthermore, all data records must
//! > come from the same source (serial number)."
//! > `[OCMF §Signing and Verification Process]`
//!
//! Every sentence of that is a check here, and so are the four the reference
//! verifier adds: exactly one begin and one end, `RV(start) ≤ RV(stop)`,
//! `t(start) ≤ t(stop)`, and `ST == G` with an `IL` outside the error states.
//!
//! A clean [`SessionReport`] means every rule could be checked, and held. A
//! record that leaves out what a rule needs is a finding, and a [`RegisterTotal`]
//! exists only where the records allow exactly one answer. Whether the session
//! may be invoiced is not decided here.
//!
//! # Example
//!
//! ```
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! use ocmf::{Finding, Record, session};
//!
//! let one = |page: u32, marker: &str, value: &str| {
//!     format!(
//!         r#"OCMF|{{"FV":"1.3","PG":"T{page}","MS":"M-1","IS":true,"IL":"VERIFIED","IF":[],"IT":"NONE","RD":[{{"TM":"2024-03-01T0{page}:00:00,000+0100 S","TX":"{marker}","RV":{value},"RI":"01-00:B1.08.00*FF","RU":"kWh","EF":"","ST":"G"}}]}}|{{"SD":"00"}}"#
//!     )
//! };
//!
//! let texts = [one(1, "B", "100.000"), one(2, "E", "129.500")];
//! let records: Vec<Record<'_>> = texts
//!     .iter()
//!     .map(|t| Record::parse(t))
//!     .collect::<Result<_, _>>()?;
//!
//! let report = session::validate(&records);
//! assert!(report.is_clean(), "{:?}", report.findings());
//! assert_eq!(report.totals()[0].delta.to_string(), "29.500");
//!
//! // Remove the second record and the pagination says so.
//! let short = session::validate(&records[..1]);
//! assert!(short.findings().contains(&Finding::NoEnd));
//! # Ok(()) }
//! ```

use alloc::collections::BTreeMap;
#[cfg(feature = "digest")]
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use rust_decimal::Decimal;

use crate::deviation::DeviationKind;
use crate::number::exact_difference;
use crate::payload::{MeterState, Reading, TransactionMarker};
use crate::record::Record;
use crate::time::TimeStatus;

/// One thing wrong with a sequence of records.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(tag = "finding"))]
#[non_exhaustive]
pub enum Finding {
    /// No records at all.
    Empty,
    /// The pagination counter skipped, repeated or went backwards — records
    /// were removed, duplicated or reordered `[OCMF Tab. 2]`.
    PaginationBroken {
        /// The counter value of the earlier record.
        from: u64,
        /// The counter value of the record that followed it.
        to: u64,
        /// Index of the later record.
        index: usize,
    },
    /// A record carries no readable `PG`, so it has no place in the sequence
    /// `[OCMF Tab. 2]`.
    PaginationUnreadable {
        /// Index of the record.
        index: usize,
    },
    /// Two records belong to different pagination contexts.
    PaginationContextChanged {
        /// Index of the record that changed it.
        index: usize,
    },
    /// No reading anywhere marks the beginning of the transaction.
    NoBegin,
    /// No reading anywhere marks its end.
    NoEnd,
    /// More than one reading of one register marks the beginning.
    ///
    /// Counted per register, because a record that interleaves an import and an
    /// export register lawfully begins both.
    MultipleBegins {
        /// The register, or `None` for readings that name none.
        obis: Option<String>,
    },
    /// More than one reading of one register marks the end.
    MultipleEnds {
        /// The register, or `None` for readings that name none.
        obis: Option<String>,
    },
    /// The transaction begins somewhere other than in the first record, or ends
    /// somewhere other than in the last.
    MarkerOutOfPlace {
        /// Index of the record carrying the misplaced marker.
        index: usize,
    },
    /// The records do not all come from the same meter or gateway.
    SourceChanged {
        /// Index of the record that changed it.
        index: usize,
        /// The serial the sequence started with.
        expected: String,
        /// The serial this record carries.
        found: String,
    },
    /// A reading reports a meter that was not working correctly
    /// `[OCMF Tab. 10]`.
    MeterNotOk {
        /// Index of the record.
        index: usize,
        /// The state reported.
        state: MeterState,
    },
    /// A reading carries an error flag: energy or time is unusable for billing
    /// `[OCMF Tab. 7]`.
    ErrorFlagged {
        /// Index of the record.
        index: usize,
        /// The flags, as written.
        flags: String,
    },
    /// A reading marks an exception, abort or power failure `[OCMF Tab. 7]`.
    TransactionFaulted {
        /// Index of the record.
        index: usize,
        /// The marker.
        marker: TransactionMarker,
    },
    /// The user assignment reports an error `[OCMF Tab. 11]`.
    IdentificationError {
        /// Index of the record.
        index: usize,
        /// The level reported.
        level: String,
    },
    /// A register reads lower than it did before: at its end than at its begin,
    /// or — for an energy register (`D = 8`) — between any two readings.
    MeterWentBackwards {
        /// The register.
        obis: String,
    },
    /// A register has an end reading with a value and no begin reading with
    /// one, so nothing can be subtracted from anything.
    ///
    /// The reference verifier compares the *largest* start against the
    /// *smallest* stop across all law-relevant registers at once
    /// (`Meter.validateListStartStop`), so a session with two of them can pair
    /// the start of one with the stop of the other. This is the same question
    /// asked per register, which is the only way it has an answer.
    RegisterEndWithoutBegin {
        /// The register.
        obis: String,
    },
    /// A register has a begin reading with a value and no end reading with one.
    RegisterBeginWithoutEnd {
        /// The register.
        obis: String,
    },
    /// A register's begin and end are in different units, so their difference
    /// is not a quantity. Not converted: a meter that changes unit during a
    /// session needs a human look.
    UnitChanged {
        /// The register.
        obis: String,
        /// The unit of the begin reading, `None` when it has none.
        begin: Option<String>,
        /// The unit of the end reading, `None` when it has none.
        end: Option<String>,
    },
    /// The difference between a register's end and begin does not fit an exact
    /// decimal. No meter produces such a pair.
    DifferenceUnrepresentable {
        /// The register.
        obis: String,
    },
    /// A register's end is stamped earlier than its begin.
    TimeWentBackwards {
        /// The register.
        obis: String,
    },
    /// A reading has no meter state, not even an inherited one, so nothing says
    /// the meter was working `[OCMF Tab. 10]`.
    MeterStateMissing {
        /// Index of the record.
        index: usize,
    },
    /// A reading has no time, not even an inherited one `[OCMF Tab. 7]`.
    TimeMissing {
        /// Index of the record.
        index: usize,
    },
    /// A reading has a value and names no register, so the value belongs to no
    /// total.
    RegisterMissing {
        /// Index of the record.
        index: usize,
    },
    /// A reading's field was written and cannot be relied on — see
    /// [`Reading::doubtful`].
    FieldDoubtful {
        /// Index of the record.
        index: usize,
        /// The OCMF key, e.g. `ST`.
        field: &'static str,
    },
    /// A record writes a JSON key twice, so another reader may read another
    /// statement from the same signed bytes.
    RepeatedKey {
        /// Index of the record.
        index: usize,
    },
    /// Some reading in the sequence came from a clock that cannot support a
    /// time-based tariff `[OCMF Tab. 19]`.
    ///
    /// Judged on the **weakest** clock in the sequence, not the strongest: one
    /// synchronised reading says nothing about the twenty around it, and the
    /// error of taking the best one always runs towards billing.
    ClockNotSynchronised {
        /// The weakest status seen, or `None` when no reading carried one.
        status: Option<TimeStatus>,
    },
    /// Two records carry the same payload — the same statement counted twice.
    DuplicateRecord {
        /// Index of the repeat.
        index: usize,
    },
}

impl core::fmt::Display for Finding {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("no records"),
            Self::PaginationBroken { from, to, index } => write!(
                f,
                "pagination went {from} → {to} at record {index}: a record was removed, duplicated or reordered"
            ),
            Self::PaginationUnreadable { index } => {
                write!(f, "record {index} has no readable `PG` counter")
            }
            Self::PaginationContextChanged { index } => {
                write!(
                    f,
                    "record {index} belongs to a different pagination context"
                )
            }
            Self::NoBegin => f.write_str("no reading marks the begin of the transaction"),
            Self::NoEnd => f.write_str("no reading marks the end of the transaction"),
            Self::MultipleBegins { obis } => {
                write!(
                    f,
                    "more than one reading marks the begin of {}",
                    named(obis.as_ref())
                )
            }
            Self::MultipleEnds { obis } => {
                write!(
                    f,
                    "more than one reading marks the end of {}",
                    named(obis.as_ref())
                )
            }
            Self::MarkerOutOfPlace { index } => write!(
                f,
                "record {index} carries a begin or end marker out of its place in the sequence"
            ),
            Self::SourceChanged {
                index,
                expected,
                found,
            } => write!(
                f,
                "record {index} comes from {found}, the sequence started with {expected}"
            ),
            Self::MeterNotOk { index, state } => write!(
                f,
                "record {index} reports meter state {state} ({})",
                state.identifier()
            ),
            Self::ErrorFlagged { index, flags } => {
                write!(f, "record {index} flags {flags} as unusable for billing")
            }
            Self::TransactionFaulted { index, marker } => {
                write!(f, "record {index} marks the transaction {marker}")
            }
            Self::IdentificationError { index, level } => {
                write!(f, "record {index} reports user assignment error {level}")
            }
            Self::MeterWentBackwards { obis } => {
                write!(f, "register {obis} runs backwards")
            }
            Self::RegisterEndWithoutBegin { obis } => {
                write!(f, "register {obis} has an end value and no begin value")
            }
            Self::RegisterBeginWithoutEnd { obis } => {
                write!(f, "register {obis} has a begin value and no end value")
            }
            Self::UnitChanged { obis, begin, end } => write!(
                f,
                "register {obis} begins in {} and ends in {}",
                begin.as_deref().unwrap_or("no unit"),
                end.as_deref().unwrap_or("no unit")
            ),
            Self::DifferenceUnrepresentable { obis } => write!(
                f,
                "register {obis}: the difference does not fit an exact decimal"
            ),
            Self::TimeWentBackwards { obis } => {
                write!(f, "register {obis} ends before it begins")
            }
            Self::MeterStateMissing { index } => {
                write!(f, "record {index} has a reading with no meter state")
            }
            Self::TimeMissing { index } => {
                write!(f, "record {index} has a reading with no time")
            }
            Self::RegisterMissing { index } => {
                write!(f, "record {index} has a value that names no register")
            }
            Self::FieldDoubtful { index, field } => write!(
                f,
                "record {index} writes `{field}` unreadably or more than once"
            ),
            Self::RepeatedKey { index } => write!(
                f,
                "record {index} writes a JSON key twice: readers may disagree about what it says"
            ),
            Self::ClockNotSynchronised { status } => match status {
                Some(s) => write!(
                    f,
                    "the weakest clock in the sequence is `{}`, which cannot support a duration",
                    s.letter()
                ),
                None => f.write_str("no reading carries a clock status"),
            },
            Self::DuplicateRecord { index } => {
                write!(
                    f,
                    "record {index} repeats a payload already in the sequence"
                )
            }
        }
    }
}

/// How a finding names a register that may have no name.
fn named(obis: Option<&String>) -> &str {
    obis.map_or("the readings without a register", String::as_str)
}

/// Which rules a sequence is judged by `[OCMF Tab. 2]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub enum SequenceKind {
    /// The records reference a transaction, so every rule applies: one begin in
    /// the first record, one end in the last, nothing removed in between.
    #[default]
    Transaction,
    /// Fiscal readings, "independent of transactions" `[OCMF Tab. 2]`.
    ///
    /// Such a record must not carry a begin or an end marker `[OCMF Tab. 7]`, so the
    /// marker rules are skipped, and a [`RegisterTotal`] is first-to-last. Every
    /// other rule applies.
    Fiscal,
}

/// The energy a register moved across the whole sequence.
///
/// Arithmetic, not authorisation: it says nothing about whether the meter was
/// healthy or the assignment held. Read [`SessionReport::findings`] for that.
///
/// For a [`SequenceKind::Transaction`] sequence the ends are the readings
/// marked `TX = B` and `TX = E`; for a [`SequenceKind::Fiscal`] one they are
/// the first and last readings of the register that carry a value, because a
/// fiscal reading carries no marker to find.
///
/// A register appears here only when it has exactly one begin and one end, both
/// with a value, in the same unit. Anything else is a [`Finding`] and no number.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct RegisterTotal {
    /// The canonical OBIS code.
    pub obis: String,
    /// The begin reading.
    #[cfg_attr(feature = "serde", serde(serialize_with = "decimal_as_text"))]
    pub begin: Decimal,
    /// The end reading.
    #[cfg_attr(feature = "serde", serde(serialize_with = "decimal_as_text"))]
    pub end: Decimal,
    /// `end − begin`.
    #[cfg_attr(feature = "serde", serde(serialize_with = "decimal_as_text"))]
    pub delta: Decimal,
    /// The unit both readings were in.
    pub unit: String,
}

/// Writes a decimal as its **exact text**, never as a JSON number.
///
/// The same rule [`RecordSummary`](crate::RecordSummary) follows and for the
/// same reason: a JSON number goes through `f64` in most consumers, `f64`
/// cannot hold `9.2`, and these are kilowatt-hours somebody is invoiced for.
#[cfg(feature = "serde")]
fn decimal_as_text<S: serde::Serializer>(d: &Decimal, s: S) -> Result<S::Ok, S::Error> {
    use alloc::string::ToString as _;
    s.serialize_str(&d.to_string())
}

/// What a sequence of records says about itself.
#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct SessionReport {
    kind: SequenceKind,
    /// Empty when every rule held — which is what `is_clean` reports.
    findings: Vec<Finding>,
    totals: Vec<RegisterTotal>,
    /// The clock the sequence is judged on: the **weakest** one in it.
    worst_clock: Option<TimeStatus>,
    best_clock: Option<TimeStatus>,
}

impl SessionReport {
    /// Everything wrong with the sequence, in the order the checks ran.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Which rule set was applied — and therefore which findings were even
    /// possible.
    #[must_use]
    pub const fn kind(&self) -> SequenceKind {
        self.kind
    }

    /// Whether every rule held.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// Per-register begin, end and difference, where there is exactly one
    /// answer — see [`RegisterTotal`].
    #[must_use]
    pub fn totals(&self) -> &[RegisterTotal] {
        &self.totals
    }

    /// The **weakest** clock status seen anywhere in the sequence — the one the
    /// session should be judged on.
    ///
    /// `None` when no reading carried a status letter at all, which is not the
    /// same as "unknown": it means the record never said.
    #[must_use]
    pub const fn clock(&self) -> Option<TimeStatus> {
        self.worst_clock
    }

    /// The strongest clock status seen anywhere in the sequence.
    ///
    /// Reported for completeness. Nothing should be authorised on it: see
    /// [`Self::clock`].
    #[must_use]
    pub const fn best_clock(&self) -> Option<TimeStatus> {
        self.best_clock
    }
}

/// [`validate`], over records whose signatures have been checked. The rules are
/// the same; the signature shows that both questions were asked.
#[cfg(feature = "verify")]
#[cfg_attr(docsrs, doc(cfg(feature = "verify")))]
#[must_use]
pub fn validate_verified(verified: &[crate::Verified<'_, '_>]) -> SessionReport {
    let records: Vec<&Record<'_>> = verified.iter().map(crate::Verified::record).collect();
    validate_refs(&records)
}

/// Runs every check-component rule over a transaction's records, in order.
///
/// The records must be in the order the station produced them; this function
/// checks that the pagination agrees, it does not sort.
///
/// **This says nothing about the signatures.** Checking those is
/// [`verify()`](crate::verify()), and [`validate_verified`] is the entry point that
/// keeps the two questions apart at the call site.
#[must_use]
pub fn validate(records: &[Record<'_>]) -> SessionReport {
    let refs: Vec<&Record<'_>> = records.iter().collect();
    validate_refs(&refs)
}

/// As [`validate`], over borrowed records.
///
/// The implementation both other entry points share, and the one to call when a
/// caller already holds `&Record` values — out of a `Vec<Verified>`, or out of
/// several containers — rather than a contiguous slice of owned ones.
#[must_use]
pub fn validate_refs(records: &[&Record<'_>]) -> SessionReport {
    let mut report = SessionReport::default();
    if records.is_empty() {
        report.findings.push(Finding::Empty);
        return report;
    }
    // `[OCMF Tab. 2]`: `F` is "fiscal readings, independent of transactions",
    // and `[OCMF Tab. 7]` makes an absent `TX` mean the same thing. A sequence
    // where no record refers to a transaction cannot carry a begin or an end,
    // and asking it for one reports a fault against a record for obeying the
    // specification. Every other rule still applies.
    report.kind = if records.iter().any(|r| r.payload().is_transaction()) {
        SequenceKind::Transaction
    } else {
        SequenceKind::Fiscal
    };
    check_pagination(records, &mut report.findings);
    check_source(records, &mut report.findings);
    #[cfg(feature = "digest")]
    check_repeats(records, &mut report.findings);
    for (index, record) in records.iter().enumerate() {
        check_record(index, record, &mut report);
    }
    if report.worst_clock.is_none_or(|s| !s.duration_is_billable()) {
        report.findings.push(Finding::ClockNotSynchronised {
            status: report.worst_clock,
        });
    }
    check_registers(records, &mut report);
    report
}

/// Pagination: continuous, one context, nothing removed `[OCMF Tab. 2]`.
///
/// A record whose `PG` is absent or unreadable cannot take its place in the
/// sequence at all. That is a finding of its own rather than a break between
/// two neighbours, because the counter that would say which is missing.
fn check_pagination(records: &[&Record<'_>], out: &mut Vec<Finding>) {
    for (index, r) in records.iter().enumerate() {
        if r.payload().pagination().is_none() {
            out.push(Finding::PaginationUnreadable { index });
        }
    }
    for (i, pair) in records.windows(2).enumerate() {
        let (Some(a), Some(b)) = (
            pair[0].payload().pagination(),
            pair[1].payload().pagination(),
        ) else {
            continue;
        };
        let index = i + 1;
        if a.context() != b.context() {
            out.push(Finding::PaginationContextChanged { index });
        } else if !a.is_followed_by(&b) {
            out.push(Finding::PaginationBroken {
                from: a.number(),
                to: b.number(),
                index,
            });
        }
    }
}

/// "All data records must come from the same source (serial number)."
fn check_source(records: &[&Record<'_>], out: &mut Vec<Finding>) {
    let source = |r: &Record<'_>| -> String {
        let p = r.payload();
        match (p.meter_serial(), p.gateway_serial()) {
            (Some(m), Some(g)) => alloc::format!("{g}/{m}"),
            (Some(m), None) => String::from(m),
            (None, Some(g)) => String::from(g),
            (None, None) => String::new(),
        }
    };
    let mut sources = records.iter().map(|r| source(r));
    let expected = sources.next().unwrap_or_default();
    for (i, found) in sources.enumerate() {
        if found != expected {
            out.push(Finding::SourceChanged {
                index: i + 1,
                expected: expected.clone(),
                found,
            });
        }
    }
}

/// No statement counted twice.
#[cfg(feature = "digest")]
fn check_repeats(records: &[&Record<'_>], out: &mut Vec<Finding>) {
    let mut seen = BTreeSet::new();
    for (index, r) in records.iter().enumerate() {
        if !seen.insert(r.payload_digest()) {
            out.push(Finding::DuplicateRecord { index });
        }
    }
}

/// What one record says against itself: assignment, meter state, error flags,
/// faults, and everything a rule needs and the record leaves out.
fn check_record(index: usize, record: &Record<'_>, report: &mut SessionReport) {
    // Six faulty readings in one record are one fact about the record, so each
    // finding is pushed once per record.
    let start = report.findings.len();
    let findings = &mut report.findings;
    let mut push = |f: Finding| {
        if !findings[start..].contains(&f) {
            findings.push(f);
        }
    };
    let payload = record.payload();
    if record
        .deviations()
        .iter()
        .any(|d| d.kind == DeviationKind::DuplicateKey)
    {
        push(Finding::RepeatedKey { index });
    }
    if let Some(level) = payload.identification_level()
        && level.is_error()
    {
        push(Finding::IdentificationError {
            index,
            level: String::from(level.as_str()),
        });
    }
    for reading in payload.readings() {
        match reading.state() {
            Some(state) if state.is_ok() => {}
            Some(state) => push(Finding::MeterNotOk { index, state }),
            None => push(Finding::MeterStateMissing { index }),
        }
        if reading.error_flags().any() {
            push(Finding::ErrorFlagged {
                index,
                flags: String::from(reading.error_flags().as_str()),
            });
        }
        for field in reading.doubtful().fields() {
            push(Finding::FieldDoubtful { index, field });
        }
        if reading.value().is_some() && reading.obis().is_none() {
            push(Finding::RegisterMissing { index });
        }
        if let Some(marker) = reading.transaction()
            && marker.is_fault()
        {
            push(Finding::TransactionFaulted { index, marker });
        }
        let Some(t) = reading.time() else {
            push(Finding::TimeMissing { index });
            continue;
        };
        // A `TM` with no status letter is a clock that declined to say anything
        // about itself, which is the weakest statement there is — weaker than
        // `U`, but the format has no letter for it, so it is folded into
        // `Unknown` rather than invented.
        let status = t.status.unwrap_or(TimeStatus::Unknown);
        report.worst_clock = Some(report.worst_clock.map_or(status, |w| w.min(status)));
        report.best_clock = Some(report.best_clock.map_or(status, |b| {
            if status.rank() > b.rank() { status } else { b }
        }));
    }
}

/// Everything one register says across the whole sequence.
struct Series<'r, 'a> {
    /// `None` collects the readings that name no register.
    obis: Option<String>,
    begins: Vec<&'r Reading<'a>>,
    ends: Vec<&'r Reading<'a>>,
    runs_backwards: bool,
    last: Option<&'r Reading<'a>>,
}

/// Collects the readings of every register, in first-seen order, and reports
/// markers that sit in the wrong record.
fn collect<'r, 'a>(
    records: &[&'r Record<'a>],
    kind: SequenceKind,
    out: &mut Vec<Finding>,
) -> Vec<Series<'r, 'a>> {
    let mut all: Vec<Series<'r, 'a>> = Vec::new();
    let mut at: BTreeMap<Option<String>, usize> = BTreeMap::new();
    for (index, record) in records.iter().enumerate() {
        let mut misplaced = false;
        for reading in record.payload().readings() {
            let obis = reading.obis().map(crate::ObisCode::canonical);
            let slot = *at.entry(obis.clone()).or_insert_with(|| {
                all.push(Series {
                    obis,
                    begins: Vec::new(),
                    ends: Vec::new(),
                    runs_backwards: false,
                    last: None,
                });
                all.len() - 1
            });
            let series = &mut all[slot];
            if let Some(value) = reading.value() {
                if let Some(before) = series.last
                    && let Some(earlier) = before.value()
                    && before.unit() == reading.unit()
                    && reading.obis().is_some_and(crate::ObisCode::is_register)
                {
                    series.runs_backwards |= value.value() < earlier.value();
                }
                series.last = Some(reading);
            }
            match kind {
                SequenceKind::Transaction => {
                    let marker = reading.transaction();
                    if marker.is_some_and(TransactionMarker::is_begin) {
                        misplaced |= index != 0;
                        series.begins.push(reading);
                    }
                    if marker.is_some_and(TransactionMarker::is_end) {
                        misplaced |= index + 1 != records.len();
                        series.ends.push(reading);
                    }
                }
                // No markers to find: the ends are the first and the last
                // reading that carry a value.
                SequenceKind::Fiscal => {
                    if reading.value().is_some() {
                        if series.begins.is_empty() {
                            series.begins.push(reading);
                        }
                        series.ends.clear();
                        series.ends.push(reading);
                    }
                }
            }
        }
        if misplaced {
            out.push(Finding::MarkerOutOfPlace { index });
        }
    }
    all
}

/// One begin, one end and one difference per register.
fn check_registers(records: &[&Record<'_>], report: &mut SessionReport) {
    let out = &mut report.findings;
    let all = collect(records, report.kind, out);
    let any_begin = all.iter().any(|s| !s.begins.is_empty());
    let any_end = all.iter().any(|s| !s.ends.is_empty());
    if report.kind == SequenceKind::Transaction {
        if !any_begin {
            out.push(Finding::NoBegin);
        }
        if !any_end {
            out.push(Finding::NoEnd);
        }
    }
    for series in all {
        let (repeated_begin, repeated_end) = (series.begins.len() > 1, series.ends.len() > 1);
        if repeated_begin {
            out.push(Finding::MultipleBegins {
                obis: series.obis.clone(),
            });
        }
        if repeated_end {
            out.push(Finding::MultipleEnds {
                obis: series.obis.clone(),
            });
        }
        // Values without a register are `RegisterMissing` already.
        let Some(obis) = series.obis else { continue };
        let begin = series.begins.iter().find(|r| r.value().is_some());
        let end = series.ends.iter().find(|r| r.value().is_some());
        let mut backwards = series.runs_backwards;
        match (begin, end) {
            // `NoEnd` and `NoBegin` have said it for every register at once.
            (Some(_), None) if any_end => {
                out.push(Finding::RegisterBeginWithoutEnd { obis: obis.clone() });
            }
            (None, Some(_)) if any_begin => {
                out.push(Finding::RegisterEndWithoutBegin { obis: obis.clone() });
            }
            (None, _) | (_, None) => {}
            // Which of two begins counts is not a question to answer here.
            _ if repeated_begin || repeated_end => {}
            (Some(b), Some(e)) => {
                if let (Some(from), Some(to)) = (b.time(), e.time())
                    && to.unix_millis() < from.unix_millis()
                {
                    out.push(Finding::TimeWentBackwards { obis: obis.clone() });
                }
                match total(&obis, b, e) {
                    Ok(t) => {
                        backwards |= t.delta < Decimal::ZERO;
                        report.totals.push(t);
                    }
                    Err(finding) => out.push(finding),
                }
            }
        }
        if backwards {
            out.push(Finding::MeterWentBackwards { obis });
        }
    }
}

/// The difference between two readings that both carry a value, or the reason
/// there is none.
fn total(obis: &str, begin: &Reading<'_>, end: &Reading<'_>) -> Result<RegisterTotal, Finding> {
    let unit = |r: &Reading<'_>| r.unit().map(|u| String::from(u.as_str()));
    let (from, to) = (unit(begin), unit(end));
    let unit = match (from, to) {
        (Some(a), Some(b)) if a == b => a,
        (begin, end) => {
            return Err(Finding::UnitChanged {
                obis: String::from(obis),
                begin,
                end,
            });
        }
    };
    let value = |r: &Reading<'_>| r.value().map_or(Decimal::ZERO, crate::Number::value);
    let (begin, end) = (value(begin), value(end));
    let delta = exact_difference(end, begin).ok_or_else(|| Finding::DifferenceUnrepresentable {
        obis: String::from(obis),
    })?;
    Ok(RegisterTotal {
        obis: String::from(obis),
        begin,
        end,
        delta,
        unit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Record;
    use alloc::string::ToString;
    use alloc::vec;

    fn record(pg: u32, tx: &str, rv: &str, extra: &str) -> String {
        alloc::format!(
            r#"OCMF|{{"FV":"1.4","GS":"GW-1","PG":"T{pg}","MS":"METER-1","IS":true,"IL":"VERIFIED","IF":[],"IT":"ISO14443","ID":"AA","RD":[{{"TM":"2018-07-24T13:{:02}:04,000+0200 S","TX":"{tx}","RV":{rv},"RI":"1-b:1.8.0","RU":"kWh","EF":"","ST":"G"{extra}}}]}}|{{"SD":"00"}}"#,
            20 + pg
        )
    }

    fn parse_all(texts: &[String]) -> Vec<Record<'_>> {
        texts.iter().map(|t| Record::parse(t).unwrap()).collect()
    }

    #[test]
    fn a_clean_two_record_session_reports_nothing() {
        let texts = vec![record(1, "B", "10.000", ""), record(2, "E", "12.500", "")];
        let report = validate(&parse_all(&texts));
        assert!(report.is_clean(), "{:?}", report.findings());
        assert_eq!(report.totals()[0].delta.to_string(), "2.500");
        assert_eq!(report.clock(), Some(TimeStatus::Synchronized));
    }

    #[test]
    fn a_removed_record_is_caught_by_the_pagination() {
        let texts = vec![record(1, "B", "10.000", ""), record(3, "E", "12.500", "")];
        let report = validate(&parse_all(&texts));
        assert!(report.findings().contains(&Finding::PaginationBroken {
            from: 1,
            to: 3,
            index: 1
        }));
    }

    #[test]
    fn a_session_that_never_ends_is_not_a_session() {
        let texts = vec![record(1, "B", "10.000", "")];
        let report = validate(&parse_all(&texts));
        assert!(report.findings().contains(&Finding::NoEnd));
    }

    #[test]
    fn records_from_another_meter_do_not_belong_to_this_session() {
        let texts = vec![
            record(1, "B", "10.000", ""),
            record(2, "E", "12.500", "").replace("METER-1", "METER-2"),
        ];
        let report = validate(&parse_all(&texts));
        assert!(
            report
                .findings()
                .iter()
                .any(|f| matches!(f, Finding::SourceChanged { .. }))
        );
    }

    #[test]
    fn a_meter_fault_and_an_error_flag_are_both_findings() {
        let texts = vec![
            record(1, "B", "10.000", ""),
            record(2, "E", "12.500", "").replace(r#""ST":"G""#, r#""ST":"F""#),
        ];
        let report = validate(&parse_all(&texts));
        assert!(
            report
                .findings()
                .iter()
                .any(|f| matches!(f, Finding::MeterNotOk { .. }))
        );

        let texts = vec![
            record(1, "B", "10.000", ""),
            record(2, "E", "12.500", "").replace(r#""EF":"""#, r#""EF":"E""#),
        ];
        let report = validate(&parse_all(&texts));
        assert!(
            report
                .findings()
                .iter()
                .any(|f| matches!(f, Finding::ErrorFlagged { .. }))
        );
    }

    #[test]
    fn a_meter_that_runs_backwards_is_a_finding() {
        let texts = vec![record(1, "B", "12.500", ""), record(2, "E", "10.000", "")];
        let report = validate(&parse_all(&texts));
        assert!(
            report
                .findings()
                .iter()
                .any(|f| matches!(f, Finding::MeterWentBackwards { .. }))
        );
    }

    #[test]
    fn an_unsynchronised_clock_blocks_a_time_tariff() {
        let texts = vec![
            record(1, "B", "10.000", "").replace("+0200 S", "+0200 U"),
            record(2, "E", "12.500", "").replace("+0200 S", "+0200 U"),
        ];
        let report = validate(&parse_all(&texts));
        assert!(
            report
                .findings()
                .iter()
                .any(|f| matches!(f, Finding::ClockNotSynchronised { .. }))
        );
    }

    #[test]
    fn one_synchronised_reading_does_not_vouch_for_an_unsynchronised_session() {
        // Judging by the *best* clock would let a single `S` reading among
        // unsynchronised ones report nothing wrong, and that error always runs
        // towards billing.
        let texts = vec![
            record(1, "B", "10.000", ""),
            record(2, "E", "12.500", "").replace("+0200 S", "+0200 U"),
        ];
        let report = validate(&parse_all(&texts));
        assert_eq!(report.clock(), Some(TimeStatus::Unknown), "the weakest");
        assert_eq!(
            report.best_clock(),
            Some(TimeStatus::Synchronized),
            "reported, and not what anything is decided on"
        );
        assert!(report.findings().contains(&Finding::ClockNotSynchronised {
            status: Some(TimeStatus::Unknown)
        }));
    }

    #[test]
    fn a_relative_clock_is_good_enough_for_a_duration() {
        let texts = vec![
            record(1, "B", "10.000", "").replace("+0200 S", "+0200 R"),
            record(2, "E", "12.500", "").replace("+0200 S", "+0200 R"),
        ];
        let report = validate(&parse_all(&texts));
        assert!(
            !report
                .findings()
                .iter()
                .any(|f| matches!(f, Finding::ClockNotSynchronised { .. }))
        );
    }

    #[test]
    fn a_failed_user_assignment_is_a_finding() {
        let texts = vec![
            record(1, "B", "10.000", "").replace("VERIFIED", "MISMATCH"),
            record(2, "E", "12.500", ""),
        ];
        let report = validate(&parse_all(&texts));
        assert!(
            report
                .findings()
                .iter()
                .any(|f| matches!(f, Finding::IdentificationError { .. }))
        );
    }

    #[test]
    #[cfg(feature = "digest")]
    fn the_same_record_twice_is_caught_even_with_a_valid_pagination() {
        let one = record(1, "B", "10.000", "");
        let texts = vec![one.clone(), one];
        let report = validate(&parse_all(&texts));
        assert!(
            report
                .findings()
                .iter()
                .any(|f| matches!(f, Finding::DuplicateRecord { .. }))
        );
    }

    #[test]
    fn a_register_that_ends_without_beginning_has_no_delta_and_says_so() {
        // The export register of an interleaved record, with its begin lost.
        // The reference verifier would compare the import start against this
        // export stop and call the session valid; per register, it has no
        // answer at all, and saying so is the answer.
        let texts = vec![
            record(1, "B", "10.000", ""),
            record(2, "E", "12.500", "").replace(r#""RI":"1-b:1.8.0""#, r#""RI":"1-b:2.8.0""#),
        ];
        let report = validate(&parse_all(&texts));
        assert!(
            report
                .findings()
                .contains(&Finding::RegisterEndWithoutBegin {
                    obis: String::from("01-0B:02.08.00")
                }),
            "{:?}",
            report.findings()
        );
        assert!(
            report
                .findings()
                .contains(&Finding::RegisterBeginWithoutEnd {
                    obis: String::from("01-0B:01.08.00")
                })
        );
        assert!(report.totals().is_empty(), "no answer, so no number");
    }

    /// One record with these readings.
    fn single(readings: &str) -> String {
        alloc::format!(
            r#"OCMF|{{"FV":"1.0","PG":"T1","MS":"M-1","IS":true,"IL":"VERIFIED","IF":[],"IT":"NONE","RD":[{readings}]}}|{{"SD":"00"}}"#
        )
    }

    /// One reading of the import register: hour, marker, and the rest.
    fn at(hour: u32, tx: &str, rest: &str) -> String {
        alloc::format!(
            r#"{{"TM":"2024-03-01T0{hour}:00:00,000+0100 S","TX":"{tx}","RI":"01-00:B1.08.00*FF","EF":"","ST":"G"{rest}}}"#
        )
    }

    const IMPORT: &str = "01-00:B1.08.00*FF";

    /// The findings over a single record, which must state no total.
    fn no_total(readings: &[String]) -> Vec<Finding> {
        let text = single(&readings.join(","));
        let report = validate(&[Record::parse(&text).unwrap()]);
        assert!(report.totals().is_empty(), "{:?}", report.totals());
        report.findings().to_vec()
    }

    #[test]
    fn a_total_exists_only_where_there_is_exactly_one_answer() {
        let obis = || String::from(IMPORT);
        let kwh = |v: &str| alloc::format!(r#","RV":{v},"RU":"kWh""#);
        // Half a kilowatt-hour. Subtracting the numbers gives 1499.
        assert_eq!(
            no_total(&[
                at(1, "B", &kwh("1.0")),
                at(2, "E", r#","RV":1500,"RU":"Wh""#)
            ]),
            [Finding::UnitChanged {
                obis: obis(),
                begin: Some("kWh".into()),
                end: Some("Wh".into()),
            }]
        );
        assert_eq!(
            no_total(&[at(1, "B", &kwh("1.0")), at(2, "E", "")]),
            [Finding::RegisterBeginWithoutEnd { obis: obis() }]
        );
        assert_eq!(
            no_total(&[
                at(1, "B", &kwh("1")),
                at(1, "B", &kwh("5")),
                at(2, "E", &kwh("9"))
            ]),
            [Finding::MultipleBegins { obis: Some(obis()) }]
        );
        assert_eq!(
            no_total(&[
                at(1, "B", &kwh("1")),
                at(2, "E", &kwh("5")),
                at(2, "E", &kwh("9"))
            ]),
            [Finding::MultipleEnds { obis: Some(obis()) }]
        );
        let max = "79228162514264337593543950335";
        assert_eq!(
            no_total(&[
                at(1, "B", &kwh(&alloc::format!("-{max}"))),
                at(2, "E", &kwh(max))
            ]),
            [Finding::DifferenceUnrepresentable { obis: obis() }],
            "and no panic"
        );
    }

    #[test]
    fn what_a_rule_needs_and_a_record_leaves_out_is_a_finding() {
        let kwh = r#","RV":1,"RU":"kWh""#;
        let session = |edit: &dyn Fn(String) -> String| {
            let text = edit(single(&[at(1, "B", kwh), at(2, "E", kwh)].join(",")));
            let record = Record::parse(&text).unwrap();
            validate(&[record]).findings().to_vec()
        };
        assert!(session(&|t| t).is_empty());
        assert!(
            session(&|t| t.replace(r#","ST":"G""#, ""))
                .contains(&Finding::MeterStateMissing { index: 0 })
        );
        assert!(
            session(&|t| t.replace(r#""RI":"01-00:B1.08.00*FF","#, ""))
                .contains(&Finding::RegisterMissing { index: 0 })
        );
        let no_time = session(&|t| t.replace(r#""TM":"2024-03-01T01:00:00,000+0100 S","#, ""));
        assert!(no_time.contains(&Finding::TimeMissing { index: 0 }));
        let unreadable = session(&|t| t.replace(r#""ST":"G""#, r#""ST":null"#));
        assert!(unreadable.contains(&Finding::FieldDoubtful {
            index: 0,
            field: "ST"
        }));
        let twice = session(&|t| t.replace(r#""MS":"M-1""#, r#""MS":"M-1","MS":"M-2""#));
        assert_eq!(twice, [Finding::RepeatedKey { index: 0 }]);
    }

    #[test]
    fn time_and_direction_are_judged_per_register() {
        let export = |r: String| r.replace("B1.08", "C1.08");
        let v = |v: u32| alloc::format!(r#","RV":{v},"RU":"kWh""#);
        // The export register ends before it began; the import register, which
        // is last, is in order and must not vouch for it.
        let text = single(
            &[
                export(at(5, "B", &v(1))),
                at(1, "B", &v(1)),
                export(at(2, "E", &v(1))),
                at(6, "E", &v(2)),
            ]
            .join(","),
        );
        let record = Record::parse(&text).unwrap();
        assert_eq!(
            validate(&[record]).findings(),
            [Finding::TimeWentBackwards {
                obis: String::from("01-00:C1.08.00*FF")
            }]
        );

        // Up overall, and down in the middle.
        let text = single(&[at(1, "B", &v(1)), at(2, "C", &v(9)), at(3, "E", &v(5))].join(","));
        let record = Record::parse(&text).unwrap();
        assert_eq!(
            validate(&[record]).findings(),
            [Finding::MeterWentBackwards {
                obis: String::from(IMPORT)
            }]
        );
    }

    #[test]
    fn interleaved_registers_each_begin_and_end_once() {
        // The LEM shape: the second register inherits `TM` and `TX`.
        let text = single(
            r#"{"TM":"2021-10-06T13:13:56,000+0200 R","TX":"B","RV":57.584,"RI":"1-0:1.8.0","RU":"kWh","EF":"","ST":"G"},{"RV":4.405,"RI":"1-0:2.8.0","RU":"kWh","ST":"G"},{"TM":"2021-10-06T13:15:13,000+0200 R","TX":"E","RV":58.685,"RI":"1-0:1.8.0","RU":"kWh","ST":"G"},{"RV":4.405,"RI":"1-0:2.8.0","RU":"kWh","ST":"G"}"#,
        );
        let report = validate(&[Record::parse(&text).unwrap()]);
        assert!(report.is_clean(), "{:?}", report.findings());
        assert_eq!(report.totals().len(), 2);
        assert_eq!(report.totals()[0].delta.to_string(), "1.101");
    }

    /// A fiscal record: `PG` in the `F` context and no `TX` anywhere, which is
    /// what `[OCMF Tab. 2]` and `[OCMF Tab. 7]` between them define it as.
    fn fiscal(pg: u32, rv: &str) -> String {
        alloc::format!(
            r#"OCMF|{{"FV":"1.3","PG":"F{pg}","MS":"METER-1","RD":[{{"TM":"2024-03-01T0{pg}:00:00,000+0100 S","RV":{rv},"RI":"01-00:B1.08.00*FF","RU":"kWh","EF":"","ST":"G"}}]}}|{{"SD":"00"}}"#
        )
    }

    #[test]
    fn a_fiscal_sequence_is_not_asked_for_markers_it_cannot_carry() {
        // No corpus record is fiscal, so this rule set has no third-party data
        // behind it — which makes it the one worth stating outright.
        let texts = vec![fiscal(1, "100.000"), fiscal(2, "129.500")];
        let report = validate(&parse_all(&texts));
        assert_eq!(report.kind(), SequenceKind::Fiscal);
        assert!(report.is_clean(), "{:?}", report.findings());

        // And the quantity is still reported — first to last, because a fiscal
        // reading carries no marker to find.
        assert_eq!(report.totals().len(), 1);
        assert_eq!(report.totals()[0].delta.to_string(), "29.500");
    }

    #[test]
    fn a_fiscal_sequence_is_still_held_to_every_other_rule() {
        let texts = vec![fiscal(1, "100.000"), fiscal(3, "129.500")];
        let report = validate(&parse_all(&texts));
        assert!(report.findings().contains(&Finding::PaginationBroken {
            from: 1,
            to: 3,
            index: 1
        }));

        // …including that a meter does not run backwards.
        let texts = vec![fiscal(1, "129.500"), fiscal(2, "100.000")];
        assert!(
            validate(&parse_all(&texts))
                .findings()
                .iter()
                .any(|f| matches!(f, Finding::MeterWentBackwards { .. }))
        );
    }

    #[test]
    fn a_transaction_sequence_is_still_judged_as_one() {
        let texts = vec![record(1, "B", "10.000", ""), record(2, "E", "12.500", "")];
        assert_eq!(
            validate(&parse_all(&texts)).kind(),
            SequenceKind::Transaction
        );
    }

    #[test]
    #[cfg(feature = "serde")]
    fn a_report_serialises_and_the_quantities_stay_exact() {
        let texts = vec![record(1, "B", "10.000", ""), record(2, "E", "12.500", "")];
        let json = serde_json::to_string(&validate(&parse_all(&texts))).unwrap();
        // Strings, so no consumer's `f64` can round a kilowatt-hour.
        assert!(json.contains(r#""delta":"2.500""#), "{json}");
        assert!(json.contains(r#""kind":"Transaction""#), "{json}");
        assert!(json.contains(r#""worst_clock":"S""#), "{json}");

        let texts = vec![record(1, "B", "10.000", ""), record(3, "E", "12.500", "")];
        let json = serde_json::to_string(&validate(&parse_all(&texts))).unwrap();
        // …and a finding names itself in a way another tool can match on.
        assert!(json.contains(r#""finding":"PaginationBroken""#), "{json}");
    }

    #[test]
    fn an_empty_sequence_says_so() {
        assert_eq!(validate(&[]).findings(), &[Finding::Empty]);
    }

    #[test]
    #[cfg(feature = "curve-p256")]
    fn the_verified_entry_point_runs_the_same_rules() {
        use crate as ocmf_self;
        use ocmf_self::sign::{ReadingSpec, RecordBuilder, Secp256r1Signer, Signer};

        let signer = Secp256r1Signer::from_bytes(&[3u8; 32]).unwrap();
        let key = signer.public_key().unwrap();
        let at =
            |s: &str| crate::OcmfTime::parse(s, &crate::Location::at(0), &mut Vec::new()).unwrap();
        let one = |page: u64, marker: TransactionMarker, value: &str| {
            RecordBuilder::new()
                .gateway("ocmf", "GW-1", "0.1.0")
                .pagination(crate::Pagination::transaction(page))
                .meter_serial("METER-1")
                .identification(
                    true,
                    crate::IdentificationLevel::Verified,
                    Vec::new(),
                    crate::IdentificationType::None,
                    "",
                )
                .reading(
                    ReadingSpec::new(
                        at("2024-03-01T08:00:00,000+0100 S"),
                        Decimal::from_str_exact(value).unwrap(),
                        "01-00:B1.08.00*FF",
                        crate::Unit::KWh,
                    )
                    .transaction(marker),
                )
                .sign(&signer)
                .unwrap()
        };
        let bufs = [
            one(1, TransactionMarker::Begin, "10.000"),
            one(2, TransactionMarker::End, "12.500"),
        ];
        let records: Vec<_> = bufs.iter().map(|b| b.record().unwrap()).collect();
        let verified: Vec<_> = records
            .iter()
            .map(|r| crate::verify(r, &key).expect("this crate signed it"))
            .collect();

        let report = validate_verified(&verified);
        assert!(report.is_clean(), "{:?}", report.findings());
        assert_eq!(report.totals()[0].delta.to_string(), "2.500");
        assert_eq!(
            report.findings(),
            validate(&records).findings(),
            "the same rules, whatever the caller holds"
        );
    }
}
