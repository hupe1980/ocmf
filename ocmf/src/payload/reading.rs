//! `RD`: readings, and the carry-forward rule.
//!
//! > "For the readings, fields that have an identical value to the previous
//! > reading are omitted. However, this only applies within a signed record."
//! > `[OCMF Tab. 7 preamble]`
//!
//! - `TM`, `TX`, `RT`, `EF` and `ST` carry forward. An omitted `EF` means
//!   *unchanged*: a fault stays flagged until a reading clears it.
//! - `RI` and `RU` carry together or not at all; the table calls them a group.
//! - `RV` and `CL` never carry. An absent `RV` may mean "same value" or "no
//!   value, only an error", so it stays `None`.
//! - A field that is present and unreadable, or written twice, was not omitted.
//!   Nothing carries into it, [`Reading::doubtful`] names it, and the reading is
//!   not billable.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use crate::deviation::{Deviation, DeviationKind, Location};
use crate::json::Object;
use crate::number::Number;
use crate::obis::ObisCode;
use crate::time::OcmfTime;

use super::tables::{CurrentType, ErrorFlags, MeterState, TransactionMarker, Unit};

/// Which fields a reading wrote for itself, as opposed to inheriting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Explicit(u16);

impl Explicit {
    /// `TM` was written.
    pub const TIME: Self = Self(1 << 0);
    /// `TX` was written.
    pub const TRANSACTION: Self = Self(1 << 1);
    /// `RV` was written.
    pub const VALUE: Self = Self(1 << 2);
    /// `RI` was written.
    pub const OBIS: Self = Self(1 << 3);
    /// `RU` was written.
    pub const UNIT: Self = Self(1 << 4);
    /// `RT` was written.
    pub const CURRENT_TYPE: Self = Self(1 << 5);
    /// `CL` was written.
    pub const CUMULATED_LOSS: Self = Self(1 << 6);
    /// `EF` was written.
    pub const ERROR_FLAGS: Self = Self(1 << 7);
    /// `ST` was written.
    pub const STATE: Self = Self(1 << 8);

    /// Every flag, with the OCMF key it stands for, in `[OCMF Tab. 7]` order.
    pub const ALL: [(Self, &'static str); 9] = [
        (Self::TIME, "TM"),
        (Self::TRANSACTION, "TX"),
        (Self::VALUE, "RV"),
        (Self::OBIS, "RI"),
        (Self::UNIT, "RU"),
        (Self::CURRENT_TYPE, "RT"),
        (Self::CUMULATED_LOSS, "CL"),
        (Self::ERROR_FLAGS, "EF"),
        (Self::STATE, "ST"),
    ];

    /// Whether all of `other`'s bits are set.
    #[must_use]
    pub const fn has(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The OCMF keys this reading wrote for itself, in table order.
    ///
    /// The complement is what it inherited from the reading before it — which
    /// is why a record's readings cannot be read independently of one another.
    pub fn fields(self) -> impl Iterator<Item = &'static str> {
        Self::ALL
            .into_iter()
            .filter(move |(bit, _)| self.has(*bit))
            .map(|(_, name)| name)
    }

    /// Whether no flag is set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Which of the table's keys `obj` writes, and which it writes twice.
    fn written(obj: &Object<'_>) -> (Self, Self) {
        let (mut once, mut again) = (Self::default(), Self::default());
        for (key, _) in &obj.members {
            // One `match` a key: this runs for every field of every reading, and
            // walking `ALL` here cost a third of the parse.
            let flag = match &*key.decode() {
                "TM" => Self::TIME,
                "TX" => Self::TRANSACTION,
                "RV" => Self::VALUE,
                "RI" => Self::OBIS,
                "RU" => Self::UNIT,
                "RT" => Self::CURRENT_TYPE,
                "CL" => Self::CUMULATED_LOSS,
                "EF" => Self::ERROR_FLAGS,
                "ST" => Self::STATE,
                _ => continue,
            };
            if once.has(flag) {
                again = again.with(flag);
            }
            once = once.with(flag);
        }
        (once, again)
    }
}

/// One reading, with carry-forward already resolved.
///
/// Every accessor answers what the reading *means*; [`Reading::explicit`] says
/// what it *wrote*.
#[derive(Debug, Clone)]
pub struct Reading<'a> {
    time: Option<OcmfTime>,
    transaction: Option<TransactionMarker>,
    value: Option<Number<'a>>,
    obis: Option<ObisCode<'a>>,
    unit: Option<Unit<'a>>,
    current_type: Option<CurrentType<'a>>,
    cumulated_loss: Option<Number<'a>>,
    error_flags: ErrorFlags<'a>,
    state: Option<MeterState>,
    explicit: Explicit,
    doubtful: Explicit,
    object: Object<'a>,
}

impl<'a> Reading<'a> {
    /// `TM` — the instant and the clock's synchronisation state.
    #[must_use]
    pub const fn time(&self) -> Option<OcmfTime> {
        self.time
    }

    /// `TX` — where this reading sits in a transaction. `None` means the record
    /// has no transaction reference at all (fiscal metering).
    #[must_use]
    pub const fn transaction(&self) -> Option<TransactionMarker> {
        self.transaction
    }

    /// `RV` — the reading. `None` when the reading reports only an event.
    #[must_use]
    pub const fn value(&self) -> Option<&Number<'a>> {
        self.value.as_ref()
    }

    /// `RI` — which register was read.
    #[must_use]
    pub const fn obis(&self) -> Option<&ObisCode<'a>> {
        self.obis.as_ref()
    }

    /// `RU` — the unit of [`Self::value`].
    #[must_use]
    pub const fn unit(&self) -> Option<Unit<'a>> {
        self.unit
    }

    /// `RT` — alternating or direct current. No default is defined.
    #[must_use]
    pub const fn current_type(&self) -> Option<CurrentType<'a>> {
        self.current_type
    }

    /// `CL` — cumulated cable loss withdrawn from this reading, in the same
    /// unit as `RV`.
    #[must_use]
    pub const fn cumulated_loss(&self) -> Option<&Number<'a>> {
        self.cumulated_loss.as_ref()
    }

    /// `EF` — which quantities an error has made unusable.
    #[must_use]
    pub const fn error_flags(&self) -> &ErrorFlags<'a> {
        &self.error_flags
    }

    /// `ST` — the state of the meter.
    #[must_use]
    pub const fn state(&self) -> Option<MeterState> {
        self.state
    }

    /// Which fields this reading wrote rather than inherited, readable or not.
    #[must_use]
    pub const fn explicit(&self) -> Explicit {
        self.explicit
    }

    /// Which fields were written and cannot be relied on: their value was
    /// unreadable, or the key appeared more than once.
    ///
    /// An unreadable field is absent from the accessors above; it never shows
    /// the previous reading's value. Doubt carries forward with the field: a
    /// reading that omits `ST` after one whose `ST` was unreadable has not said
    /// that the meter is fine.
    #[must_use]
    pub const fn doubtful(&self) -> Explicit {
        self.doubtful
    }

    /// The reading's own JSON, for reproduction and vendor extensions.
    #[must_use]
    pub const fn object(&self) -> &Object<'a> {
        &self.object
    }

    /// Whether this reading may contribute to a bill: the meter was good, no
    /// error flag is set, there is a value in an energy unit, and no field is
    /// [doubtful](Self::doubtful).
    ///
    /// This is a *necessary* condition, never a sufficient one — whether the
    /// session may be billed is a question for the chain, the key registry and
    /// the law, not for one reading.
    #[must_use]
    pub fn is_billable(&self) -> bool {
        self.state.is_some_and(MeterState::is_ok)
            && !self.error_flags.any()
            && self.doubtful.is_empty()
            && self.value.is_some()
            && self.unit.is_some_and(|u| u.is_energy())
    }

    /// Keys `[OCMF Tab. 7]` defines for a reading.
    pub const KNOWN_KEYS: [&'static str; 9] =
        ["TM", "TX", "RV", "RI", "RU", "RT", "CL", "EF", "ST"];
}

/// Reports a reading field whose value the closed table does not define —
/// with the value, because "not one the table defines" is half a sentence.
fn report_undefined(
    defined: bool,
    field: &str,
    at: usize,
    index: usize,
    value: &str,
    dev: &mut Vec<Deviation>,
) {
    if !defined {
        dev.push(Deviation::with_value(
            DeviationKind::UndefinedTableValue,
            Location::reading(at, index, field),
            value,
        ));
    }
}

/// Reads a reading field the tables type as a scalar.
///
/// The same leniency the payload's top level applies: a number or a
/// boolean where a string belongs is read as the literal text it was written
/// with and reported; a structure has no text to take, so the field is dropped
/// and reported. Neither costs the record.
fn scalar<'a>(
    obj: &Object<'a>,
    key: &'static str,
    index: usize,
    dev: &mut Vec<Deviation>,
) -> Option<Scalar<'a>> {
    match obj.get(key)? {
        crate::json::Value::Str(s) => Some((s.decode(), s.as_raw(), s.span().start)),
        crate::json::Value::Number(n) => {
            dev.push(Deviation::new(
                DeviationKind::ScalarFieldNotAString,
                Location::reading(n.span().start, index, key),
            ));
            Some((Cow::Borrowed(n.as_str()), n.as_str(), n.span().start))
        }
        crate::json::Value::Bool(b, span) => {
            let literal = if *b { "true" } else { "false" };
            dev.push(Deviation::new(
                DeviationKind::ScalarFieldNotAString,
                Location::reading(span.start, index, key),
            ));
            Some((Cow::Borrowed(literal), literal, span.start))
        }
        other => {
            dev.push(Deviation::with_value(
                DeviationKind::FieldTypeMismatch,
                Location::reading(other.span().start, index, key),
                other.kind(),
            ));
            None
        }
    }
}

/// The decoded value of a scalar field, its source text, and where it sits.
type Scalar<'a> = (Cow<'a, str>, &'a str, usize);

/// Reads a numeric reading field, reporting a value no exact decimal can hold.
fn number<'a>(
    obj: &Object<'a>,
    key: &'static str,
    index: usize,
    dev: &mut Vec<Deviation>,
) -> Option<Number<'a>> {
    let v = obj.get(key)?;
    match Number::from_value(v) {
        Ok(n) => Some(n),
        Err(text) => {
            dev.push(Deviation::with_value(
                DeviationKind::NumberUnrepresentable,
                Location::reading(v.span().start, index, key),
                text,
            ));
            None
        }
    }
}

/// Reads `RD` and resolves carry-forward across the array.
#[allow(clippy::too_many_lines, reason = "one block per field of Table 7")]
pub(crate) fn parse_readings<'a>(
    array: crate::json::Array<'a>,
    dev: &mut Vec<Deviation>,
) -> Vec<Reading<'a>> {
    let mut out: Vec<Reading<'a>> = Vec::with_capacity(array.items.len());

    for (index, item) in array.items.into_iter().enumerate() {
        let obj = match item {
            crate::json::Value::Object(o) => o,
            other => {
                // Not a reading, and nothing in it to read. The array keeps its
                // place in the record and the record keeps its signature.
                dev.push(Deviation::with_value(
                    DeviationKind::FieldTypeMismatch,
                    Location::named(other.span().start, &alloc::format!("RD[{index}]")),
                    other.kind(),
                ));
                continue;
            }
        };
        let (explicit, repeated) = Explicit::written(&obj);

        let mut time = None;
        if let Some((decoded, _, at)) = scalar(&obj, "TM", index, dev) {
            let loc = Location::reading(at, index, "TM");
            time = OcmfTime::parse(&decoded, &loc, dev);
            if time.is_none() {
                dev.push(Deviation::with_value(
                    DeviationKind::TimeMalformed,
                    loc,
                    &decoded,
                ));
            }
        }

        let transaction = scalar(&obj, "TX", index, dev).map(|(decoded, _, at)| {
            let marker = TransactionMarker::parse(&decoded);
            report_undefined(marker.is_defined(), "TX", at, index, &decoded, dev);
            marker
        });

        let mut value = None;
        if let Some(v) = obj.get("RV") {
            if v.as_str().is_some() {
                dev.push(Deviation::new(
                    DeviationKind::RvIsString,
                    Location::reading(v.span().start, index, "RV"),
                ));
            }
            value = number(&obj, "RV", index, dev);
        }

        let mut obis = None;
        if let Some((decoded, _, at)) = scalar(&obj, "RI", index, dev) {
            let loc = Location::reading(at, index, "RI");
            let text = decoded.clone();
            obis = ObisCode::parse_cow(decoded);
            match &obis {
                Some(code) if !code.is_canonical() => dev.push(Deviation::with_value(
                    DeviationKind::ObisNonCanonical,
                    loc,
                    &text,
                )),
                Some(_) => {}
                None => dev.push(Deviation::with_value(
                    DeviationKind::ObisMalformed,
                    loc,
                    &text,
                )),
            }
        }

        // Matched on the decoded value: `"\u006bWh"` is a lawful spelling of
        // `"kWh"`, and reading it as an unknown unit would make a lawful
        // reading silently unbillable.
        let unit = scalar(&obj, "RU", index, dev).map(|(decoded, raw, at)| {
            let unit = Unit::from_parts(&decoded, raw);
            report_undefined(unit.is_defined(), "RU", at, index, &decoded, dev);
            unit
        });

        let current_type = scalar(&obj, "RT", index, dev).map(|(decoded, raw, at)| {
            let current = CurrentType::from_parts(&decoded, raw);
            report_undefined(current.is_defined(), "RT", at, index, &decoded, dev);
            current
        });

        let cumulated_loss = number(&obj, "CL", index, dev);

        let error_flags = match scalar(&obj, "EF", index, dev) {
            Some((decoded, _, at)) => {
                // The *decoded* value, like every other closed table: `"\u0045"`
                // is a lawful spelling of `"E"`, and a reader that compared the
                // source bytes would report the station's own energy fault as an
                // unknown flag character.
                let flags = ErrorFlags::new(decoded);
                report_undefined(
                    flags.undefined().next().is_none(),
                    "EF",
                    at,
                    index,
                    flags.as_str(),
                    dev,
                );
                Some(flags)
            }
            None => None,
        };

        let state = scalar(&obj, "ST", index, dev).map(|(decoded, _, at)| {
            let state = MeterState::parse(&decoded);
            report_undefined(state.is_defined(), "ST", at, index, &decoded, dev);
            state
        });

        // Vendor extensions inside a reading: the specification reserves
        // extension initials only at the payload's top level, yet this is
        // where they occur in the field (LEM's `UC`, others' `XI`/`XT`/`EI`).
        for (k, _) in obj.extras(&Reading::KNOWN_KEYS) {
            let name = k.decode();
            dev.push(Deviation::with_value(
                DeviationKind::ExtensionInsideReading,
                Location::reading(k.span().start, index, &name),
                &name,
            ));
        }

        // ── Carry-forward: for what was omitted, and only for that ─────────
        let previous = out.last();
        let inherits = |field: Explicit| previous.filter(|_| !explicit.has(field));
        // `RI` and `RU` are a group: carried together or not at all.
        let group = Explicit::OBIS.with(Explicit::UNIT);
        let group_omitted = !explicit.has(Explicit::OBIS) && !explicit.has(Explicit::UNIT);
        if previous.is_some() {
            for (omitted, field) in [
                (!explicit.has(Explicit::TIME), "TM"),
                (group_omitted, "RU"),
                (!explicit.has(Explicit::STATE), "ST"),
            ] {
                if omitted {
                    dev.push(Deviation::new(
                        DeviationKind::CarriedForwardMandatoryField,
                        Location::reading(obj.span().start, index, field),
                    ));
                }
            }
        }
        let (obis, unit) = match previous {
            Some(p) if group_omitted => (p.obis.clone(), p.unit),
            _ => (obis, unit),
        };

        let mut doubtful = repeated;
        for (field, readable) in [
            (Explicit::TIME, time.is_some()),
            (Explicit::TRANSACTION, transaction.is_some()),
            (Explicit::VALUE, value.is_some()),
            (Explicit::OBIS, obis.is_some()),
            (Explicit::UNIT, unit.is_some()),
            (Explicit::CURRENT_TYPE, current_type.is_some()),
            (Explicit::CUMULATED_LOSS, cumulated_loss.is_some()),
            (Explicit::ERROR_FLAGS, error_flags.is_some()),
            (Explicit::STATE, state.is_some()),
        ] {
            if explicit.has(field) && !readable {
                doubtful = doubtful.with(field);
            }
        }
        if let Some(p) = previous {
            // `RV` and `CL` do not carry, so neither does doubt about them.
            let mut kept = explicit
                .with(Explicit::VALUE)
                .with(Explicit::CUMULATED_LOSS);
            if !group_omitted {
                kept = kept.with(group);
            }
            doubtful = doubtful.with(p.doubtful.without(kept));
        }

        // …and after resolution, the fields `[OCMF Tab. 7]` marks `1..1` must
        // actually have a value. Carry-forward makes them optional *on the
        // wire*, not optional in the record: a first reading with no `TM` has
        // nothing to inherit and nothing to report a time from.
        let resolved_time = time.or_else(|| inherits(Explicit::TIME)?.time);
        let resolved_state = state.or_else(|| inherits(Explicit::STATE)?.state);
        let mut missing = |field: &str| {
            dev.push(Deviation::new(
                DeviationKind::MandatoryReadingFieldMissing,
                Location::reading(obj.span().start, index, field),
            ));
        };
        if resolved_time.is_none() {
            missing("TM");
        }
        if resolved_state.is_none() {
            missing("ST");
        }
        // The table's exemption — "can be omitted if only the occurrence of an
        // error condition (event) … is to be indicated" — is an exemption for a
        // reading with no value. A value with no unit is not a quantity.
        if value.is_some() && unit.is_none() {
            missing("RU");
        }

        out.push(Reading {
            time: resolved_time,
            transaction: transaction.or_else(|| inherits(Explicit::TRANSACTION)?.transaction),
            value,
            obis,
            unit,
            current_type: current_type.or_else(|| inherits(Explicit::CURRENT_TYPE)?.current_type),
            cumulated_loss,
            error_flags: error_flags
                .or_else(|| Some(inherits(Explicit::ERROR_FLAGS)?.error_flags.clone()))
                .unwrap_or_default(),
            state: resolved_state,
            explicit,
            doubtful,
            object: obj,
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{Value, parse_value};
    use crate::limits::Limits;
    use alloc::vec;

    fn readings(src: &str) -> (Vec<Reading<'_>>, Vec<Deviation>) {
        let mut dev = vec![];
        let v = parse_value(src, 0, &Limits::DEFAULT, &mut dev).unwrap();
        let Value::Array(a) = v else {
            panic!("not an array")
        };
        let r = parse_readings(a, &mut dev);
        (r, dev)
    }

    /// The LEM DCBM shape, verbatim from the reference corpus.
    const LEM: &str = r#"[
        {"TM":"2021-10-06T13:13:56,000+0200 R","TX":"B","RV":57.584,"RI":"1-0:1.8.0","RU":"kWh","RT":"DC","EF":"","ST":"G"},
        {"RV":4.405,"RI":"1-0:2.8.0","RU":"kWh","ST":"G"},
        {"TM":"2021-10-06T13:15:13,000+0200 R","TX":"E","RV":58.685,"RI":"1-0:1.8.0","RU":"kWh","ST":"G"},
        {"RV":4.405,"RI":"1-0:2.8.0","RU":"kWh","ST":"G"}
    ]"#;

    #[test]
    fn time_and_transaction_carry_forward() {
        let (r, _) = readings(LEM);
        assert!(r[1].explicit().has(Explicit::VALUE));
        assert!(!r[1].explicit().has(Explicit::TIME));
        assert_eq!(r[1].time(), r[0].time(), "TM carried");
        assert_eq!(r[1].transaction(), Some(TransactionMarker::Begin));
        assert_eq!(r[3].transaction(), Some(TransactionMarker::End));
    }

    #[test]
    fn current_type_carries_but_the_register_does_not() {
        let (r, _) = readings(LEM);
        assert_eq!(r[1].current_type(), Some(CurrentType::Dc), "RT carried");
        assert_eq!(r[1].obis().unwrap().as_str(), "1-0:2.8.0", "RI is its own");
    }

    #[test]
    fn a_carried_mandatory_field_is_reported() {
        let (_, dev) = readings(LEM);
        assert!(
            dev.iter()
                .any(|d| d.kind == DeviationKind::CarriedForwardMandatoryField),
            "TM was carried and that is worth saying"
        );
    }

    #[test]
    fn error_flags_carry_forward_so_a_fault_is_not_cleared_by_omission() {
        let (r, _) = readings(
            r#"[
                {"TM":"2021-10-06T13:13:56,000+0200 R","TX":"B","RV":1,"RI":"1-0:1.8.0","RU":"kWh","EF":"E","ST":"G"},
                {"RV":2}
            ]"#,
        );
        assert!(r[1].error_flags().energy_unusable(), "the fault carries");
        assert!(!r[1].is_billable());
    }

    /// A complete, healthy reading; `{}` in the tests below follows it.
    const GOOD: &str = r#"{"TM":"2024-03-01T08:00:00,000+0100 S","TX":"B","RV":1,"RI":"1-0:1.8.0","RU":"kWh","RT":"DC","EF":"","ST":"G"}"#;

    #[test]
    fn a_field_nobody_can_read_does_not_show_the_previous_value() {
        for (field, written) in [
            ("TM", r#""TM":"yesterday""#),
            ("TM", r#""TM":null"#),
            ("TX", r#""TX":["E"]"#),
            ("RV", r#""RV":null"#),
            ("RI", r#""RI":"no code""#),
            ("RU", r#""RU":{}"#),
            ("RT", r#""RT":null"#),
            ("CL", r#""CL":"much""#),
            ("EF", r#""EF":["E"]"#),
            ("ST", r#""ST":null"#),
        ] {
            let base = if field == "RV" { "" } else { r#""RV":2,"# };
            let src = alloc::format!(r#"[{GOOD},{{{base}{written}}},{{"RV":3}}]"#);
            let (r, _) = readings(&src);
            let named: Vec<_> = r[1].doubtful().fields().collect();
            assert_eq!(named, [field], "{written}");
            assert!(!r[1].is_billable(), "{written}");
            assert!(r[1].explicit().has(r[1].doubtful()), "it was written");
            let shown = match field {
                "TM" => r[1].time().is_some(),
                "TX" => r[1].transaction().is_some(),
                "RV" => r[1].value().is_some(),
                "RI" => r[1].obis().is_some(),
                "RU" => r[1].unit().is_some(),
                "RT" => r[1].current_type().is_some(),
                "CL" => r[1].cumulated_loss().is_some(),
                "ST" => r[1].state().is_some(),
                _ => false,
            };
            assert!(!shown, "{written} must not show the value before it");
            // The third reading omits the field, so it inherits the doubt. The
            // two value fields do not carry, and neither does doubt about them.
            let carries = !matches!(field, "RV" | "CL");
            assert_eq!(!r[2].doubtful().is_empty(), carries, "{written}");
        }
    }

    #[test]
    fn writing_the_field_again_ends_the_doubt() {
        let src = alloc::format!(r#"[{GOOD},{{"RV":2,"ST":null}},{{"RV":3,"ST":"G"}}]"#);
        let (r, _) = readings(&src);
        assert!(!r[1].is_billable());
        assert!(r[2].is_billable());
    }

    #[test]
    fn a_field_written_twice_is_two_statements_and_not_billable() {
        let twice = GOOD.replace(r#""RV":1"#, r#""RV":1,"RV":100"#);
        let src = alloc::format!("[{twice}]");
        let (r, dev) = readings(&src);
        assert_eq!(r[0].value().unwrap().as_str(), "100", "the last, as Gson");
        assert_eq!(r[0].doubtful().fields().collect::<Vec<_>>(), ["RV"]);
        assert!(!r[0].is_billable());
        assert!(dev.iter().any(|d| d.kind == DeviationKind::DuplicateKey));

        let reading = GOOD.replace("1-0:1.8.0", "01-00:B1.08.00*FF");
        let twice = reading.replace(r#""RV":1"#, r#""RV":1,"RV":100"#);
        let strict = |reading: &str| {
            let text = alloc::format!(
                r#"OCMF|{{"FV":"1.0","PG":"T1","MS":"M-1","IS":false,"IL":"NONE","IF":[],"IT":"NONE","ID":"","RD":[{reading}]}}|{{"SD":"00"}}"#
            );
            crate::Record::parse_with(&text, crate::Profile::Strict, &crate::Limits::default())
                .map(|_| ())
        };
        strict(&reading).unwrap();
        assert!(strict(&twice).is_err(), "the strict profile refuses it");
    }

    #[test]
    fn a_mandatory_field_with_nothing_to_carry_from_is_reported() {
        // Carry-forward makes `TM` and `ST` optional *on the wire*, not
        // optional in the record. The first reading has nothing to inherit.
        let (r, dev) = readings(r#"[{"TX":"B","RV":1,"RI":"1-0:1.8.0","RU":"kWh"}]"#);
        assert!(r[0].time().is_none() && r[0].state().is_none());
        let missing: Vec<_> = dev
            .iter()
            .filter(|d| d.kind == DeviationKind::MandatoryReadingFieldMissing)
            .filter_map(|d| d.at.path.clone())
            .collect();
        assert_eq!(missing, ["RD[0].TM", "RD[0].ST"]);
        assert!(!r[0].is_billable());

        // A value with no unit is not a quantity, whatever the event exemption
        // says about readings that carry no value at all.
        let (_, dev) =
            readings(r#"[{"TM":"2024-03-01T08:00:00,000+0100 S","TX":"B","RV":1,"ST":"G"}]"#);
        assert!(
            dev.iter()
                .any(|d| d.kind == DeviationKind::MandatoryReadingFieldMissing
                    && d.at.path.as_deref() == Some("RD[0].RU"))
        );

        // …and an event-only reading, which the table exempts, is clean.
        let (_, dev) =
            readings(r#"[{"TM":"2024-03-01T08:00:00,000+0100 S","TX":"X","EF":"E","ST":"F"}]"#);
        assert!(
            !dev.iter()
                .any(|d| d.kind == DeviationKind::MandatoryReadingFieldMissing),
            "{dev:?}"
        );
    }

    #[test]
    fn an_omitted_ef_on_the_first_reading_is_genuinely_no_flags() {
        let (r, _) = readings(
            r#"[{"TM":"2021-10-06T13:13:56,000+0200 S","TX":"B","RV":1,"RI":"1-0:1.8.0","RU":"kWh","ST":"G"}]"#,
        );
        assert!(!r[0].error_flags().any());
        assert!(r[0].is_billable());
    }

    #[test]
    fn a_value_never_carries_because_an_omitted_rv_may_mean_an_event() {
        let (r, _) = readings(
            r#"[
                {"TM":"2021-10-06T13:13:56,000+0200 S","TX":"B","RV":1,"RI":"1-0:1.8.0","RU":"kWh","ST":"G"},
                {"TX":"X","EF":"E","ST":"F"}
            ]"#,
        );
        assert!(r[1].value().is_none(), "an event reading has no value");
        assert!(!r[1].is_billable());
    }

    #[test]
    fn an_escaped_unit_is_still_the_unit_it_spells() {
        // `\u006bWh` is `kWh`. Comparing the raw text would make this reading
        // carry an unknown unit — and an unknown unit is not energy, so a
        // lawful reading would quietly stop being billable.
        let (r, _) = readings(
            r#"[{"TM":"2024-03-01T08:00:00,000+0100 S","TX":"B","RV":1,"RI":"1-b:1.8.0","RU":"\u006bWh","RT":"\u0044C","EF":"","ST":"G"}]"#,
        );
        assert_eq!(r[0].unit(), Some(Unit::KWh));
        assert_eq!(r[0].current_type(), Some(CurrentType::Dc));
        assert!(r[0].is_billable());
    }

    #[test]
    fn a_quoted_reading_value_parses_and_is_reported() {
        let (r, dev) = readings(
            r#"[{"TM":"2023-06-27T18:02:28,000+0200 I","TX":"B","RV":"00000000.000","RI":"1-b:1.8.e","RU":"kWh","ST":"G"}]"#,
        );
        assert!(r[0].value().unwrap().was_quoted());
        assert!(dev.iter().any(|d| d.kind == DeviationKind::RvIsString));
    }

    #[test]
    fn a_vendor_extension_inside_a_reading_is_reported_and_kept() {
        let (r, dev) = readings(
            r#"[{"TM":"2021-10-06T13:13:56,000+0200 R","TX":"B","RV":1,"RI":"1-0:1.8.0","RU":"kWh","ST":"G","UC":{"UN":"No_Comp","UI":2,"UR":0}}]"#,
        );
        assert!(
            dev.iter()
                .any(|d| d.kind == DeviationKind::ExtensionInsideReading)
        );
        assert!(
            r[0].object().contains("UC"),
            "and it survives in the object"
        );
    }
}
