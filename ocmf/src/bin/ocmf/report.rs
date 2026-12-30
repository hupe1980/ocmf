//! `explain`: a record in words, and every departure it makes.

use ocmf::{Record, SignatureAlgorithm};

use crate::term::line;

/// Prints the whole report.
pub fn print(label: &str, record: &Record<'_>) {
    line!("{label}");
    fields(record);
    extensions(record);
    readings(record);
    deviations(record);
    line!("");
}

/// One aligned `label  value` line.
fn row(label: &str, value: impl std::fmt::Display) {
    line!("  {label:<16} {value}");
}

/// The value, or what to show where there is none.
fn or<T: ToString>(value: Option<T>, absent: &str) -> String {
    value.map_or_else(|| absent.to_string(), |v| v.to_string())
}

fn fields(record: &Record<'_>) {
    let p = record.payload();
    row("format version", or(p.format_version(), "-"));
    row(
        "gateway",
        format!(
            "{} / {} / {}",
            or(p.gateway_id(), "-"),
            or(p.gateway_serial(), "-"),
            or(p.gateway_version(), "-")
        ),
    );
    row(
        "meter",
        format!(
            "{} {} serial {} fw {}",
            or(p.meter_vendor(), "-"),
            or(p.meter_model(), "-"),
            or(p.meter_serial(), "(absent)"),
            or(p.meter_firmware(), "-")
        ),
    );
    row("pagination", or(p.pagination(), "(unreadable)"));
    if let Some(cf) = p.charge_controller_firmware() {
        row("controller fw", cf);
    }
    if let Some(kind) = p.charge_point_id_type() {
        row(
            "charge point",
            format!("{kind} {}", or(p.charge_point_id(), "-")),
        );
    }
    if let Some(assigned) = p.identification_status() {
        let flags: Vec<&str> = p
            .identification_flags()
            .unwrap_or(&[])
            .iter()
            .map(ocmf::IdentificationFlag::as_str)
            .collect();
        let flags = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(" "))
        };
        row(
            "user",
            format!(
                "assigned={assigned} level={} type={} id={}{flags}",
                or(p.identification_level(), "-"),
                or(p.identification_type(), "-"),
                or(p.identification_data(), "-"),
            ),
        );
    }
    if let Some(tt) = p.tariff_text() {
        row("tariff", format!("\"{tt}\""));
    }
    if let Some(lc) = p.loss_compensation() {
        row(
            "cable loss",
            format!(
                "{} {}{}",
                or(lc.resistance.as_ref().map(ocmf::Number::as_str), "(absent)"),
                or(lc.unit, "(absent)"),
                lc.name
                    .as_deref()
                    .map_or_else(String::new, |n| format!(" ({n})")),
            ),
        );
    }
    let signature = record.signature();
    row(
        "algorithm",
        format!(
            "{}{}",
            signature
                .algorithm()
                .map_or("(not in Tab. 22)", SignatureAlgorithm::as_str),
            if signature.algorithm_was_written() {
                ""
            } else {
                "  (defaulted; SA absent)"
            }
        ),
    );
    row("payload bytes", record.signed_bytes().len());
    if let Some(key) = record.embedded_public_key() {
        row(
            "embedded key",
            format!("{} bytes (withdrawn fourth section)", key.len()),
        );
    }
}

/// The keys the specification does not define.
fn extensions(record: &Record<'_>) {
    let p = record.payload();
    // Vendor extensions sit *inside the signature* and are dropped by every
    // reader that models only the specified extension points.
    let extras: Vec<String> = p
        .object()
        .extras(&ocmf::Payload::KNOWN_KEYS)
        .map(|(k, _)| k.decode().into_owned())
        .chain(p.readings().iter().enumerate().flat_map(|(i, r)| {
            r.object()
                .extras(&ocmf::Reading::KNOWN_KEYS)
                .map(move |(k, _)| format!("RD[{i}].{}", k.decode()))
        }))
        .collect();
    if !extras.is_empty() {
        row("extensions", extras.join(" "));
    }
}

/// One line per reading, saying what it wrote rather than what it means: a
/// reading that inherits from the one before cannot be read on its own, and
/// that is worth seeing.
fn readings(record: &Record<'_>) {
    let p = record.payload();
    row("readings", p.readings().len());
    for (i, r) in p.readings().iter().enumerate() {
        let wrote: Vec<&str> = r.explicit().fields().collect();
        let doubtful: Vec<&str> = r.doubtful().fields().collect();
        let mut notes = String::new();
        if wrote.len() < 9 {
            notes = format!("  (wrote {})", wrote.join(","));
        }
        if !doubtful.is_empty() {
            notes = format!("{notes}  (unreliable: {})", doubtful.join(","));
        }
        line!(
            "    [{i}] {:<30} {:>12} {:<4} {:<20} {}{notes}",
            or(r.time(), "(no TM)"),
            or(r.value().map(ocmf::Number::as_str), "-"),
            or(r.unit(), "-"),
            or(r.obis().map(ocmf::ObisCode::as_str), "-"),
            if r.is_billable() {
                "billable"
            } else {
                "not billable"
            },
        );
    }
    for series in p.by_register() {
        match series.delta() {
            Some(d) => line!(
                "    {:<20} Δ {d} {}",
                series.obis,
                or(series.readings.first().and_then(|r| r.unit()), "-")
            ),
            None => line!("    {:<20} (no begin/end pair)", series.obis),
        }
    }
}

fn deviations(record: &Record<'_>) {
    let all = record.deviations();
    if all.is_empty() {
        row("deviations", "none");
        return;
    }
    let breaches = all.iter().filter(|d| d.is_breach()).count();
    row(
        "deviations",
        format!(
            "{} ({breaches} breach the specification, {} advisory)",
            all.len(),
            all.len() - breaches
        ),
    );
    for d in all {
        line!("    {} {d}", if d.is_breach() { "!" } else { "·" });
    }
}
