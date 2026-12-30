#![no_main]
//! Parsing is total: any byte string in, a `Result` out, never a panic and
//! never an unbounded allocation. The same holds for the session rules.
use libfuzzer_sys::fuzz_target;
use ocmf::{Limits, Profile, Record};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    for profile in [Profile::Interop, Profile::Reference, Profile::Strict] {
        let Ok(record) = Record::parse_with(text, profile, &Limits::DEFAULT) else {
            continue;
        };
        // Everything computed from a record is total as well, and a total is
        // the exact difference or it is absent.
        for series in record.payload().by_register() {
            let _ = series.delta();
        }
        let _ = record.summary();
        let report = ocmf::session::validate(&[record.clone(), record]);
        for t in report.totals() {
            assert_eq!(t.begin.checked_add(t.delta), Some(t.end));
        }
    }
});
