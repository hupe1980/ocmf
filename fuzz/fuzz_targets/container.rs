#![no_main]
//! The transparency container: reading is total, what was read survives being
//! written and read again, and any text goes through unchanged or is refused.
use libfuzzer_sys::fuzz_target;
use ocmf::xml::{ValueEntry, Values, XmlError};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(values) = Values::parse(text) {
        match values.to_xml() {
            Ok(xml) => assert_eq!(
                Values::parse(&xml).expect("our own output reads back"),
                values
            ),
            Err(e) => assert!(matches!(e, XmlError::Unrepresentable { .. }), "{e}"),
        }
    }
    let one = Values {
        entries: vec![ValueEntry {
            signed_data: text.into(),
            ..ValueEntry::default()
        }],
    };
    if let Ok(xml) = one.to_xml() {
        assert_eq!(Values::parse(&xml).expect("our own output reads back"), one);
    }
});
