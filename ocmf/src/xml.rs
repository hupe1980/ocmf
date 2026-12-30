//! The S.A.F.E. transparency container: the file a driver loads into the
//! Transparenzsoftware to check a bill, as §33 `MessEG` requires them to be able to.
//!
//! ```xml
//! <values>
//!   <value transactionId="1" context="Transaction.Begin">
//!     <signedData format="OCMF" encoding="plain">OCMF|…|…</signedData>
//!     <publicKey encoding="hex">3059 3013 …</publicKey>
//!   </value>
//! </values>
//! ```
//!
//! What goes in comes out unchanged, or not at all. The reader refuses a file it
//! would have to guess about: cut short, an element twice or in the wrong place,
//! an entity nobody defined. The writer refuses a character XML 1.0 cannot carry.
//! Elements the schema does not name are skipped.
//!
//! # Example
//!
//! ```
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! use ocmf::xml::Values;
//! use ocmf::{PublicKey, Record};
//!
//! let text = r#"OCMF|{"FV":"1.0","GI":"KEBA_KCP30","GS":"17619300","GV":"2.8.5","PG":"T32","IS":false,"IL":"NONE","IF":["RFID_NONE","OCPP_NONE","ISO15118_NONE","PLMN_NONE"],"IT":"NONE","ID":"","RD":[{"TM":"2019-08-13T10:03:15,000+0000 I","TX":"B","EF":"","ST":"G","RV":0.2596,"RI":"1-b:1.8.0","RU":"kWh"},{"TM":"2019-08-13T10:03:36,000+0000 R","TX":"E","EF":"","ST":"G","RV":0.2597,"RI":"1-b:1.8.0","RU":"kWh"}]}|{"SD":"304502200E2F107C987A300AC1695CA89EA149A8CDFA16188AF0A33EE64B67964AA943F9022100889A72B6D65364BEA8562E7F6A0253157ACFF84FE4929A93B5964D23C4265699"}"#;
//! let record = Record::parse(text)?;
//! let key = PublicKey::from_text("3059301306072A8648CE3D020106082A8648CE3D030107034200043AEEB45C392357820A58FDFB0857BD77ADA31585C61C430531DFA53B440AFBFDD95AC887C658EA55260F808F55CA948DF235C2108A0D6DC7D4AB1A5E1A7955BE", record.signature().curve())?;
//!
//! let container = Values::from_records([(&record, Some(&key))]);
//! let xml = container.to_xml()?;
//!
//! // A signature is over bytes, so the transport has to be *checked*
//! // transparent rather than assumed to be.
//! let back = Values::parse(&xml)?;
//! assert_eq!(back.entries[0].record()?.signed_bytes(), record.signed_bytes());
//! # Ok(()) }
//! ```

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

use crate::deviation::Profile;
use crate::encoding::hex_encode_upper;
use crate::key::PublicKey;
use crate::limits::Limits;
use crate::record::Record;

/// One `<value>`: a record and, usually, the key to check it with.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ValueEntry {
    /// `@transactionId`.
    pub transaction_id: Option<String>,
    /// `@context`, e.g. `Transaction.Begin`.
    pub context: Option<String>,
    /// `<signedData>` — the OCMF record, verbatim.
    pub signed_data: String,
    /// `<signedData @format>`; `OCMF` for this crate.
    pub format: String,
    /// `<signedData @encoding>`; `plain` for OCMF records.
    pub encoding: String,
    /// `<publicKey>`, as written.
    pub public_key: Option<String>,
    /// `<publicKey @encoding>`; `hex` in practice.
    pub public_key_encoding: Option<String>,
}

impl ValueEntry {
    /// Whether this entry claims to carry an OCMF record as plain text.
    ///
    /// S.A.F.E.'s own files also hold `ISA_EDL_40_P` and `SML_EDL40_P` values. An
    /// absent `format` is `true`; [`Self::record`] then says what it found. Matching
    /// is trimmed and case-insensitive, as in the reference verifier.
    #[must_use]
    pub fn is_ocmf(&self) -> bool {
        let format = self.format.trim();
        let encoding = self.encoding.trim();
        (format.is_empty() || format.eq_ignore_ascii_case(FORMAT_OCMF))
            // An OCMF record is already text, so `plain` is the only encoding
            // that leaves one where this crate can read it.
            && (encoding.is_empty() || encoding.eq_ignore_ascii_case(ENCODING_PLAIN))
    }

    /// The record this entry carries, under [`Profile::Interop`] and the
    /// default [`Limits`].
    ///
    /// # Errors
    ///
    /// [`crate::ParseError`] when the element does not hold a readable record.
    pub fn record(&self) -> Result<Record<'_>, crate::ParseError> {
        Record::parse(&self.signed_data)
    }

    /// The record this entry carries, under an explicit profile and limits.
    ///
    /// # Errors
    ///
    /// As [`Record::parse_with`].
    pub fn record_with(
        &self,
        profile: Profile,
        limits: &Limits,
    ) -> Result<Record<'_>, crate::ParseError> {
        Record::parse_with(&self.signed_data, profile, limits)
    }

    /// The public key this entry carries, if any.
    ///
    /// `hint` supplies the curve for a key that names none — pass
    /// `record.signature().curve()`.
    ///
    /// # Errors
    ///
    /// [`crate::KeyError`] when the element holds something that is not a key.
    pub fn key(&self, hint: Option<crate::Curve>) -> Result<Option<PublicKey>, crate::KeyError> {
        self.public_key
            .as_deref()
            .map(|t| PublicKey::from_text(t, hint))
            .transpose()
    }
}

/// `@context` for the value that opens a transaction, as
/// `Verifier.verifyTransaction` matches it.
pub const CONTEXT_BEGIN: &str = "Transaction.Begin";
/// `@context` for the value that closes one.
pub const CONTEXT_END: &str = "Transaction.End";
/// `<signedData @format>` for this format.
pub const FORMAT_OCMF: &str = "OCMF";
/// `<signedData @encoding>` for an OCMF record, which travels as its own text.
pub const ENCODING_PLAIN: &str = "plain";

/// A `<values>` document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Values {
    /// The entries, in document order.
    pub entries: Vec<ValueEntry>,
}

/// Something wrong with a transparency container.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum XmlError {
    /// The document is not well-formed.
    #[error("malformed XML: {0}")]
    Malformed(String),
    /// The root element is not `<values>`.
    #[error("the root element is `{0}`, expected `values`")]
    WrongRoot(String),
    /// The text holds a character that XML 1.0 cannot carry, not even escaped,
    /// so no container can hold it.
    #[error("XML 1.0 cannot carry the character U+{:04X}", u32::from(*.character))]
    Unrepresentable {
        /// The character.
        character: char,
    },
    /// A [`Limits`] bound was reached.
    #[error("the container exceeds the {limit} limit of {allowed}")]
    LimitExceeded {
        /// Which bound.
        limit: &'static str,
        /// Its value.
        allowed: usize,
    },
}

/// Refuses input past a bound, by name.
fn bound(seen: usize, allowed: usize, limit: &'static str) -> Result<(), XmlError> {
    if seen > allowed {
        return Err(XmlError::LimitExceeded { limit, allowed });
    }
    Ok(())
}

impl Values {
    /// Builds a container from records and their keys.
    ///
    /// # How records become transactions
    ///
    /// The Transparenzsoftware groups values by `transactionId` and requires
    /// exactly one `Transaction.Begin` and one `Transaction.End` in each group.
    /// With an id per record it refuses the file: *"no stop value for
    /// transaction found"*. The grouping here is that of S.A.F.E.'s own files:
    ///
    /// | The record | `transactionId` | `context` | Reference values |
    /// |---|---|---|---:|
    /// | marks a begin **and** an end | none | none | 223 |
    /// | marks a begin only | a new one | `Transaction.Begin` | 9 |
    /// | marks an end only | the open one | `Transaction.End` | 9 |
    /// | marks neither | the open one, if any | none | 22 |
    ///
    /// A record that carries both markers is a whole transaction by itself and
    /// is written as a standalone value — which is what a driver's file looks
    /// like for 223 of the 257 values S.A.F.E. ships. Set the fields on
    /// [`ValueEntry`] directly to say something else.
    #[must_use]
    pub fn from_records<'r>(
        records: impl IntoIterator<Item = (&'r Record<'r>, Option<&'r PublicKey>)>,
    ) -> Self {
        let mut entries = Vec::new();
        let mut open: Option<u64> = None;
        let mut next_id: u64 = 1;

        for (record, key) in records {
            let payload = record.payload();
            let (begins, ends) = (
                payload.marks_transaction_begin(),
                payload.marks_transaction_end(),
            );
            let (transaction_id, context) = match (begins, ends) {
                // A whole transaction in one record: it needs no partner, and
                // giving it an id would make the tool look for one.
                (true, true) => {
                    open = None;
                    (None, None)
                }
                (true, false) => {
                    let id = next_id;
                    next_id += 1;
                    open = Some(id);
                    (Some(id), Some(CONTEXT_BEGIN))
                }
                // An end with nothing open is not half of anything this
                // container can describe, so it is written as it is rather
                // than joined to a transaction that does not exist.
                (false, true) => (open.take(), Some(CONTEXT_END)),
                (false, false) => (open, None),
            };
            entries.push(ValueEntry {
                transaction_id: transaction_id.map(|id| id.to_string()),
                context: context.map(ToString::to_string),
                signed_data: record.as_str().to_string(),
                format: String::from(FORMAT_OCMF),
                encoding: String::from(ENCODING_PLAIN),
                public_key: key.map(|k| hex_encode_upper(&k.to_spki())),
                public_key_encoding: key.map(|_| String::from("hex")),
            });
        }
        Self { entries }
    }

    /// Reads a container under the default [`Limits`].
    ///
    /// # Errors
    ///
    /// [`XmlError`] when the document is malformed, is not a `<values>` file,
    /// or exceeds a bound.
    pub fn parse(xml: &str) -> Result<Self, XmlError> {
        Self::parse_with(xml, &Limits::DEFAULT)
    }

    /// Reads a container under explicit [`Limits`]: `entries` caps the number of
    /// `<value>` elements, `record` the text of each.
    ///
    /// # Errors
    ///
    /// [`XmlError`] when the document is malformed, is not a `<values>` file,
    /// or exceeds a bound.
    pub fn parse_with(xml: &str, limits: &Limits) -> Result<Self, XmlError> {
        let mut reader = Reader::from_str(xml.strip_prefix('\u{FEFF}').unwrap_or(xml));
        // `<x/>` becomes `<x></x>`, so there is one way to open an element.
        reader.config_mut().expand_empty_elements = true;
        let mut parser = Parser {
            limits,
            place: Place::Prolog,
            skipping: 0,
            entry: ValueEntry::default(),
            seen_data: false,
            text: String::new(),
            keep: 0,
            entries: Vec::new(),
        };
        loop {
            match reader
                .read_event()
                .map_err(|e| XmlError::Malformed(e.to_string()))?
            {
                Event::Start(e) => parser.open(&e)?,
                Event::End(_) => parser.close()?,
                Event::Text(t) => parser.push(&t.xml_content(XmlVersion::Implicit1_0), false)?,
                Event::CData(t) => parser.push(&t.xml_content(XmlVersion::Implicit1_0), false)?,
                Event::GeneralRef(e) => {
                    let mut buffer = [0; 4];
                    let character = e
                        .resolve_char_ref()
                        .map_err(|e| XmlError::Malformed(e.to_string()))?;
                    let text = match character {
                        Some(c) if is_xml_char(c) => &*c.encode_utf8(&mut buffer),
                        Some(c) => {
                            return Err(malformed("a reference to a forbidden character", c));
                        }
                        None => quick_xml::escape::resolve_xml_entity(&e)
                            .ok_or_else(|| malformed("an undefined entity", &*e))?,
                    };
                    parser.push(text, true)?;
                }
                Event::Eof => break,
                Event::Empty(_)
                | Event::Decl(_)
                | Event::PI(_)
                | Event::DocType(_)
                | Event::Comment(_) => {}
            }
        }
        match parser.place {
            Place::Epilog => Ok(Self {
                entries: parser.entries,
            }),
            Place::Prolog => Err(XmlError::WrongRoot(String::from("(no element at all)"))),
            _ => Err(XmlError::Malformed(String::from(
                "the document ends inside an element",
            ))),
        }
    }

    /// Writes the container.
    ///
    /// # Errors
    ///
    /// [`XmlError::Unrepresentable`] when a field holds a character XML 1.0
    /// has no way to write, which is most control characters.
    pub fn to_xml(&self) -> Result<String, XmlError> {
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<values>\n");
        for entry in &self.entries {
            open_tag(
                &mut out,
                "  <value",
                &[
                    ("transactionId", entry.transaction_id.as_deref()),
                    ("context", entry.context.as_deref()),
                ],
            )?;
            open_tag(
                &mut out,
                "\n    <signedData",
                &[
                    ("format", Some(&entry.format)),
                    ("encoding", Some(&entry.encoding)),
                ],
            )?;
            escape_into(&mut out, &entry.signed_data, false)?;
            out.push_str("</signedData>");
            if let Some(key) = &entry.public_key {
                open_tag(
                    &mut out,
                    "\n    <publicKey",
                    &[("encoding", entry.public_key_encoding.as_deref())],
                )?;
                escape_into(&mut out, key, false)?;
                out.push_str("</publicKey>");
            }
            out.push_str("\n  </value>\n");
        }
        out.push_str("</values>\n");
        Ok(out)
    }
}

/// Writes `start`, the attributes that have a value, and `>`.
fn open_tag(
    out: &mut String,
    start: &str,
    attributes: &[(&str, Option<&str>)],
) -> Result<(), XmlError> {
    out.push_str(start);
    for (name, value) in attributes {
        if let Some(value) = value {
            out.push(' ');
            out.push_str(name);
            out.push_str("=\"");
            escape_into(out, value, true)?;
            out.push('"');
        }
    }
    out.push('>');
    Ok(())
}

/// Writes text so that every conforming reader gets the same characters back.
///
/// A reader turns a bare carriage return into a line feed, in an attribute
/// every line break and tab into a space, and white space at either end of an
/// element passes for layout. Those are written as references.
fn escape_into(out: &mut String, text: &str, attribute: bool) -> Result<(), XmlError> {
    let last = text.len().saturating_sub(1);
    for (at, character) in text.char_indices() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attribute => out.push_str("&quot;"),
            '\r' => out.push_str("&#13;"),
            ' ' | '\t' | '\n' if at == 0 || at == last || (attribute && character != ' ') => {
                let _ = write!(out, "&#{};", u32::from(character));
            }
            c if is_xml_char(c) => out.push(c),
            character => return Err(XmlError::Unrepresentable { character }),
        }
    }
    Ok(())
}

/// Production 2 of XML 1.0.
const fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{FFFD}' | '\u{10000}'..)
}

/// A well-formedness error with the thing that caused it.
fn malformed(what: &str, found: impl core::fmt::Display) -> XmlError {
    XmlError::Malformed(alloc::format!("{what}: `{found}`"))
}

/// What XML calls white space.
const LAYOUT: [char; 4] = [' ', '\t', '\r', '\n'];

/// Where in the document the reader stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Prolog,
    Values,
    Value,
    Data,
    Key,
    Epilog,
}

/// The reader: one place, and the entry being filled.
///
/// `quick-xml` has already matched every end tag to its start tag.
struct Parser<'l> {
    limits: &'l Limits,
    place: Place,
    /// Depth inside an element this schema does not name.
    skipping: usize,
    entry: ValueEntry,
    seen_data: bool,
    text: String,
    /// Length of `text` up to the last character that came from a reference.
    /// Somebody wrote that one on purpose, so it is never trimmed.
    keep: usize,
    entries: Vec<ValueEntry>,
}

impl Parser<'_> {
    fn open(&mut self, e: &BytesStart<'_>) -> Result<(), XmlError> {
        let name = e.local_name();
        let name: &str = name.as_ref();
        match (self.place, name) {
            (Place::Prolog, "values") => self.place = Place::Values,
            (Place::Prolog, _) => return Err(XmlError::WrongRoot(name.to_string())),
            (Place::Values, "value") if self.skipping == 0 => {
                bound(self.entries.len() + 1, self.limits.entries, "entries")?;
                self.place = Place::Value;
                self.entry = ValueEntry::default();
                self.seen_data = false;
                let entry = &mut self.entry;
                attributes(e, |key, value| match key {
                    "transactionId" => entry.transaction_id = Some(value),
                    "context" => entry.context = Some(value),
                    _ => {}
                })?;
            }
            (Place::Value, "signedData" | "encodedData")
                if self.skipping == 0 && !self.seen_data =>
            {
                self.place = Place::Data;
                self.seen_data = true;
                let entry = &mut self.entry;
                attributes(e, |key, value| match key {
                    "format" => entry.format = value,
                    "encoding" => entry.encoding = value,
                    _ => {}
                })?;
            }
            (Place::Value, "publicKey")
                if self.skipping == 0 && self.entry.public_key.is_none() =>
            {
                self.place = Place::Key;
                let entry = &mut self.entry;
                attributes(e, |key, value| {
                    if key == "encoding" {
                        entry.public_key_encoding = Some(value);
                    }
                })?;
            }
            // Also inside a skipped element: a record there would vanish.
            (_, "values" | "value" | "signedData" | "encodedData" | "publicKey") => {
                return Err(malformed("an element repeated or out of place", name));
            }
            (Place::Values | Place::Value, _) => self.skipping += 1,
            (Place::Data | Place::Key | Place::Epilog, _) => {
                return Err(malformed("an element out of place", name));
            }
        }
        Ok(())
    }

    fn close(&mut self) -> Result<(), XmlError> {
        if self.skipping > 0 {
            self.skipping -= 1;
            return Ok(());
        }
        self.place = match self.place {
            Place::Data => {
                self.entry.signed_data = self.take_text();
                Place::Value
            }
            Place::Key => {
                self.entry.public_key = Some(self.take_text());
                Place::Value
            }
            Place::Value => {
                self.entries.push(core::mem::take(&mut self.entry));
                Place::Values
            }
            Place::Values => Place::Epilog,
            // `quick-xml` refuses an end tag that closes nothing.
            Place::Prolog | Place::Epilog => {
                return Err(XmlError::Malformed(String::from("an unmatched end tag")));
            }
        };
        Ok(())
    }

    /// The element's text without the layout around it: files wrap records in
    /// line breaks and indentation, and neither is part of the record.
    fn take_text(&mut self) -> String {
        let mut text = core::mem::take(&mut self.text);
        text.truncate(text.trim_end_matches(LAYOUT).len().max(self.keep));
        self.keep = 0;
        text
    }

    fn push(&mut self, text: &str, referenced: bool) -> Result<(), XmlError> {
        match self.place {
            Place::Data | Place::Key => {
                let text = if self.text.is_empty() && !referenced {
                    text.trim_start_matches(LAYOUT)
                } else {
                    text
                };
                self.text.push_str(text);
                if referenced {
                    self.keep = self.text.len();
                }
                bound(self.text.len(), self.limits.record, "element text")
            }
            _ if self.skipping > 0 || text.trim_matches(LAYOUT).is_empty() => Ok(()),
            _ => Err(XmlError::Malformed(String::from(
                "text outside of an element that holds text",
            ))),
        }
    }
}

/// Hands over every attribute by local name, or refuses the element.
fn attributes(e: &BytesStart<'_>, mut each: impl FnMut(&str, String)) -> Result<(), XmlError> {
    for attribute in e.attributes() {
        let attribute = attribute.map_err(|e| XmlError::Malformed(e.to_string()))?;
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|e| XmlError::Malformed(e.to_string()))?;
        each(attribute.key.local_name().as_ref(), value.into_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEBA: &str = r#"OCMF|{"FV":"1.0","GI":"KEBA_KCP30","GS":"17619300","GV":"2.8.5","PG":"T32","IS":false,"IL":"NONE","IF":["RFID_NONE","OCPP_NONE","ISO15118_NONE","PLMN_NONE"],"IT":"NONE","ID":"","RD":[{"TM":"2019-08-13T10:03:15,000+0000 I","TX":"B","EF":"","ST":"G","RV":0.2596,"RI":"1-b:1.8.0","RU":"kWh"},{"TM":"2019-08-13T10:03:36,000+0000 R","TX":"E","EF":"","ST":"G","RV":0.2597,"RI":"1-b:1.8.0","RU":"kWh"}]}|{"SD":"304502200E2F107C987A300AC1695CA89EA149A8CDFA16188AF0A33EE64B67964AA943F9022100889A72B6D65364BEA8562E7F6A0253157ACFF84FE4929A93B5964D23C4265699"}"#;
    const KEBA_KEY: &str = "3059301306072A8648CE3D020106082A8648CE3D030107034200043AEEB45C392357820A58FDFB0857BD77ADA31585C61C430531DFA53B440AFBFDD95AC887C658EA55260F808F55CA948DF235C2108A0D6DC7D4AB1A5E1A7955BE";

    /// A file in the shape the reference implementation ships, spacing and all.
    const REFERENCE_FILE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<values>
<value transactionId="1" context="Transaction.Begin">
        <signedData format="OCMF" encoding="plain" transactionId="29">OCMF|{"FV":"1.0","GI":"KEBA_KCP30","GS":"17619300","GV":"2.8.5","PG":"T32","IS":false,"IL":"NONE","IF":["RFID_NONE","OCPP_NONE","ISO15118_NONE","PLMN_NONE"],"IT":"NONE","ID":"","RD":[{"TM":"2019-08-13T10:03:15,000+0000 I","TX":"B","EF":"","ST":"G","RV":0.2596,"RI":"1-b:1.8.0","RU":"kWh"},{"TM":"2019-08-13T10:03:36,000+0000 R","TX":"E","EF":"","ST":"G","RV":0.2597,"RI":"1-b:1.8.0","RU":"kWh"}]}|{"SD":"304502200E2F107C987A300AC1695CA89EA149A8CDFA16188AF0A33EE64B67964AA943F9022100889A72B6D65364BEA8562E7F6A0253157ACFF84FE4929A93B5964D23C4265699"}</signedData>
        <publicKey encoding="hex">3059301306072A8648CE3D020106082A8648CE3D030107034200043AEEB45C392357820A58FDFB0857BD77ADA31585C61C430531DFA53B440AFBFDD95AC887C658EA55260F808F55CA948DF235C2108A0D6DC7D4AB1A5E1A7955BE</publicKey>
    </value>
</values>"#;

    #[test]
    fn a_reference_container_reads_back_into_a_record_and_a_key() {
        let v = Values::parse(REFERENCE_FILE).unwrap();
        assert_eq!(v.entries.len(), 1);
        let e = &v.entries[0];
        assert_eq!(e.format, "OCMF");
        assert_eq!(e.encoding, "plain");
        assert_eq!(e.context.as_deref(), Some("Transaction.Begin"));

        let r = e.record().unwrap();
        assert_eq!(r.payload().pagination().unwrap().to_string(), "T32");
        let key = e.key(None).unwrap().unwrap();
        assert_eq!(key.curve(), crate::Curve::Secp256r1);

        #[cfg(feature = "curve-p256")]
        crate::verify::verify(&r, &key).expect("and it verifies");
    }

    #[test]
    fn a_container_can_be_read_under_a_chosen_profile() {
        let v = Values::parse(REFERENCE_FILE).unwrap();
        let e = &v.entries[0];
        // The KEBA record omits `MS`, like nine records in ten.
        assert!(
            e.record_with(crate::Profile::Interop, &crate::Limits::DEFAULT)
                .is_ok()
        );
        assert!(
            e.record_with(crate::Profile::Reference, &crate::Limits::DEFAULT)
                .is_ok(),
            "the official tool reads it"
        );
        assert!(
            e.record_with(crate::Profile::Strict, &crate::Limits::DEFAULT)
                .is_err(),
            "and the specification as written does not"
        );
    }

    #[test]
    fn a_container_can_hold_formats_that_are_not_this_one() {
        // 13 of the 247 `<signedData>` elements S.A.F.E. ships are not OCMF.
        // "This value is not this format" is a different answer from "this
        // record has no header", and a reader that cannot tell them apart
        // sends an operator looking for a broken station.
        let mut entry = ValueEntry {
            format: String::from("OCMF"),
            encoding: String::from("plain"),
            ..ValueEntry::default()
        };
        assert!(entry.is_ocmf());
        entry.format = String::from(" ocmf ");
        assert!(
            entry.is_ocmf(),
            "trimmed and case-insensitive, as the Java is"
        );
        entry.format = String::from("SML_EDL40_P");
        assert!(!entry.is_ocmf());
        entry.format = String::new();
        assert!(entry.is_ocmf(), "an absent format is a question, not a no");
        entry.encoding = String::from("base64");
        assert!(!entry.is_ocmf(), "an OCMF record is already text");
    }

    #[test]
    fn a_container_is_bounded_like_every_other_input() {
        // A transparency file arrives from outside; nothing that arrives from
        // outside is read without a bound.
        let one = REFERENCE_FILE
            .split_once("<value ")
            .map(|(_, rest)| alloc::format!("<value {}", rest.rsplit_once("</values>").unwrap().0))
            .unwrap();
        let many = alloc::format!("<values>{}</values>", one.repeat(8));
        let err = Values::parse_with(&many, &Limits::DEFAULT.entries(4)).unwrap_err();
        assert_eq!(
            err,
            XmlError::LimitExceeded {
                limit: "entries",
                allowed: 4
            }
        );
        assert_eq!(
            Values::parse_with(&many, &Limits::DEFAULT)
                .unwrap()
                .entries
                .len(),
            8
        );

        let err = Values::parse_with(REFERENCE_FILE, &Limits::DEFAULT.record(16)).unwrap_err();
        assert!(matches!(
            err,
            XmlError::LimitExceeded {
                limit: "element text",
                ..
            }
        ));
    }

    #[test]
    fn a_key_written_in_groups_of_two_bytes_still_reads() {
        let spaced =
            REFERENCE_FILE.replace("3059301306072A8648CE3D02", "3059 3013 0607 2A86 48CE 3D02");
        let v = Values::parse(&spaced).unwrap();
        assert!(v.entries[0].key(None).is_ok());
    }

    #[test]
    fn a_written_container_reads_back_into_the_same_record() {
        let r = Record::parse(KEBA).unwrap();
        let k = PublicKey::from_text(KEBA_KEY, None).unwrap();
        let xml = Values::from_records([(&r, Some(&k))]).to_xml().unwrap();

        assert!(xml.contains(r#"format="OCMF""#));
        // The KEBA record marks both the begin and the end, so it is a whole
        // transaction by itself: no id to group it by, no context to pair it
        // with. That is what 223 of the reference's own 257 values look like.
        assert!(!xml.contains("transactionId"), "{xml}");
        assert!(!xml.contains("context="), "{xml}");

        let back = Values::parse(&xml).unwrap();
        assert_eq!(back.entries[0].record().unwrap().as_str(), KEBA);
        assert_eq!(back.entries[0].key(None).unwrap().unwrap(), k);
    }

    #[test]
    fn a_split_session_becomes_one_transaction_the_official_tool_can_verify() {
        // One id per *record* would make `Verifier.verifyTransaction` see two
        // transactions, each missing half of itself, and refuse a pair of
        // individually perfect records with "no stop value for transaction
        // found".
        let begin = KEBA
            .replace(
                r#"{"TM":"2019-08-13T10:03:36,000+0000 R","TX":"E","EF":"","ST":"G","RV":0.2597,"RI":"1-b:1.8.0","RU":"kWh"}"#,
                r#"{"TM":"2019-08-13T10:03:36,000+0000 R","TX":"C","EF":"","ST":"G","RV":0.2597,"RI":"1-b:1.8.0","RU":"kWh"}"#,
            );
        let end = KEBA.replace(r#""TX":"B""#, r#""TX":"C""#);
        let (b, e) = (Record::parse(&begin).unwrap(), Record::parse(&end).unwrap());
        assert!(b.payload().marks_transaction_begin() && !b.payload().marks_transaction_end());
        assert!(e.payload().marks_transaction_end() && !e.payload().marks_transaction_begin());

        let values = Values::from_records([(&b, None), (&e, None)]);
        assert_eq!(
            values.entries[0].transaction_id, values.entries[1].transaction_id,
            "one session is one transaction",
        );
        assert_eq!(values.entries[0].context.as_deref(), Some(CONTEXT_BEGIN));
        assert_eq!(values.entries[1].context.as_deref(), Some(CONTEXT_END));

        // …and two sessions are two transactions.
        let more = Values::from_records([(&b, None), (&e, None), (&b, None), (&e, None)]);
        assert_eq!(more.entries[0].transaction_id.as_deref(), Some("1"));
        assert_eq!(more.entries[2].transaction_id.as_deref(), Some("2"));
        assert_ne!(
            more.entries[1].transaction_id,
            more.entries[2].transaction_id
        );
    }

    #[test]
    fn an_intermediate_record_joins_the_transaction_it_sits_inside() {
        let begin = KEBA.replace(r#""TX":"E""#, r#""TX":"C""#);
        let middle = KEBA
            .replace(r#""TX":"B""#, r#""TX":"C""#)
            .replace(r#""TX":"E""#, r#""TX":"C""#);
        let end = KEBA.replace(r#""TX":"B""#, r#""TX":"C""#);
        let rs: Vec<Record<'_>> = [&begin, &middle, &end]
            .iter()
            .map(|t| Record::parse(t).unwrap())
            .collect();
        let values = Values::from_records(rs.iter().map(|r| (r, None)));
        assert_eq!(values.entries[1].transaction_id.as_deref(), Some("1"));
        assert_eq!(values.entries[1].context, None, "no marker, no claim");
        assert_eq!(values.entries[2].context.as_deref(), Some(CONTEXT_END));
    }

    #[test]
    fn the_records_bytes_survive_the_xml_round_trip_exactly() {
        // The signature is over bytes; an XML layer that re-wraps or re-indents
        // the element text would silently invalidate every record it carries.
        let r = Record::parse(KEBA).unwrap();
        let xml = Values::from_records([(&r, None)]).to_xml().unwrap();
        let back = Values::parse(&xml).unwrap();
        assert_eq!(back.entries[0].signed_data, KEBA);
        assert_eq!(
            back.entries[0].record().unwrap().signed_bytes(),
            r.signed_bytes()
        );
    }

    #[test]
    fn the_encoded_data_element_of_older_files_is_read_too() {
        let older = REFERENCE_FILE
            .replace("<signedData", "<encodedData")
            .replace("</signedData>", "</encodedData>");
        let v = Values::parse(&older).unwrap();
        assert!(v.entries[0].record().is_ok());
    }

    #[test]
    fn a_document_that_is_not_a_container_is_refused() {
        // The root element decides, and only the root element.
        assert!(matches!(
            Values::parse("<other/>"),
            Err(XmlError::WrongRoot(name)) if name == "other"
        ));
        assert!(
            matches!(
                Values::parse("<html><values><value/></values></html>"),
                Err(XmlError::WrongRoot(name)) if name == "html"
            ),
            "a container nested in something else is not a container"
        );
        assert!(matches!(
            Values::parse("   \n"),
            Err(XmlError::WrongRoot(_))
        ));
        assert!(
            Values::parse("<values/>").unwrap().entries.is_empty(),
            "an empty container is a container"
        );
    }

    #[test]
    fn a_file_the_reader_would_have_to_guess_about_is_refused() {
        let value = "<value><signedData>A</signedData><publicKey>B</publicKey></value>";
        assert!(Values::parse(&alloc::format!("<values>{value}</values>")).is_ok());
        for bad in [
            "<values><value>",
            "<values><value><signedData>A</signedData>",
            "<values><value><signedData>A",
            "<values><value></values></value>",
            "<values></values><values></values>",
            "<values></values>text",
            "<values>text</values>",
            "<values><value><value/></value></values>",
            "<values><signedData>A</signedData></values>",
            "<values><other><value/></other></values>",
            "<values><value><signedData>A</signedData><signedData>B</signedData></value></values>",
            "<values><value><signedData>A</signedData><encodedData>B</encodedData></value></values>",
            "<values><value><publicKey>A</publicKey><publicKey>B</publicKey></value></values>",
            "<values><value><signedData>A<b>c</b></signedData></value></values>",
            "<values><value><signedData>A&unknown;B</signedData></value></values>",
            "<values><value><signedData>A&#0;B</signedData></value></values>",
            "<values><value><signedData>A&#1;B</signedData></value></values>",
            "<values><value><signedData>A & B</signedData></value></values>",
            r#"<values><value context="a" context="b"/></values>"#,
            r#"<values><value context="&unknown;"/></values>"#,
            "<values><value context=a/></values>",
        ] {
            let got = Values::parse(bad);
            assert!(matches!(got, Err(XmlError::Malformed(_))), "{bad}: {got:?}");
        }
    }

    #[test]
    fn every_reference_comes_back_as_the_character_it_stands_for() {
        let xml = "\u{FEFF}<!-- c --><values><note>x</note><value context='a&amp;b'>\
            <signedData>&#65;&#x42;<![CDATA[<&amp;>]]><!-- c -->&lt;&gt;&amp;&quot;&apos;</signedData>\
            <publicKey/></value></values>";
        let v = Values::parse(xml).unwrap();
        assert_eq!(v.entries[0].signed_data, "AB<&amp;><>&\"'");
        assert_eq!(v.entries[0].context.as_deref(), Some("a&b"));
        assert_eq!(v.entries[0].public_key.as_deref(), Some(""));
    }

    #[test]
    fn a_character_xml_cannot_carry_is_refused_and_the_rest_survive() {
        let entry = |text: &str| Values {
            entries: alloc::vec![ValueEntry {
                transaction_id: Some(String::from(text)),
                signed_data: String::from(text),
                ..ValueEntry::default()
            }],
        };
        for text in [
            "a\r\nb\rc\td",
            "]]>",
            "<&>\"'",
            "\u{85}x\u{2028}",
            " a b ",
            " ",
            "\n",
            "\u{10FFFF}",
        ] {
            let back = Values::parse(&entry(text).to_xml().unwrap()).unwrap();
            assert_eq!(back.entries[0].signed_data, text);
            assert_eq!(back.entries[0].transaction_id.as_deref(), Some(text));
        }
        for character in ['\0', '\u{1}', '\u{B}', '\u{1F}', '\u{FFFE}', '\u{FFFF}'] {
            assert_eq!(
                entry(&alloc::format!("a{character}b")).to_xml(),
                Err(XmlError::Unrepresentable { character })
            );
        }
    }
}
