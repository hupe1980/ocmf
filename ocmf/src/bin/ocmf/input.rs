//! Where records and keys come from.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use ocmf::{Limits, ParseError, Profile, PublicKey, Record, xml};

use crate::term::note;

/// One record of the input, or the reason there is none where one was expected.
pub struct Item {
    /// `file:line`, or `file[index]` in a container.
    pub label: String,
    /// The record's text.
    text: Result<String, String>,
    /// The key that came with it.
    key: Option<String>,
}

/// Why an item is not a record.
pub enum Unread {
    /// The profile refuses it: a check that ran and failed.
    Refused(String),
    /// It could not be read at all.
    Unreadable(String),
}

impl Unread {
    pub fn reason(&self) -> &str {
        match self {
            Self::Refused(s) | Self::Unreadable(s) => s,
        }
    }
}

impl Item {
    pub fn record(&self, profile: Profile) -> Result<Record<'_>, Unread> {
        let text = self
            .text
            .as_ref()
            .map_err(|e| Unread::Unreadable(e.clone()))?;
        Record::parse_with(text, profile, &Limits::DEFAULT).map_err(|e| match e {
            ParseError::Deviates(_) => Unread::Refused(e.to_string()),
            e => Unread::Unreadable(e.to_string()),
        })
    }

    /// Whether a key came with it.
    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// The key to check `record` with: `given`, or the one it came with.
    pub fn key(&self, given: Option<&str>, record: &Record<'_>) -> Result<Option<PublicKey>> {
        given
            .or(self.key.as_deref())
            .map(|text| PublicKey::from_text(text, record.signature().curve()))
            .transpose()
            .map_err(|e| anyhow!("the public key: {e}"))
    }
}

/// Reads a file, or standard input for `-`.
pub fn read(path: &Path) -> Result<String> {
    let mut bytes = Vec::new();
    if path.as_os_str() == "-" {
        std::io::stdin().read_to_end(&mut bytes)?;
    } else {
        bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    }
    let text = String::from_utf8(bytes)
        .with_context(|| format!("{} is not UTF-8 text", path.display()))?;
    // A byte-order mark belongs to the file and not to the first record.
    Ok(match text.strip_prefix('\u{feff}') {
        Some(rest) => rest.to_string(),
        None => text,
    })
}

/// A key argument: the key itself, or `@path`.
pub fn key_argument(arg: &str) -> Result<String> {
    match arg.strip_prefix('@') {
        Some(path) => read(Path::new(path)),
        None => Ok(arg.to_string()),
    }
}

/// Every record of every input. An input that yields none yields the reason.
pub fn load(paths: &[PathBuf]) -> Vec<Item> {
    paths.iter().flat_map(|p| load_one(p)).collect()
}

fn load_one(path: &Path) -> Vec<Item> {
    let label = path.display().to_string();
    let nothing = |reason: String| {
        vec![Item {
            label: label.clone(),
            text: Err(reason),
            key: None,
        }]
    };
    let text = match read(path) {
        Ok(text) => text,
        Err(e) => return nothing(format!("{e:#}")),
    };
    let items = if text.trim_start().starts_with('<') {
        match xml::Values::parse(&text) {
            Ok(values) => from_container(&label, values),
            Err(e) => return nothing(e.to_string()),
        }
    } else {
        from_text(&label, &text)
    };
    if items.is_empty() {
        return nothing("holds no OCMF record".to_string());
    }
    items
}

fn from_container(label: &str, values: xml::Values) -> Vec<Item> {
    let mut items = Vec::new();
    for (i, entry) in values.entries.into_iter().enumerate() {
        let label = format!("{label}[{i}]");
        let format = entry.format.trim();
        let text = if entry.is_ocmf() {
            Ok(entry.signed_data)
        } else if format.is_empty() || format.eq_ignore_ascii_case(xml::FORMAT_OCMF) {
            Err(format!("unknown encoding `{}`", entry.encoding))
        } else {
            // A transparency container is not an OCMF file: 13 of the 247
            // values S.A.F.E. ships are SML or ISA_EDL.
            note!("{label}: skipped — the format is `{format}`, not OCMF");
            continue;
        };
        items.push(Item {
            label,
            text,
            key: entry.public_key,
        });
    }
    items
}

/// Splits a text file. A record starts at a line that begins with `OCMF|` and
/// runs to the next one, so a record may be spread over lines, as its JSON may
/// be. Blank lines around records and `#` lines are skipped; anything else that
/// is not a record is kept, so that it is reported.
fn from_text(label: &str, text: &str) -> Vec<Item> {
    let mut items = Vec::new();
    let mut open: Option<(usize, usize)> = None;
    let mut offset = 0;
    let mut finish = |open: &mut Option<(usize, usize)>, end: usize| {
        if let Some((line, start)) = open.take() {
            items.push(Item {
                label: format!("{label}:{line}"),
                text: Ok(text[start..end].trim().to_string()),
                key: None,
            });
        }
    };
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            finish(&mut open, offset);
        } else if trimmed.starts_with("OCMF|") || (open.is_none() && !trimmed.is_empty()) {
            finish(&mut open, offset);
            open = Some((i + 1, offset));
        }
        offset += line.len();
    }
    finish(&mut open, offset);
    items
}
