//! Everything this tool prints goes through here.
//!
//! Every field of a record is text somebody else wrote. Printed as it is, an
//! escape sequence can clear the screen and draw its own verdict, and a
//! right-to-left override can turn the digits of a reading around. So a line is
//! escaped as a whole, whatever part of it came from the input.

use std::fmt::Write as _;
use std::io::{ErrorKind, IsTerminal as _, Write};

/// Prints one line, escaped.
macro_rules! line {
    ($($arg:tt)*) => { $crate::term::print(&($crate::term::escape(&format!($($arg)*)) + "\n")) };
}
/// Prints one line to standard error, escaped.
macro_rules! note {
    ($($arg:tt)*) => { eprintln!("{}", $crate::term::escape(&format!($($arg)*))) };
}
pub(crate) use {line, note};

/// Whether a terminal would act on the character, or show nothing for it.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{AD}' | '\u{61C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

/// The text with every hidden character written as `\u{…}`.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_hidden(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// Writes to standard output. A reader that has gone away — `ocmf … | head` —
/// is not an error, and does not change the verdict.
pub fn print(text: &str) {
    if let Err(e) = std::io::stdout().write_all(text.as_bytes())
        && e.kind() != ErrorKind::BrokenPipe
    {
        eprintln!("error: writing the output: {e}");
        std::process::exit(2);
    }
}

/// Prints a value as JSON, with the hidden characters `serde_json` leaves alone
/// escaped the JSON way. They occur inside strings only.
pub fn json(value: &impl serde::Serialize) -> anyhow::Result<()> {
    let text = serde_json::to_string_pretty(value)?;
    let mut out = String::with_capacity(text.len() + 1);
    for c in text.chars() {
        if c != '\n' && is_hidden(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out.push('\n');
    print(&out);
    Ok(())
}

/// Writes a record or a container: the output *is* the data, so a file or a pipe
/// gets the exact bytes. A terminal gets them escaped, like everything else.
pub fn data(text: &str) {
    if std::io::stdout().is_terminal() {
        for l in text.lines() {
            line!("{l}");
        }
    } else {
        print(text);
    }
}
