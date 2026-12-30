//! Exact decimals that remember how they were written.
//!
//! `2935.600` states three valid decimal places, and `[OCMF Tab. 7]` says "the
//! representation must not be transformed". An `f64` cannot hold that, nor `9.2`.
//! A number here is a [`Decimal`] parsed from the token's own text, with that text
//! kept alongside.
//!
//! # Example
//!
//! ```
//! # fn main() -> Result<(), Box<dyn core::error::Error>> {
//! let text = r#"OCMF|{"FV":"1.0","GI":"KEBA_KCP30","GS":"17619300","GV":"2.8.5","PG":"T32","IS":false,"IL":"NONE","IF":["RFID_NONE","OCPP_NONE","ISO15118_NONE","PLMN_NONE"],"IT":"NONE","ID":"","RD":[{"TM":"2019-08-13T10:03:15,000+0000 I","TX":"B","EF":"","ST":"G","RV":0.2596,"RI":"1-b:1.8.0","RU":"kWh"},{"TM":"2019-08-13T10:03:36,000+0000 R","TX":"E","EF":"","ST":"G","RV":0.2597,"RI":"1-b:1.8.0","RU":"kWh"}]}|{"SD":"304502200E2F107C987A300AC1695CA89EA149A8CDFA16188AF0A33EE64B67964AA943F9022100889A72B6D65364BEA8562E7F6A0253157ACFF84FE4929A93B5964D23C4265699"}"#;
//! let record = ocmf::Record::parse(text)?;
//! let value = record.payload().readings()[0].value().unwrap();
//!
//! // The value for arithmetic, the text for reproduction, and the scale
//! // because `0.2596` states four valid decimal places and `0.259600` states six.
//! assert_eq!(value.as_str(), "0.2596");
//! assert_eq!(value.scale(), 4);
//! assert_eq!(value.value().to_string(), "0.2596");
//! assert!(!value.was_quoted());
//! # Ok(()) }
//! ```

use rust_decimal::Decimal;

use crate::json::Value;

/// An OCMF number: exact value, original spelling, and how it was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Number<'a> {
    text: &'a str,
    value: Decimal,
    quoted: bool,
}

impl<'a> Number<'a> {
    /// The exact value.
    #[must_use]
    pub const fn value(&self) -> Decimal {
        self.value
    }

    /// The literal exactly as it appeared, without any quotes.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.text
    }

    /// Whether the source wrote this number as a JSON string.
    ///
    /// True for 23 readings in the reference corpus — Isabellenhütte writes
    /// `"RV":"00000000.000"`. The value is the same; the record is not.
    #[must_use]
    pub const fn was_quoted(&self) -> bool {
        self.quoted
    }

    /// The number of decimal places the source stated.
    #[must_use]
    pub const fn scale(&self) -> u32 {
        self.value.scale()
    }

    /// Reads a numeric field, quoted or not.
    ///
    /// # Errors
    ///
    /// The offending text, when it is not an exact decimal or not a scalar.
    pub(crate) fn from_value(v: &Value<'a>) -> Result<Self, &'a str> {
        match v {
            Value::Number(n) => Self::build(n.as_str(), false),
            Value::Str(s) => Self::build(s.as_raw(), true),
            other => Err(other.kind()),
        }
    }

    fn build(text: &'a str, quoted: bool) -> Result<Self, &'a str> {
        // A quoted number is not a JSON number and is not held to its grammar.
        // The corpus contains `"RV":"       9.038"` — padded to a fixed width,
        // as a meter display would be. The value is the number; the text is
        // what was written, and reproduction uses the text.
        let digits = if quoted { text.trim() } else { text };
        // …but "not held to the JSON grammar" is not "held to nothing". An
        // unquoted number already passed the reader's RFC 8259 grammar; a
        // quoted one passed nothing, and `Decimal::from_str_exact` accepts `_`
        // as a digit separator and a leading `+`, so `"1_000"` would read as a
        // thousand kilowatt-hours. A meter reading is money: the shape of a
        // quoted one is checked here rather than inherited from a
        // general-purpose parser's convenience features.
        if quoted && !is_plain_decimal(digits) {
            return Err(text);
        }
        // `Decimal` is 96-bit: a JSON number outside its range, or with more
        // than 28 decimal places, is refused rather than rounded. No meter
        // writes one; a crafted record might, and rounding money is the one
        // thing this crate must never do.
        let value = exact_decimal(digits).ok_or(text)?;
        Ok(Self {
            text,
            value,
            quoted,
        })
    }
}

/// Reads a JSON number literal exactly, exponent included, or not at all.
///
/// `1.50e-2` is `0.0150`: the exponent moves the point and the digits stay, so
/// the number of stated digits survives. `Decimal::from_scientific` is not
/// used because it rounds where the digits do not fit.
fn exact_decimal(text: &str) -> Option<Decimal> {
    // Hardly any meter writes an exponent, so it is looked for second.
    if let Ok(plain) = Decimal::from_str_exact(text) {
        return Some(plain);
    }
    let (mantissa, exponent) = text.split_once(['e', 'E'])?;
    let mantissa = Decimal::from_str_exact(mantissa).ok()?;
    let exponent: i64 = exponent.parse().ok()?;
    let scale = i64::from(mantissa.scale()).checked_sub(exponent)?;
    if let Ok(scale) = u32::try_from(scale) {
        return Decimal::try_from_i128_with_scale(mantissa.mantissa(), scale).ok();
    }
    // The point moves past the last digit: whole tens, hundreds, …
    let zeros = u32::try_from(scale.checked_neg()?).ok()?;
    let shifted = mantissa
        .mantissa()
        .checked_mul(10i128.checked_pow(zeros)?)?;
    Decimal::try_from_i128_with_scale(shifted, 0).ok()
}

/// `a − b`, exact, or `None` when a [`Decimal`] cannot hold it.
///
/// `Decimal`'s own subtraction panics on overflow, and `checked_sub` *rounds*
/// when the operands have different scales and the result does not fit 96 bits.
/// Neither is a thing to do to a meter reading.
#[must_use]
pub fn exact_difference(a: Decimal, b: Decimal) -> Option<Decimal> {
    let scale = a.scale().max(b.scale());
    let at_scale = |d: Decimal| {
        d.mantissa()
            .checked_mul(10i128.checked_pow(scale - d.scale())?)
    };
    let difference = at_scale(a)?.checked_sub(at_scale(b)?)?;
    Decimal::try_from_i128_with_scale(difference, scale).ok()
}

/// `-? digit+ ( '.' digit+ )?` — no separators, no leading `+`, no exponent.
///
/// Deliberately *narrower* than JSON, which permits an exponent. It is applied
/// only to a **quoted** number, because an unquoted one has already been
/// through the reader's JSON grammar, where an exponent is lawful.
fn is_plain_decimal(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    let (int, frac) = s.split_once('.').map_or((s, None), |(i, f)| (i, Some(f)));
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit());
    digits(int) && frac.is_none_or(digits)
}

impl core::fmt::Display for Number<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn num(text: &str) -> Number<'_> {
        Number::build(text, false).expect("parses")
    }

    #[test]
    fn trailing_zeros_are_part_of_the_statement() {
        let n = num("2935.600");
        assert_eq!(n.scale(), 3);
        assert_eq!(n.to_string(), "2935.600");
        assert_eq!(n.value().to_string(), "2935.600");
    }

    #[test]
    fn the_value_that_breaks_floats_survives() {
        // 9.2 as f64 is 9.199999999999999289457264239899814128875732421875.
        let n = num("9.2");
        assert_eq!(n.value(), Decimal::from_str_exact("9.2").unwrap());
        assert_eq!(n.to_string(), "9.2");
    }

    #[test]
    fn a_quoted_reading_keeps_its_leading_zeros() {
        let n = Number::build("00000000.000", true).unwrap();
        assert!(n.was_quoted());
        assert_eq!(n.as_str(), "00000000.000");
        assert_eq!(n.value(), Decimal::ZERO);
        assert_eq!(n.scale(), 3);
    }

    #[test]
    fn a_quoted_reading_is_still_held_to_a_number_grammar() {
        // `Decimal` would read every one of these; none of them is a reading.
        for junk in ["1_000", "+1", "1e3", "", " ", "1.", ".5", "--1", "0x10"] {
            // `1_000` is the one that matters: `Decimal` reads it as a
            // thousand, and a thousand kilowatt-hours is a real invoice.
            assert!(
                Number::build(junk, true).is_err(),
                "{junk} must not read as a meter value"
            );
        }
        // And the padded form a real meter emits still does.
        let n = Number::build("       9.038", true).unwrap();
        assert_eq!(n.as_str(), "       9.038", "reproduction uses the text");
        assert_eq!(n.value().to_string(), "9.038");
    }

    #[test]
    fn an_exponent_is_read_exactly_or_not_at_all() {
        for (text, want) in [
            ("1.50e-2", "0.0150"),
            ("1.0e-3", "0.0010"),
            ("1.5E3", "1500"),
            ("-2e+1", "-20"),
            ("123.456e2", "12345.6"),
        ] {
            assert_eq!(num(text).value().to_string(), want, "{text}");
            assert_eq!(num(text).as_str(), text, "reproduction uses the text");
        }
        for text in [
            "1e99",
            "1e-99",
            "1e99999999999999999999",
            "9e-9223372036854775808",
        ] {
            assert!(Number::build(text, false).is_err(), "{text}");
        }
    }

    #[test]
    fn a_difference_is_exact_or_absent_and_never_panics() {
        let d = |s: &str| Decimal::from_str_exact(s).unwrap();
        let diff = |a: &str, b: &str| exact_difference(d(a), d(b)).map(|v| v.to_string());
        assert_eq!(diff("12.500", "10").as_deref(), Some("2.500"));
        assert_eq!(diff("1", "1.000").as_deref(), Some("0.000"));
        let max = "79228162514264337593543950335";
        assert_eq!(diff(max, &alloc::format!("-{max}")), None);
        // `checked_sub` answers here, with the tenth rounded away.
        assert!(d(max).checked_sub(d("0.1")).is_some());
        assert_eq!(diff(max, "0.1"), None);
    }

    #[test]
    fn arithmetic_is_exact() {
        let start = num("10.1").value();
        let end = num("20.2").value();
        assert_eq!((end - start).to_string(), "10.1");
    }
}
