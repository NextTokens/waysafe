//! Printing, rounding and reading numbers. Saved reports and finding IDs depend on the
//! exact form.

use super::text::trim_space;

/// The shortest text that reads back as the same number, without `.0`.
pub fn to_string(n: f64) -> String {
    ryu_js::Buffer::new().format(n).to_owned()
}

/// With a fixed number of decimals, for values below 1e21.
pub fn to_fixed(n: f64, digits: u8) -> String {
    ryu_js::Buffer::new().format_to_fixed(n, digits).to_owned()
}

/// `1,234.5`: grouped, at most three decimals.
pub fn to_grouped(n: f64) -> String {
    let text = to_string(n.abs());
    let sign = if n.is_sign_negative() { "-" } else { "" };
    if text.contains('e') {
        // Below 1e-6 nothing is left after rounding. Values from 1e21 are not used.
        return format!("{sign}0");
    }
    let (whole, fraction) = text.split_once('.').unwrap_or((&text, ""));
    let mut digits: Vec<u8> = whole.bytes().collect();
    let mut fraction: Vec<u8> = fraction.bytes().collect();
    if fraction.len() > 3 {
        let round_up = fraction[3] >= b'5';
        fraction.truncate(3);
        if round_up {
            let mut carry = true;
            for d in fraction.iter_mut().rev().chain(digits.iter_mut().rev()) {
                if *d == b'9' {
                    *d = b'0';
                } else {
                    *d += 1;
                    carry = false;
                    break;
                }
            }
            if carry {
                digits.insert(0, b'1');
            }
        }
    }
    while fraction.last() == Some(&b'0') {
        fraction.pop();
    }
    let mut out = String::from(sign);
    for (i, d) in digits.iter().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(*d as char);
    }
    if !fraction.is_empty() {
        out.push('.');
        out.extend(fraction.iter().map(|d| *d as char));
    }
    out
}

/// To a whole number: halves go up, and the sign of zero is kept.
pub fn round(n: f64) -> f64 {
    let floor = n.floor();
    let rounded = if n - floor >= 0.5 { floor + 1.0 } else { floor };
    if rounded == 0.0 && n.is_sign_negative() { -0.0 } else { rounded }
}

/// To four decimals.
pub fn round4(n: f64) -> f64 {
    round(n * 10_000.0) / 10_000.0
}

/// Reads a whole text as a number. Also hexadecimal, octal and binary; empty is 0.
pub fn parse(text: &str) -> f64 {
    let t = trim_space(text);
    if t.is_empty() {
        return 0.0;
    }
    let radix = |prefix: [&str; 2]| t.strip_prefix(prefix[0]).or_else(|| t.strip_prefix(prefix[1]));
    for (prefix, base) in [(["0x", "0X"], 16), (["0b", "0B"], 2), (["0o", "0O"], 8)] {
        if let Some(digits) = radix(prefix) {
            return parse_digits(digits, base);
        }
    }
    let unsigned = t.strip_prefix(['+', '-']).unwrap_or(t);
    if unsigned == "Infinity" {
        return if t.starts_with('-') { f64::NEG_INFINITY } else { f64::INFINITY };
    }
    // Rust also reads "inf" and "nan"; a decimal literal has only these characters.
    if !unsigned.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-')) {
        return f64::NAN;
    }
    t.parse().unwrap_or(f64::NAN)
}

fn parse_digits(digits: &str, base: u32) -> f64 {
    if digits.is_empty() {
        return f64::NAN;
    }
    let mut value = 0.0;
    for c in digits.chars() {
        match c.to_digit(base) {
            Some(d) => value = value * f64::from(base) + f64::from(d),
            None => return f64::NAN,
        }
    }
    value
}

/// Reads the whole number at the start of a text.
pub fn parse_int(text: &str) -> f64 {
    let t = trim_space(text);
    let (sign, digits) = match t.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, t.strip_prefix('+').unwrap_or(t)),
    };
    let end = digits.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(digits.len());
    if end == 0 { f64::NAN } else { sign * digits[..end].parse::<f64>().unwrap_or(f64::NAN) }
}
