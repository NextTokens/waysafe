//! Text measured in UTF-16 units, and a wide notion of blank space.

use std::cmp::Ordering;

pub fn utf16_len(s: &str) -> usize {
    if s.is_ascii() { s.len() } else { s.chars().map(char::len_utf16).sum() }
}

/// The part from one unit to another; a negative number counts from the end. Half a surrogate pair becomes U+FFFD.
pub fn utf16_slice(s: &str, from: i64, to: Option<i64>) -> String {
    let len = utf16_len(s) as i64;
    let clamp = |i: i64| if i < 0 { (len + i).max(0) } else { i.min(len) } as usize;
    let (from, to) = (clamp(from), to.map_or(len as usize, clamp));
    if from >= to {
        return String::new();
    }
    if s.is_ascii() {
        return s[from..to].to_owned();
    }
    let mut out = String::new();
    let mut at = 0;
    for ch in s.chars() {
        let end = at + ch.len_utf16();
        if at >= to {
            break;
        }
        if at >= from && end <= to {
            out.push(ch);
        } else if end > from && at < to {
            out.push(char::REPLACEMENT_CHARACTER);
        }
        at = end;
    }
    out
}

/// The first `n` units.
pub fn utf16_prefix(s: &str, n: usize) -> String {
    utf16_slice(s, 0, Some(n as i64))
}

/// The order of the UTF-16 units.
pub fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Blank space in the wide sense, also the kinds that Unicode adds.
pub fn is_blank(c: char) -> bool {
    matches!(
        c,
        '\t'..='\r'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

/// The same set, for use inside a `regex` character class.
pub const BLANK_CLASS: &str =
    r"\t-\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}";

pub fn trim_space(s: &str) -> &str {
    s.trim_matches(is_blank)
}

/// Every run of blank space becomes one space.
pub fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_gap = false;
    for ch in s.chars() {
        if is_blank(ch) {
            if !in_gap {
                out.push(' ');
            }
            in_gap = true;
        } else {
            out.push(ch);
            in_gap = false;
        }
    }
    out
}

/// Lines end at LF and CRLF. A lone CR does not split.
pub fn split_lines(s: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = s.split('\n').collect();
    let last = lines.len() - 1;
    for line in &mut lines[..last] {
        *line = line.strip_suffix('\r').unwrap_or(line);
    }
    lines
}

/// Damaged UTF-8 becomes U+FFFD. A leading byte-order mark is kept.
pub fn decode_utf8(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// For an address, in which a space, a bracket or an umlaut is not allowed. Letters, digits and
/// what is in `kept` stay as they are.
pub fn percent_encoded(text: &str, kept: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || kept.as_bytes().contains(&byte) {
            out.push(byte.into());
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
