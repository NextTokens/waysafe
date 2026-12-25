//! The exact forms of text, numbers and paths.

mod common;

use std::cmp::Ordering;

use common::*;
use serde_json::Value;
use waysafe_core::finding::finding_id;
use waysafe_core::util::text::{
    BLANK_CLASS, cmp_utf16, decode_utf8, is_blank, split_lines, utf16_len, utf16_slice,
};
use waysafe_core::util::{collate::locale_compare, json, number, path};

#[test]
fn alphabetical_order() {
    let g = stored("util/locale-compare.json");
    // Two of the words are lone surrogates, which Rust text cannot hold.
    let valid = |i: &usize| g["words"][*i].is_string();
    let word = |i: usize| g["words"][i].as_str().unwrap();
    let all: Vec<usize> = (0..list(&g["words"]).len()).filter(valid).collect();
    assert_eq!(all.len(), list(&g["words"]).len() - 2);
    for &i in &all {
        let signs = g["signs"][i].as_str().unwrap().as_bytes();
        for &j in &all {
            let expected = match signs[j] {
                b'-' => Ordering::Less,
                b'0' => Ordering::Equal,
                _ => Ordering::Greater,
            };
            assert_eq!(locale_compare(word(i), word(j)), expected, "{:?} {:?}", word(i), word(j));
        }
    }
    let mut order = all.clone();
    order.sort_by(|&a, &b| locale_compare(word(a), word(b)));
    let expected: Vec<usize> =
        list(&g["sorted"]).iter().map(|i| i.as_u64().unwrap() as usize).filter(valid).collect();
    assert_eq!(order, expected);
}

#[test]
fn order_of_utf16_units() {
    let g = stored("util/utf16-sort.json");
    let valid = |i: &usize| g["words"][*i].is_string();
    let word = |i: usize| g["words"][i].as_str().unwrap();
    let mut order: Vec<usize> = (0..list(&g["words"]).len()).filter(valid).collect();
    order.sort_by(|&a, &b| cmp_utf16(word(a), word(b)));
    let expected: Vec<usize> =
        list(&g["sorted"]).iter().map(|i| i.as_u64().unwrap() as usize).filter(valid).collect();
    assert_eq!(order, expected);
}

#[test]
fn strings() {
    for case in list(&stored("util/strings.json")) {
        let s = text(&case["text"]);
        assert_eq!(utf16_len(&s) as u64, case["length"], "{s:?}");
        assert_eq!(s.chars().count() as u64, case["codePoints"]);
        for slice in list(&case["slices"]) {
            let got = utf16_slice(&s, slice["from"].as_i64().unwrap(), slice["to"].as_i64());
            assert_eq!(got, text(&slice["is"]), "{s:?} {slice}");
        }
        assert_eq!(s.to_lowercase(), text(&case["lower"]));
        assert_eq!(s.to_uppercase(), text(&case["upper"]));
        assert_eq!(split_lines(&s), list(&case["splitLines"]).iter().map(text).collect::<Vec<_>>());
        assert_eq!(hex(s.as_bytes()), case["utf8"]);
        if case["text"].is_string() {
            assert_eq!(json::compact(&s), case["json"]);
        }
    }
}

#[test]
fn whitespace_set() {
    let g = stored("util/whitespace.json");
    let class = regex::Regex::new(&format!("^[{}]$", BLANK_CLASS)).unwrap();
    let chars = || (0..=0xffffu32).filter_map(char::from_u32);
    let mine: Vec<u32> = chars().filter(|&c| is_blank(c)).map(u32::from).collect();
    let by_class: Vec<u32> = chars().filter(|c| class.is_match(&c.to_string())).map(u32::from).collect();
    assert_eq!(serde_json::json!(mine), g["trim"]);
    assert_eq!(serde_json::json!(mine), g["regexS"]);
    assert_eq!(mine, by_class);
}

#[test]
fn broken_utf8_is_replaced_the_same_way() {
    for pair in list(&stored("util/utf8-lossy.json")) {
        let bytes = unhex(pair[0].as_str().unwrap());
        assert_eq!(decode_utf8(&bytes), pair[1].as_str().unwrap(), "{}", pair[0]);
    }
}

#[test]
fn numbers() {
    for case in list(&stored("util/numbers.json")) {
        let n = f64::from_bits(u64::from_str_radix(case["bits"].as_str().unwrap(), 16).unwrap());
        assert_eq!(number::to_string(n), case["string"], "{case}");
        assert_eq!(json::compact(&n), case["json"], "{case}");
        if let Value::Array(fixed) = &case["fixed"] {
            for (digits, expected) in [0, 1, 2, 4].into_iter().zip(fixed) {
                assert_eq!(number::to_fixed(n, digits), *expected, "{n} to {digits}");
            }
            assert_eq!(number::to_grouped(n), case["grouped"], "{n}");
        }
        assert!(same_number(number::round(n), num(&case["round"])), "{case}");
        assert!(same_number(number::round4(n), num(&case["round4"])), "{case}");
        assert!(same_number(n.floor(), num(&case["floor"])), "{case}");
    }
}

#[test]
fn text_to_number() {
    for case in list(&stored("util/parse-number.json")) {
        let t = case["text"].as_str().unwrap();
        assert!(same_number(number::parse(t), num(&case["number"])), "{case}");
        assert!(same_number(number::parse_int(t), num(&case["leadingWhole"])), "{case}");
    }
}

#[test]
fn paths() {
    let g = stored("util/paths.json");
    for case in list(&g["one"]) {
        let p = case["path"].as_str().unwrap();
        assert_eq!(path::extname(p), case["extname"], "{case}");
        assert_eq!(path::basename(p), case["basename"], "{case}");
        assert_eq!(path::dirname(p), case["dirname"], "{case}");
        assert_eq!(path::normalize(p), case["normalize"], "{case}");
        assert_eq!(path::is_absolute(p), case["isAbsolute"], "{case}");
        assert_eq!(path::resolve("/base/dir", p), case["resolved"], "{case}");
    }
    for case in list(&g["relative"]) {
        assert_eq!(path::relative(case[0].as_str().unwrap(), case[1].as_str().unwrap()), case[2], "{case}");
    }
}

#[test]
fn finding_ids() {
    for case in list(&stored("util/finding-id.json")) {
        let parts: Vec<String> = list(&case["parts"]).iter().map(text).collect();
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        assert_eq!(finding_id(&parts), case["id"], "{case}");
    }
}

fn hex(bytes: &[u8]) -> String {
    waysafe_core::finding::hex(bytes)
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}
