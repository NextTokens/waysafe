//! The alphabetical order of a reader of English.

use std::cmp::Ordering;
use std::sync::LazyLock;

use icu_collator::{CollatorBorrowed, options::CollatorOptions};
use icu_locale::locale;

static COLLATOR: LazyLock<CollatorBorrowed<'static>> = LazyLock::new(|| {
    icu_collator::Collator::try_new(locale!("en-US").into(), CollatorOptions::default())
        .expect("collation data is compiled in")
});

pub fn locale_compare(a: &str, b: &str) -> Ordering {
    COLLATOR.compare(a, b)
}
