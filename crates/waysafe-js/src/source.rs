use oxc_span::Span;
use waysafe_core::util::text::{split_lines, trim_space, utf16_prefix};

/// The text of a file, with columns counted in UTF-16 units.
pub struct Source<'t> {
    text: &'t str,
    /// Where each line starts. Lines end at LF, CRLF, CR, U+2028 and U+2029.
    line_starts: Vec<usize>,
    /// The lines that snippets are taken from. These end only at LF and CRLF, so in a
    /// file with other line ends a snippet can be another line.
    snippet_lines: Vec<&'t str>,
}

impl<'t> Source<'t> {
    pub fn new(text: &'t str) -> Self {
        let mut line_starts = vec![0];
        for (at, c) in text.char_indices() {
            let ends_line = match c {
                '\n' | '\u{2028}' | '\u{2029}' => true,
                '\r' => !text[at + 1..].starts_with('\n'),
                _ => false,
            };
            if ends_line {
                line_starts.push(at + c.len_utf8());
            }
        }
        Self { text, line_starts, snippet_lines: split_lines(text) }
    }

    pub fn text(&self, span: Span) -> &'t str {
        &self.text[span.start as usize..span.end as usize]
    }

    /// Counted from 1.
    pub fn line(&self, span: Span) -> usize {
        self.line_starts.partition_point(|start| *start <= span.start as usize)
    }

    pub fn snippet(&self, line: usize) -> String {
        self.snippet_lines.get(line - 1).map(|l| utf16_prefix(trim_space(l), 300)).unwrap_or_default()
    }
}
