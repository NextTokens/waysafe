//! Parsing files that may have been made to break the parser. A stack overflow cannot
//! be caught in Rust: it ends the whole process. So each file gets a thread with a stack
//! that is certainly large enough, or it is refused.

use std::panic::resume_unwind;
use std::thread;

use oxc_allocator::Allocator;
use oxc_ast::AstKind;
use oxc_ast::ast::Program;
use oxc_ast_visit::Visit;
use oxc_parser::{ParseOptions, Parser};
use oxc_span::{GetSpan, SourceType};
use waysafe_core::util::text::is_blank;

/// The parser recurses at most once per token that can start a nested construct. The
/// costliest of 60 constructs measured took 2.4 kB per such token.
const STACK_PER_TOKEN: usize = 3 << 10;
/// Enough for everything else, including the walk over a tree of `MAX_DEPTH`.
const BASE_STACK: usize = 128 << 20;
/// Address space, not memory: only the part that is used costs anything. The largest real
/// files (2 MB) need about a third of this.
const MAX_STACK: usize = 1 << 30;
/// Levels in the syntax tree.
const MAX_DEPTH: usize = 10_000;

const TOO_DEEP: &str = "The code is nested too deeply to analyze safely.";

pub fn with_program<R: Send>(
    text: &str,
    path: &str,
    use_program: impl FnOnce(&Program) -> R + Send,
) -> Result<R, String> {
    let Some(stack) = stack_needed(text) else { return Err(TOO_DEEP.to_owned()) };
    thread::scope(|scope| {
        let worker = thread::Builder::new()
            .name("javascript".to_owned())
            .stack_size(stack)
            .spawn_scoped(scope, || parse(text, path, use_program))
            .map_err(|e| format!("Cannot start a parser thread: {e}"))?;
        worker.join().unwrap_or_else(|reason| match reason.downcast_ref::<TooDeep>() {
            Some(TooDeep) => Err(TOO_DEEP.to_owned()),
            None => Err("The parser failed on this file.".to_owned()),
        })
    })
}

fn parse<R>(text: &str, path: &str, use_program: impl FnOnce(&Program) -> R) -> Result<R, String> {
    let allocator = Allocator::default();
    // At a null byte the parser would stop without a fatal error, and the rest would go unread.
    let code = text.replace('\0', " ");
    let read = |source_type: SourceType| {
        // Both are for CommonJS files: a file is a module only if it says so.
        Parser::new(&allocator, &code, source_type.with_unambiguous(true))
            .with_options(ParseOptions { allow_return_outside_function: true, ..ParseOptions::default() })
            .parse()
    };
    let extension = path.rsplit('.').next().unwrap_or_default();
    let result = if matches!(extension, "tsx" | "jsx") {
        read(SourceType::tsx())
    } else {
        let result = read(SourceType::ts());
        // JSX is also common in plain `.js` files.
        if result.fatal_error && matches!(extension, "js" | "mjs" | "cjs") {
            Some(read(SourceType::tsx())).filter(|r| !r.fatal_error).unwrap_or(result)
        } else {
            result
        }
    };
    if result.fatal_error {
        let reason = result.diagnostics.iter().next().map(ToString::to_string).unwrap_or_default();
        return Err(format!("Syntax error: {reason}"));
    }
    if !is_complete(&result.program, &code) {
        return Err("Syntax error: only a part of the file could be read.".to_owned());
    }
    DepthLimit(0).visit_program(&result.program);
    Ok(use_program(&result.program))
}

/// Whether nothing but space and comments follows the last statement. The parser can
/// also stop early after an error that it does not call fatal.
fn is_complete(program: &Program, code: &str) -> bool {
    let ends = [
        program.hashbang.as_ref().map(|h| h.span.end),
        program.directives.last().map(|d| d.span.end),
        program.body.last().map(|s| s.span().end),
    ];
    let mut end = ends.into_iter().flatten().max().unwrap_or(0);
    let is_space = |from: u32, to: u32| {
        code.get(from as usize..to as usize).is_some_and(|t| t.chars().all(|c| is_blank(c) || c == '\u{85}'))
    };
    for comment in &program.comments {
        if comment.span.start < end {
            continue;
        }
        if !is_space(end, comment.span.start) {
            return false;
        }
        end = comment.span.end;
    }
    // A comment that is never closed runs to the end.
    let rest = &code[end as usize..];
    is_space(end, code.len() as u32) || rest.trim_start_matches(is_blank).starts_with("/*")
}

struct TooDeep;

/// Ends the thread at the first node below the limit. Everything that walks the tree
/// afterwards can recurse freely.
struct DepthLimit(usize);

impl<'a> Visit<'a> for DepthLimit {
    fn enter_node(&mut self, _: AstKind<'a>) {
        self.0 += 1;
        if self.0 > MAX_DEPTH {
            resume_unwind(Box::new(TooDeep));
        }
    }
    fn leave_node(&mut self, _: AstKind<'a>) {
        self.0 -= 1;
    }
}

/// Words that can be repeated or nested without any punctuation from `stack_needed`.
const NESTING_WORDS: &[&str] = &[
    "async", "await", "class", "delete", "do", "else", "extends", "function", "infer", "keyof", "new",
    "readonly", "typeof", "unique", "void", "yield",
];

/// `None` if the file could need more stack than it can get.
fn stack_needed(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let is_word = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$');
    let (mut tokens, mut open, mut at) = (0, 0_usize, 0);
    while let Some(byte) = bytes.get(at) {
        let mut length = 1;
        match byte {
            b'(' | b'[' | b'{' => {
                tokens += 1;
                open += 1;
            }
            b')' | b']' | b'}' => open = open.saturating_sub(1),
            b'<' | b'!' | b'~' | b'-' | b'+' | b'?' | b'=' | b'*' | b':' | b'@' | b'`' => tokens += 1,
            b if is_word(b) => {
                length = bytes[at..].iter().take_while(|b| is_word(b)).count();
                tokens += usize::from(NESTING_WORDS.iter().any(|w| w.as_bytes() == &bytes[at..at + length]));
            }
            _ => {}
        }
        // This count is fooled by brackets in strings. It only saves time: the parser
        // needs minutes for hundreds of thousands of nested parentheses.
        if open > MAX_DEPTH {
            return None;
        }
        at += length;
    }
    Some(BASE_STACK + tokens * STACK_PER_TOKEN).filter(|stack| *stack <= MAX_STACK)
}
