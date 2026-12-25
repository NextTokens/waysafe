//! Keeps the answers of a long run in a file until it is done. If the run is interrupted, the
//! next one with the same output folder goes on with them instead of asking, and paying, twice.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::json;
use waysafe_core::manifest::sha256;
use waysafe_core::paths::file_in;
use waysafe_core::types::ContentBlock;

use super::{Pending, Provider, Reply, Request, Usage};

const NAME: &str = "answers-so-far.jsonl";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Line {
    /// The sum of the whole request: another question, model or service is another line.
    question: String,
    content: Vec<ContentBlock>,
    stop_reason: String,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
}

pub struct Saved {
    path: PathBuf,
    file: Mutex<File>,
    earlier: HashMap<String, Reply>,
    unanswered: AtomicU64,
}

impl Saved {
    pub fn open(folder: &Path) -> io::Result<Self> {
        fs::create_dir_all(folder)?;
        let path = file_in(folder, NAME);
        let text = match fs::read_to_string(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
            text => text?,
        };
        // The last line can end in the middle.
        let lines = text.lines().filter_map(|line| serde_json::from_str::<Line>(line).ok());
        let earlier = lines.map(|line| {
            let usage = Usage { input_tokens: line.input_tokens, output_tokens: line.output_tokens };
            let reply = Reply { content: line.content, stop_reason: line.stop_reason, usage: Some(usage) };
            (line.question, reply)
        });
        let earlier = earlier.collect();
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        if !text.is_empty() && !text.ends_with('\n') {
            file.write_all(b"\n")?;
        }
        Ok(Self { path, file: Mutex::new(file), earlier, unanswered: AtomicU64::new(0) })
    }

    /// Whether a run in this folder can go on.
    pub fn is_in(folder: &Path) -> bool {
        folder.join(NAME).is_file()
    }

    /// How many answers an interrupted run has left.
    pub fn earlier(&self) -> usize {
        self.earlier.len()
    }

    /// Whether the service failed for a question, so that it is worth asking again. An answer
    /// that cannot be read is an answer: it was paid for, and the report says what is missing.
    pub fn has_gaps(&self) -> bool {
        self.unanswered.load(Ordering::Relaxed) > 0
    }

    /// The report has everything now.
    pub fn remove(self) -> io::Result<()> {
        drop(self.file);
        fs::remove_file(self.path)
    }

    /// An answer that cannot be written is only missing if the run is interrupted.
    fn keep(&self, question: String, reply: &Reply) {
        let usage = reply.usage.clone().unwrap_or_default();
        let line = Line {
            question,
            content: reply.content.clone(),
            stop_reason: reply.stop_reason.clone(),
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
        };
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = file.write_all(format!("{}\n", json!(line)).as_bytes());
    }
}

/// A service whose answers are kept.
pub struct Saving<'a> {
    pub provider: &'a dyn Provider,
    pub saved: &'a Saved,
}

impl Provider for Saving<'_> {
    fn name(&self) -> &str {
        self.provider.name()
    }

    fn complete<'a>(&'a self, request: &'a Request) -> Pending<'a, Result<Reply, String>> {
        Box::pin(async move {
            let Request { model, system_prompt, messages, .. } = request;
            let question =
                sha256(json!([self.name(), model, system_prompt, messages]).to_string().as_bytes());
            if let Some(reply) = self.saved.earlier.get(&question) {
                return Ok(reply.clone());
            }
            let reply = self.provider.complete(request).await;
            match &reply {
                Ok(reply) => self.saved.keep(question, reply),
                Err(_) => _ = self.saved.unanswered.fetch_add(1, Ordering::Relaxed),
            }
            reply
        })
    }
}
