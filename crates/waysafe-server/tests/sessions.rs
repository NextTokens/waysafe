//! Whole HTTP conversations.

mod common;

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use common::{Answer, Service, list, stored};
use regex::Regex;
use serde_json::{Map, Value, json};
use waysafe_server::http::Limits;

/// What may differ.
struct Normaliser {
    patterns: Vec<(Regex, String)>,
    keys: Vec<(Vec<String>, Regex, String)>,
}

impl Normaliser {
    fn new() -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/expected/normalise.json");
        let rules: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        let regex = |v: &Value| Regex::new(v.as_str().unwrap()).unwrap();
        let braces = Regex::new(r"\$(\d)").unwrap();
        Self {
            patterns: list(&rules["patterns"])
                .iter()
                .map(|p| {
                    (regex(&p["regex"]), braces.replace_all(&text(&p["replace"]), "$${$1}").into_owned())
                })
                .collect(),
            keys: rules["keys"]
                .as_object()
                .unwrap()
                .values()
                .map(|k| {
                    (list(&k["names"]).iter().map(text).collect(), regex(&k["shape"]), text(&k["replace"]))
                })
                .collect(),
        }
    }

    fn text(&self, text: &str) -> String {
        self.patterns
            .iter()
            .fold(text.to_owned(), |text, (p, with)| p.replace_all(&text, with.as_str()).into_owned())
    }

    fn value(&self, value: &Value) -> Value {
        match value {
            Value::String(text) => json!(self.text(text)),
            Value::Array(items) => items.iter().map(|item| self.value(item)).collect(),
            Value::Object(fields) => {
                let field = |(key, value): (&String, &Value)| {
                    let plain = value.as_str().map_or_else(|| value.to_string(), str::to_owned);
                    let rule = self
                        .keys
                        .iter()
                        .find(|(names, shape, _)| names.contains(key) && shape.is_match(&plain));
                    (self.text(key), rule.map_or_else(|| self.value(value), |(_, _, with)| json!(with)))
                };
                Value::Object(fields.iter().map(field).collect())
            }
            other => other.clone(),
        }
    }
}

type Known = HashMap<String, HashMap<&'static str, String>>;

struct Session<'a> {
    service: &'a Service,
    normaliser: &'a Normaliser,
    known: Known,
    folder: String,
}

impl Session<'_> {
    fn fill(&self, text: &str) -> String {
        let place = Regex::new(r"\{(\w+)\.(id|token|trial|scan)\}").unwrap();
        place
            .replace_all(text, |found: &regex::Captures| self.known[&found[1]][&found[2]].clone())
            .into_owned()
    }

    fn hide(&self, text: &str) -> String {
        let mut out = text.replace(&self.folder, "<root:data>");
        for (who, values) in &self.known {
            for what in ["trial", "token"] {
                if let Some(secret) = values.get(what).filter(|secret| !secret.is_empty()) {
                    out = out.replace(secret, &format!("<{who}.{what}>"));
                }
            }
        }
        let waitlist = Regex::new(r"\bwl-[0-9a-f]{8}-[0-9a-f]{3}\b").unwrap();
        self.normaliser.text(&waitlist.replace_all(&out, "wl-<random>"))
    }

    fn json(&self, value: &Value) -> Value {
        self.normaliser.value(&serde_json::from_str(&self.hide(&value.to_string())).unwrap())
    }

    /// In the form of the stored answers.
    fn show(&self, answer: &Answer, is_stream: bool) -> Value {
        let mut headers = Map::new();
        for (name, value) in &answer.headers {
            if ["date", "connection", "keep-alive", "transfer-encoding", "content-length"]
                .contains(&name.as_str())
            {
                continue;
            }
            if name == "set-cookie" {
                let list = headers.entry(name.clone()).or_insert(json!([]));
                list.as_array_mut().unwrap().push(json!(self.hide(value)));
            } else {
                headers.insert(name.clone(), json!(self.hide(value)));
            }
        }
        let content_type = answer.all("content-type").first().copied().unwrap_or_default().to_owned();
        let body = if is_stream && content_type.contains("event-stream") {
            let events = answer.events();
            json!({ "first": self.json(&events[0]), "last": self.json(events.last().unwrap()) })
        } else if content_type.contains("json") && !answer.body.is_empty() {
            self.json(&answer.json())
        } else {
            json!(self.hide(&answer.body))
        };
        json!({ "status": answer.status, "headers": headers, "body": body })
    }

    fn send(&self, step: &Value) -> Answer {
        let headers = step["headers"].as_object().into_iter().flatten();
        let headers: Vec<(String, String)> =
            headers.map(|(k, v)| (k.clone(), self.fill(v.as_str().unwrap()))).collect();
        let headers: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let large = step["bodySize"]
            .as_u64()
            .map(|size| json!({ "email": "a@example.com", "note": "x".repeat(size as usize) }).to_string());
        let body = large.as_deref().or(step["body"].as_str());
        self.service.send(
            step["method"].as_str().unwrap_or("GET"),
            &self.fill(step["path"].as_str().unwrap()),
            &headers,
            body,
        )
    }
}

fn differences(got: &Value, expected: &Value, place: &str, out: &mut Vec<String>) {
    match (got, expected) {
        (Value::Object(a), Value::Object(b)) => {
            let keys: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).collect();
            for key in keys {
                let at = |o: &Map<String, Value>| o.get(key).cloned().unwrap_or(json!("(missing)"));
                differences(&at(a), &at(b), &format!("{place}/{key}"), out);
            }
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            a.iter()
                .zip(b)
                .enumerate()
                .for_each(|(i, (a, b))| differences(a, b, &format!("{place}/{i}"), out));
        }
        (Value::Number(a), Value::Number(b)) if a.as_f64() == b.as_f64() => {}
        _ if got == expected => {}
        _ => out.push(format!("{place}\n      got      {got}\n      expected {expected}")),
    }
}

fn run(session: &Value, normaliser: &Normaliser) -> Vec<String> {
    let name = session["name"].as_str().unwrap();
    let folder = tempfile::tempdir().unwrap();
    let root = waysafe_core::paths::text(&folder.path().canonicalize().unwrap()).unwrap();
    for (file, text) in session["files"].as_object().unwrap() {
        let path = folder.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text.as_str().unwrap().replace("<root:data>", &root)).unwrap();
    }
    let mut env = session["env"].clone();
    env["DATA_DIR"] = json!(root);
    if session["model"] == false {
        env["OPENAI_API_KEY"] = json!("");
    }
    if env["WAYSAFE_ENV"] == "production" {
        env["WAYSAFE_CREATE_STATE"] = json!("true");
    }
    let limit = |key: &str, default: u64| session["limits"][key].as_u64().unwrap_or(default);
    let limits = Limits {
        scans_per_minute: limit("scans", 1000) as u32,
        waitlist_per_minute: limit("waitlist", 1000) as u32,
        streams_per_group: limit("streams", 5) as usize,
        streams: limit("allStreams", 50) as usize,
    };
    let mut service = Service::try_start(folder.path(), &env, limits).unwrap();
    let mut talk = Session { service: &service, normaliser, known: HashMap::new(), folder: root };
    let mut held = vec![];
    let mut out = vec![];
    for (at, step) in list(&session["steps"]).iter().enumerate() {
        if step["release"] == true {
            service.script.gate.send_replace(true);
        } else if let Some(who) = step["wait"].as_str() {
            service.wait(&json!({ "id": talk.known[who]["id"], "accessToken": talk.known[who]["token"] }));
            // Its end is told before it is saved, and a slow disk needs a while for that.
            service.rest();
        } else if let Some(who) = step["hold"].as_str() {
            let known = &talk.known[who];
            let path = format!("/api/scans/{}/events", known["id"]);
            let stream = service.open("GET", &path, &[("x-scan-token", &known["token"])], None);
            // Its place is taken when the first event is there.
            stream.peek(&mut [0]).unwrap();
            held.push((at, step, stream));
        } else {
            let answer = talk.send(step);
            if let Some(who) = step["save"].as_str() {
                let body = answer.json();
                let cookie = |name: &str| {
                    let cookies = answer.all("set-cookie");
                    let cookie = cookies.iter().find_map(|c| c.strip_prefix(name)?.split(';').next());
                    cookie.unwrap_or_default().to_owned()
                };
                let known = HashMap::from([
                    ("id", body["id"].as_str().unwrap().to_owned()),
                    ("token", body["accessToken"].as_str().unwrap().to_owned()),
                    ("trial", cookie("waysafe_trial=")),
                    ("scan", cookie("waysafe_scan=")),
                ]);
                talk.known.insert(who.to_owned(), known);
            }
            let place = format!("{name}[{at}] {} {}", step["method"].as_str().unwrap_or("GET"), step["path"]);
            differences(&talk.show(&answer, step["events"] == true), &step["response"], &place, &mut out);
        }
    }
    for (at, step, stream) in held {
        let got = talk.show(&Answer::read(stream), true);
        differences(&got, &step["response"], &format!("{name}[{at}] held"), &mut out);
    }
    if let Some(expected) = session.get("state") {
        let folder = talk.folder.clone();
        let saved: Value =
            serde_json::from_str(&fs::read_to_string(format!("{folder}/service-state.json")).unwrap())
                .unwrap();
        let mut state = talk.json(&saved);
        for job in state["scans"].as_object_mut().unwrap().values_mut() {
            let job = job.as_object_mut().unwrap();
            if job.get("keepHash").is_none() {
                job.insert("accessTokenHash".to_owned(), json!("<hash>"));
            }
            // Holds hashes of an address and a cookie.
            job.shift_remove("trial");
        }
        let rename = |value: &Value, key: &dyn Fn(&str) -> String| -> Value {
            Value::Object(value.as_object().unwrap().iter().map(|(k, v)| (key(k), v.clone())).collect())
        };
        state["usedTokens"] = rename(&state["usedTokens"], &|k| {
            if k.starts_with("old") { k.to_owned() } else { "<token>".to_owned() }
        });
        let today = waysafe_core::util::time::now_iso()[..10].to_owned();
        state["dailyCounts"] =
            rename(&state["dailyCounts"], &|k| if k == today { "<today>".to_owned() } else { k.to_owned() });
        differences(&state, expected, &format!("{name} state"), &mut out);
    }
    service.stop();
    out
}

#[test]
fn conversations() {
    let stored = stored("sessions.json");
    let normaliser = Normaliser::new();
    let sessions = list(&stored["sessions"]);
    let problems: Vec<String> = std::thread::scope(|scope| {
        let runs: Vec<_> = sessions.iter().map(|session| scope.spawn(|| run(session, &normaliser))).collect();
        runs.into_iter().flat_map(|run| run.join().unwrap()).collect()
    });
    let shown = problems.iter().take(40).cloned().collect::<Vec<_>>().join("\n  ");
    assert!(problems.is_empty(), "{} differences\n  {shown}", problems.len());
}
