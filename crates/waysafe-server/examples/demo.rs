//! The service with an invented repository and a scripted model, for looking at the page:
//! `cargo run -p waysafe-server --example demo`. Repositories whose name starts with
//! `gate` wait for a line on standard input. Ends with standard input.

#[path = "../tests/common/mod.rs"]
mod common;

use serde_json::json;

fn main() {
    let folder = tempfile::tempdir().expect("a temporary folder");
    let mut service = common::Service::start(folder.path(), json!({ "WAYSAFE_SHUTDOWN_SECONDS": "0" }));
    println!("http://{}", service.address);
    for _ in std::io::stdin().lines() {
        service.script.gate.send_replace(true);
    }
    service.stop();
}
