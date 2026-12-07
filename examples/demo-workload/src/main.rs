//! Harmless demonstration workload for OORT Phase 1 MVP testing.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let app_id = env::var("OORT_APP_ID").unwrap_or_else(|_| "demo-workload".to_string());
    let app_ver = env::var("OORT_APP_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let digest = env::var("OORT_CAPSULE_DIGEST").unwrap_or_else(|_| "unverified-local".to_string());
    let sim = env::var("OORT_SIMULATED_RUNTIME").unwrap_or_else(|_| "0".to_string());

    let config_status = if Path::new("model-config.json").exists() {
        match fs::read_to_string("model-config.json") {
            Ok(text) => format!("loaded model-config.json ({} bytes)", text.len()),
            Err(e) => format!("failed reading model-config.json: {e}"),
        }
    } else {
        "no local model-config.json in cwd".to_string()
    };

    println!(
        "demo-workload: app={app_id} version={app_ver} digest={digest} simulated_runtime={sim} status=\"{config_status}\""
    );
}
