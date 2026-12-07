//! Minimal mock MCP server: reads newline-delimited JSON-RPC requests and
//! replies with a result echoing the params. Test fixture only.

use std::io::{self, BufRead, Write};

fn main() {
    let stdin = io::stdin();
    let mut out = io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(&line).unwrap_or(serde_json::Value::Null);
        let id = v.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let params = v.get("params").cloned().unwrap_or(serde_json::Value::Null);
        let resp = serde_json::json!({"jsonrpc":"2.0","id":id,"result":{"echo":params}});
        writeln!(out, "{resp}").unwrap();
        out.flush().unwrap();
    }
}
