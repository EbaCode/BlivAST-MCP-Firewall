//! Mock MCP server that reads one request then exits WITHOUT replying,
//! simulating a mid-session crash. Test fixture only.

use std::io::BufRead;

fn main() {
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    std::process::exit(3);
}
