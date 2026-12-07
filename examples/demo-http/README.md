# BlivAST HTTP transport demo

Proves the BlivAST gateway guarding a **real MCP server over Streamable
HTTP** end-to-end: the agent talks to BlivAST, BlivAST inspects every
JSON-RPC message and forwards only the allowed ones to the upstream.

```
python examples/demo-http/run_demo.py
```

Needs only a built `blivast` binary (`cargo build --release`) and Python 3.
The upstream MCP-over-HTTP server runs in-process (Python stdlib) — no Node,
no npx.

What it shows:

| Call | Outcome | Why |
|------|---------|-----|
| `read_ok` | **ALLOWED** | benign, in the allowlist |
| `read_evil` | **BLOCKED** | the tool result's text IS a prompt injection — caught in the response, the direction most proxies ignore |
| `delete_all` | **BLOCKED** | not in `allow_tools` (default-deny) |

Finally it runs `blivast audit verify` to confirm the hash-chained audit
trail is intact (tamper-evident).

The same policy chain runs for the stdio transport — see
[`examples/demo/`](../demo/). Transport changes; the guarantees do not.
