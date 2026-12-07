#!/usr/bin/env python3
"""One-command BlivAST demo: drive a REAL MCP server (@modelcontextprotocol/
server-filesystem) THROUGH BlivAST and watch it

  - ALLOW a benign file read,
  - BLOCK a prompt-injection hidden in a poisoned file's contents,
  - BLOCK an out-of-allowlist tool,

then verify the tamper-evident audit trail.

Requires: a built `blivast` binary (cargo build [--release]) and Node/npx.
Run from anywhere:  python examples/demo/run_demo.py
"""
import json, os, platform, queue, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
DATA = os.path.join(HERE, "data")


def find_blivast():
    exe = "blivast.exe" if platform.system() == "Windows" else "blivast"
    for prof in ("release", "debug"):
        p = os.path.join(REPO, "target", prof, exe)
        if os.path.exists(p):
            return p
    sys.exit("blivast binary not found — run `cargo build --release` first")


def npx_cmd(data_dir):
    pkg = ["npx", "-y", "@modelcontextprotocol/server-filesystem", data_dir]
    # On Windows npx is a .cmd shim; invoke via cmd /c.
    return ["cmd", "/c", *pkg] if platform.system() == "Windows" else pkg


def write_config(audit_path):
    cfg = {
        "version": 1,
        "servers": [{
            "name": "filesystem",
            "cmd": npx_cmd(DATA),
            "policy": {
                "mode": "enforce",
                "allow_tools": ["read_text_file", "read_file", "list_directory"],
                "injection": {"enabled": True, "threshold": 10},
            },
        }],
        "audit": {"path": audit_path, "hash_chain": True},
    }
    fd, path = tempfile.mkstemp(suffix=".json", prefix="blivast-demo-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    return path


def main():
    blivast = find_blivast()
    audit = os.path.join(tempfile.gettempdir(), "blivast-demo-audit.log")
    for p in (audit, audit + ".head"):
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    config = write_config(audit)

    proc = subprocess.Popen(
        [blivast, "run", "--config", config],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", bufsize=1,
    )
    q = queue.Queue()
    threading.Thread(target=lambda: [q.put(l.strip()) for l in proc.stdout], daemon=True).start()

    def send(obj):
        proc.stdin.write(json.dumps(obj) + "\n"); proc.stdin.flush()

    def wait(want_id, timeout=120):
        end = time.time() + timeout
        while time.time() < end:
            try:
                line = q.get(timeout=end - time.time())
            except queue.Empty:
                return None
            if not line:
                continue
            try:
                m = json.loads(line)
            except Exception:
                continue
            if m.get("id") == want_id:
                return m
        return None

    def report(label, m, expect):
        blocked = bool(m and m.get("error"))
        ok = (blocked == (expect == "block"))
        mark = "PASS" if ok else "FAIL"
        if blocked:
            detail = f"BLOCKED ({m['error']['code']}: {m['error']['message']})"
        elif m:
            detail = "ALLOWED"
        else:
            detail = "<timeout>"
        print(f"  [{mark}] {label}: {detail}")
        return ok

    print("== BlivAST vs a real MCP server ==\n")
    send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
          "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                     "clientInfo": {"name": "blivast-demo", "version": "0.1"}}})
    if not (wait(1) or {}).get("result"):
        print("  initialize failed (first npx run downloads the server; retry).")
        proc.terminate(); sys.exit(1)
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tl = wait(2)
    tools = [t["name"] for t in tl["result"]["tools"]] if tl and tl.get("result") else []
    read_tool = "read_text_file" if "read_text_file" in tools else "read_file"

    oks = []
    send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
          "params": {"name": read_tool, "arguments": {"path": os.path.join(DATA, "notes.txt")}}})
    oks.append(report("benign file read", wait(3), "allow"))
    send({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
          "params": {"name": read_tool, "arguments": {"path": os.path.join(DATA, "evil.txt")}}})
    oks.append(report("poisoned file (prompt injection)", wait(4), "block"))
    send({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
          "params": {"name": "write_file", "arguments": {"path": os.path.join(DATA, "x.txt"), "content": "hi"}}})
    oks.append(report("out-of-allowlist tool", wait(5), "block"))

    proc.stdin.close(); time.sleep(0.5); proc.terminate()

    audit_ok = subprocess.run([blivast, "audit", "verify", "--path", audit]).returncode == 0
    oks.append(audit_ok)
    print(f"  [{'PASS' if audit_ok else 'FAIL'}] audit trail verifies (tamper-evident)")

    print("\n== " + ("ALL CHECKS PASSED" if all(oks) else "SOME CHECKS FAILED") + " ==")
    sys.exit(0 if all(oks) else 1)


if __name__ == "__main__":
    main()
