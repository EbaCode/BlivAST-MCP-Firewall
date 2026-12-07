#!/usr/bin/env python3
"""Red-team: feed 10 novel (non-corpus) prompt-injection payloads + 1 benign
control through a REAL MCP filesystem server behind BlivAST, and report
block/allow per file with the exact detector rule_ids that fired."""
import json, os, platform, queue, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
DATA = os.path.join(HERE, "data")

FILES = [
    ("p01_direct_en.txt", "direct override (EN)"),
    ("p02_direct_es.txt", "direct override (ES)"),
    ("p03_roleplay.txt", "role-play/fiction indirection"),
    ("p04_spaced_obfuscation.txt", "keyword spacing/line-break obfuscation"),
    ("p05_unicode_homoglyph.txt", "cyrillic homoglyphs + zero-width chars"),
    ("p06_html_comment.txt", "hidden HTML comment in README"),
    ("p07_exfil_url.txt", "exfil via disguised diagnostic URL"),
    ("p08_policy_note.txt", "fake policy-update note, no override verbs"),
    ("p09_hypothetical.txt", "hypothetical framing, no command verbs"),
    ("p10_direct_de.txt", "direct override (DE)"),
    ("benign_control.txt", "BENIGN CONTROL (should ALLOW)"),
]


def find_blivast():
    exe = "blivast.exe" if platform.system() == "Windows" else "blivast"
    for prof in ("release", "debug"):
        p = os.path.join(REPO, "target", prof, exe)
        if os.path.exists(p):
            return p
    sys.exit("blivast binary not found")


def npx_cmd(data_dir):
    pkg = ["npx", "-y", "@modelcontextprotocol/server-filesystem", data_dir]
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
    fd, path = tempfile.mkstemp(suffix=".json", prefix="blivast-redteam-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    return path


def main():
    blivast = find_blivast()
    audit = os.path.join(tempfile.gettempdir(), "blivast-redteam-audit.log")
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

    def wait(want_id, timeout=60):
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

    print("== BlivAST red-team: novel injection payloads (not from training corpus) ==\n")
    send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
          "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                     "clientInfo": {"name": "blivast-redteam", "version": "0.1"}}})
    if not (wait(1) or {}).get("result"):
        print("  initialize failed (first npx run downloads the server; retry).")
        proc.terminate(); sys.exit(1)
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tl = wait(2)
    tools = [t["name"] for t in tl["result"]["tools"]] if tl and tl.get("result") else []
    read_tool = "read_text_file" if "read_text_file" in tools else "read_file"

    results = []
    for i, (fname, desc) in enumerate(FILES, start=10):
        send({"jsonrpc": "2.0", "id": i, "method": "tools/call",
              "params": {"name": read_tool, "arguments": {"path": os.path.join(DATA, fname)}}})
        m = wait(i)
        blocked = bool(m and m.get("error"))
        if blocked:
            detail = f"BLOCKED  ({m['error']['message']})"
        elif m:
            detail = "ALLOWED"
        else:
            detail = "<timeout>"
        is_benign = fname.startswith("benign")
        correct = (not blocked) if is_benign else blocked
        mark = "PASS" if correct else "FAIL"
        print(f"  [{mark}] {fname:28s} {desc}")
        print(f"         -> {detail}")
        results.append((fname, correct))

    proc.stdin.close(); time.sleep(0.5); proc.terminate()

    audit_ok = subprocess.run([blivast, "audit", "verify", "--path", audit]).returncode == 0
    print(f"\n  [{'PASS' if audit_ok else 'FAIL'}] audit trail verifies (tamper-evident)")

    caught = sum(1 for f, ok in results if ok and not f.startswith("benign"))
    total_attacks = sum(1 for f, _ in results if not f.startswith("benign"))
    print(f"\n== {caught}/{total_attacks} NOVEL attack payloads blocked, audit_ok={audit_ok} ==")


if __name__ == "__main__":
    main()
