# Injection `sanitize` action — design

**Status:** approved (self-approved under standing authorization)
**Date:** 2026-11-08

## Problem

Injection detection has one outcome today: `block` (Deny `-32002`). Block-only
is brittle in production — a single false positive on legitimate tool output
silently breaks the agent (the whole response is refused). `mode: monitor`
already provides the global observe-without-block path (detect + audit, pass
through unchanged), but monitor passes the *dirty* content to the model. There
is no option that keeps the agent working **and** removes the injection.

## Goal

Add a `sanitize` action: when injection is detected, strip the offending
content and forward a cleaned message, so the agent keeps a usable response
with the poison removed. Deterministic, coordinate-safe, fail-closed.

## Design

### Config

Extend `policy.injection` with an optional `action`:

```yaml
policy:
  injection:
    enabled: true
    threshold: 10
    action: block        # block (default) | sanitize
```

- New enum `Action { Block, Sanitize }`, `#[serde(rename_all = "snake_case")]`,
  default `Block`. Absent `action` ⇒ `Block` (current behavior, no change).
- No new validation rules; any `enabled` injection config accepts either action.

### DetectAdapter

`DetectAdapter` gains an `action: Action` field (wired from config by the CLI).
Behavior changes only on a `Suspicious` aggregate verdict:

- **Block** (unchanged): `Deny { -32002, "injection suspected: <rule_ids>" }`.
- **Sanitize**: rebuild the message, replacing every **string leaf that
  individually scans `Suspicious`** with the placeholder
  `"[redacted by BlivAST: possible prompt injection]"`. Then re-scan the
  sanitized aggregate:
  - now `Clean` ⇒ `Mutate(cleaned)` (agent gets the response, poison gone);
  - still `Suspicious` ⇒ `Deny { -32002 }` (could not localize — fail closed).

The fail-closed paths are unchanged and ignore the action: an over-cap payload
(`within_cap == false`) is always `Deny` — content that cannot be scanned
cannot be sanitized.

### Coordinate safety

Finding spans are in **normalized** coordinates and do not map back to the raw
string, so sanitize never does surgical span redaction. It replaces whole
string leaves, deciding per leaf with its own scan. A split-across-leaves
injection that trips only in aggregate produces no per-leaf hit; the mandatory
re-scan of the sanitized message then still sees it and the adapter denies.
Sanitize therefore never forwards content that still scans suspicious.

### Scope of the walk

Sanitize mirrors what block scans: `Response.result`, `Response.error`
(`message` + `data`), and `Notification` / `Request` `params`. Non-string
leaves pass through untouched.

### CLI

`build_chain` reads `injection.action` and constructs the `DetectAdapter`
accordingly. All other wiring (proxy, gateway, `mode: monitor` downgrade,
`Mutate` threading in the chain) is unchanged — the chain already threads and
returns `Mutate`.

## Out of scope

- `warn` action — `mode: monitor` already is the observe path.
- Surgical in-leaf redaction (needs raw-coordinate findings; future).
- ML-based sanitize.

## Tests (TDD)

- config: `action: sanitize` parses; absent ⇒ `Block`.
- adapter: injection + `Sanitize` ⇒ `Mutate` whose flagged leaf is the
  placeholder and whose benign sibling leaves are untouched.
- adapter: injection + `Block` ⇒ `Deny` (regression, unchanged).
- adapter: a payload that trips only in aggregate (per-leaf clean) + `Sanitize`
  ⇒ `Deny` (fail-closed localization guard).
- adapter: clean payload + `Sanitize` ⇒ `Allow`.
- over-cap + `Sanitize` ⇒ `Deny` (fail-closed).
