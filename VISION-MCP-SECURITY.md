# MCP / AI Agent Security Firewall — Vision & Plan

> Working doc. Captures the full discussion so a future session can resume with full context.
> Date: 2026-11-07

---

## 1. The problem (origin)

Systemic crisis from mass adoption of **generative AI** and **autonomous agents** in software development:

- Alarming rise in **technical debt**, code defects, and **syntactic duplication**.
- Current "AI-assisted" paradigm lacks supervision.
- **Spec-Driven Development (SDD)** proposed as a contractual, structured framework prioritizing quality and predictability over raw speed.
- Serious security risks in agentic architectures like the **Model Context Protocol (MCP)**: thousands of exposed servers, prompt-injection attacks.
- Proposed response: a new **control & governance infrastructure** — semantic verification engines (Rust), zero-trust security proxies, socio-technical analytical frameworks.

## 2. The three attackable layers

1. **AI code quality** (debt / defects / duplication)
   - Detection via AST parsing (tree-sitter) + semantic embeddings → catch type-3/4 clones (semantic, not just copy-paste).
   - Engine in Rust: parse multi-lang → vectors → similarity index. Fast, deterministic.
2. **SDD as executable contract**
   - Spec = source of truth in a structured DSL/YAML → generates tests + invariants.
   - CI gate: AI code must satisfy spec before merge. Spec must be machine-checkable.
3. **Agentic security (MCP)**
   - Zero-trust proxy between agent ↔ MCP servers.
   - Filters prompt injection in tool outputs, scopes tokens, allowlists servers, audits every tool call.

## 3. Monetization filter

Monetizable need = **pain + budget + urgency**.

| Solution | Pain | Budget exists? | Who signs cheque? |
|----------|------|----------------|-------------------|
| Dup / debt detector | Medium | Low — "nice to have" | No one urgent |
| SDD verifier | Medium | Low — culture change, slow sale | No one |
| **MCP security** | **High** | **Yes — security budget exists** | **CISO / security lead** |

**Winner: Agentic (MCP) security.**

Why security wins:
- Security = the one line item a company pays for *before* it breaks (fear, compliance — not diffuse ROI).
- Timing: AI agents entering production 2025-26; nobody has secured the MCP stack yet. Fresh gap.
- Tech debt = engineering problem (contested budget). A breach = board problem (open budget).
- Comparables: Snyk, Wiz → huge valuations selling "we secure your new stack." MCP = the next stack with no guard.

## 4. The product

**"Firewall for AI agents / MCP"**

Core:
- Zero-trust proxy: every agent tool call passes through it.
- **Blocks:** prompt injection in outputs, data exfiltration, out-of-scope tool calls, non-approved MCP servers.
- **Audits:** full log of what each agent did → compliance / forensics.
- **Policies:** e.g. "agent X read-only, never deletes, never touches prod DB."

= control + visibility + blocking. Exactly what a security team buys.

## 5. Monetization model

| Model | How | Fit |
|-------|-----|-----|
| SaaS per seat/agent | $/agent/month | Good at scale |
| Self-host enterprise license | Annual fee | Enterprise demands on-prem security |
| **Open core** | Free core (adoption) + paid enterprise (SSO, audit, policies, SIEM) | **Best** |

**Chosen: open core.** Base proxy open source → distribution + trust (security must be auditable) → charge for governance, compliance, multi-tenant, support.

## 6. Tech stack

- Core engine / proxy: **Rust** (or Go) intercepting MCP **stdio + HTTP** transport.
- Prompt-injection detection: the differentiating **technical moat**.
- Embeddings (if adding code-quality later): local code-embedding model → vector DB (qdrant/local).
- Interface: CLI first → CI plugin → dashboard.

## 7. Path to first dollar

1. **MVP (2-4 weeks):** proxy intercepts MCP stdio, logs + blocks by allowlist.
2. Add **prompt-injection detection** (technical moat).
3. Recruit **3-5 design partners** (startups using AI agents) — free for feedback.
4. **Convert one to paid** when they request an enterprise feature.

## 8. Honest risks

- Platforms (Anthropic) may ship **native MCP security** → could eat us. Mitigate: cross-platform, deep policies, compliance (they won't prioritize those).
- Early market = must **educate the buyer** (slower sale despite high pain).
- Need **security credibility** to sell.

## 9. Decision & next step

**Confirmed direction:** MCP / AI-agent security firewall, open-core.

**Next step:** build the MVP proxy — intercept MCP stdio, log + allowlist block, then first prompt-injection block. Real code.

---

### Open questions for next session
- Language final choice: Rust vs Go for proxy.
- Transport priority: stdio first, HTTP second (confirm).
- Product name / branding.
- Which design-partner profile to target first.
