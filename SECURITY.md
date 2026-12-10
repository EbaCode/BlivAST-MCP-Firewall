# Security Policy

BlivAST is a security tool. If you find a vulnerability in it, please report
it privately so it can be fixed before details become public.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting for this repository:

1. Go to the **Security** tab of this repo.
2. Click **Report a vulnerability**.
3. Describe the issue, steps to reproduce, and impact.

This opens a private advisory visible only to you and the maintainers —
no public issue, no mailing list, no delay waiting for a mailbox to be
checked.

Do not open a public GitHub issue for a security vulnerability.

## What counts as a security issue here

- A bypass of BlivAST's detection or policy enforcement (an injection
  payload, tool-poisoning attempt, or malicious MCP response that should
  have been blocked but was not).
- A way to crash, hang, or make the proxy fail open instead of fail
  closed.
- Memory-safety or supply-chain issues in BlivAST's own code or its
  direct dependencies.

Statistical false positives/negatives in the ML detector (it is a
probabilistic classifier, not a guarantee) are not security
vulnerabilities — open a normal issue for those.

## Response

Expect an initial response within 5 business days. Confirmed
vulnerabilities will be credited in the fix's release notes unless you
ask to stay anonymous.

## Supported versions

Only the latest released version is supported with security fixes.
