# Security & Responsible Use

`offsec-mcp` is a **dual-use** security tool. It is published for **authorized security
testing, security research, and education only**.

## Acceptable use

- Testing systems you **own**, or for which you hold **explicit written permission**
  (a signed engagement, a bug-bounty program's scope, or your own lab).
- Learning, research, and building defensive tooling.

## Not acceptable

- Scanning, probing, or attacking any system without authorization.
- Using discovered information to gain unauthorized access.

Unauthorized access to computer systems is illegal in most jurisdictions
(e.g. the US CFAA, the UK Computer Misuse Act). **You are solely responsible** for
ensuring you have permission for every target.

## Built-in safeguards

- Active tools (`port_scan`, `http_probe`, `security_headers`) enforce an authorization
  scope and refuse to run against out-of-scope targets.
- Secrets found by `analyze_js` are redacted in output.
- Port scanning is capped per call and uses non-intrusive TCP-connect probes.

## Reporting a vulnerability

Found a security issue in this tool itself? Please open a private advisory via GitHub
Security Advisories rather than a public issue.
