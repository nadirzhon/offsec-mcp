# Sample tool output

Real output from `offsec-mcp` tools (secrets are redacted by design — never returned in full).

## `cve_lookup("CVE-2024-3094")`

The xz-utils backdoor — a live NVD lookup:

```json
{
  "id": "CVE-2024-3094",
  "cvss": 10.0,
  "severity": "CRITICAL",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
  "published": "2024-03-29T17:15:21.150",
  "description": "Malicious code was discovered in the upstream tarballs of xz, starting with version 5.6.0. Through a series of complex obfuscations, the liblzma build process extracts a prebuilt object file from a disguised test file ...",
  "references": [
    "https://access.redhat.com/security/cve/CVE-2024-3094",
    "https://www.openwall.com/lists/oss-security/2024/03/29/4",
    "https://www.redhat.com/en/blog/urgent-security-alert-fedora-41-and-rawhide-users"
  ],
  "found": true
}
```

## `analyze_js(<bundle>)`

Extracting secrets, endpoints, and parameters from a JS snippet:

```json
{
  "source": "<inline>",
  "secrets": [
    { "type": "aws_access_key", "match": "AKIAIOSF…MPLE" },
    { "type": "stripe_key",     "match": "sk_live_…p7dc" },
    { "type": "github_token",   "match": "ghp_1234…yz01" }
  ],
  "endpoints": ["/api/v1/users", "/graphql"],
  "parameters": ["id", "role"],
  "summary": "3 secrets, 2 endpoints, 2 params"
}
```

## `port_scan("example.com")` — without scope

Active tools refuse to run against unauthorized targets:

```
ScopeError: Refusing to actively probe 'example.com': no authorization scope is set.
Set OFFSEC_SCOPE (e.g. 'example.com,10.0.0.0/24') or OFFSEC_SCOPE_FILE to the targets
you are permitted to test. Passive OSINT tools work without scope.
```
