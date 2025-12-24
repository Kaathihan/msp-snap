# Security Policy — msp-snap

## What needs protecting

`msp-snap` captures live endpoint diagnostics (OS metadata, routing tables, DNS/DoH responses, TLS certificates, proxy environment variables, top processes, and recent system error logs) into Markdown, JSON, and HTML reports that are routinely pasted into PSA tickets or shared with third-party vendors.

- **Assets at risk:** Hostnames, internal/public IP addresses, user/domain names, proxy credentials in environment variables (`HTTP_PROXY`/`HTTPS_PROXY`), bearer tokens, API keys, and sensitive command-line arguments in process listings.
- **Threat actors & vectors:** Accidental secret/PII leakage into shared support tickets; maliciously crafted DNS/TLS/log strings causing HTML injection (XSS) when viewing generated HTML reports in a browser; supply-chain tampering in CI/CD.

## Security controls

| Control | How it works | Framework mapping |
|---|---|---|
| Automatic PII & secret redaction (`redactor.py`) | Scrubs tokens, passwords, proxy credentials, and sensitive patterns before writing Markdown, JSON, or HTML reports. | OWASP A02 (Cryptographic / Data Protection), A09 |
| HTML output escaping (`report.py`) | Escapes untrusted endpoint/network strings before embedding into self-contained HTML reports. | OWASP A03 (Injection / XSS) |
| Zero external runtime dependencies | Uses Python 3.11+ standard library only, eliminating third-party PyPI runtime supply-chain exposure. | OWASP A06, SLSA |
| Atomic JSON report writes | Avoids partial/corrupted diagnostic artifacts during interrupted captures. | OWASP A08 (Software & Data Integrity) |
| CI/CD & supply-chain hardening | SHA-pinned GitHub Actions, `permissions: {}` default-deny, `persist-credentials: false`, CodeQL (`security-extended`), and Dependabot 7-day cooldown. | SLSA, OWASP A05 / A06 |

## Secrets & credentials handling

`msp-snap` requires no API keys or credentials to run. Proxy environment variables inspected during capture are redacted by `redactor.py` before report generation. Never disable redaction when exporting reports to external ticketing systems.

## Known limits

- Regex-based redaction is best-effort; custom or non-standard secret formats in process arguments or event logs may not be matched. Review generated reports before attaching to external tickets.
- Does not encrypt generated report files at rest; protect output directories with OS file permissions.
- Read-only local collector — does not authenticate to remote endpoints or validate ticket-system access controls.

## Reporting a vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories rather than opening a public issue:

- **Private advisory:** https://github.com/Kaathihan/msp-snap/security/advisories/new
