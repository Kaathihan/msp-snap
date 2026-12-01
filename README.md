# msp-snap

[![CI](https://github.com/Kaathihan/msp-snap/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/msp-snap/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/msp-snap/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/msp-snap/actions/workflows/codeql.yml)

**Ticket-Ready Endpoint & Network "Flight Recorder" for MSP Tier 1–3 Technicians.**

`msp-snap` is a zero-dependency Python 3.11+ CLI diagnostic tool that captures a point-in-time snapshot of an endpoint's OS, network routing, DNS resolution (System vs DNS-over-HTTPS), TLS certificate health, proxy environment, top resource processes, and recent critical system errors — with automatic PII/secret redaction — and renders ticket-ready Markdown, atomic JSON, and self-contained HTML reports.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="msp-snap terminal preview" src="assets/hero-light.svg" width="880">
</picture>

---

## Architecture

```mermaid
flowchart LR
    CLI["msp-snap CLI (capture / diff)"] --> Collectors["Collectors (OS, Net, DNS vs DoH, TLS, Proxy, Top Procs, Logs)"]
    Collectors --> Redactor["Redactor (Bearer, API Keys, URL Passwords, Emails, Optional Internal IPv4)"]
    Redactor --> Snapshot["Snapshot Model (JSON Schema 1.0)"]
    Snapshot --> JSON["Atomic JSON (snap.json)"]
    Snapshot --> MD["Ticket-Ready Markdown (ticket.md)"]
    Snapshot --> HTML["Self-Contained HTML (report.html)"]
    JSON --> Diff["Diff Engine (baseline vs current)"]
    Diff --> DiffMD["Regression Report (diff.md)"]
```

---

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

---

## Usage Examples

### Capture a Diagnostic Snapshot

```bash
# Default capture (writes snap.json)
msp-snap capture

# Ticket-ready Markdown + HTML + JSON with internal IPv4 redaction
msp-snap capture \
  --out snap.json \
  --md ticket.md \
  --html report.html \
  --hosts login.microsoftonline.com,outlook.office365.com \
  --redact-ips
```

### Compare Two Snapshots (Regression Diff)

```bash
msp-snap diff baseline.json current.json --md diff.md
```

---

## Sample Ticket Output

```markdown
# MSP-Snap Endpoint Diagnostic Report [PASS]

- **Host:** `FINANCE-MBP-04`
- **Captured (UTC):** `2026-12-01T08:05:00+00:00`
- **OS:** `Darwin 24.1.0` (`arm64`)
- **Uptime:** `3d 4h 12m`
- **IP Redaction:** `Enabled`
- **Check Summary:** 5 passed, 0 warnings, 0 failures

## Network & Routing

- **Default Gateway:** `192.168.x.x` (via `en0`)
- **DNS Servers:** `192.168.x.x`

## DNS Resolution (System vs DoH)

| Host | Status | System DNS | DoH | System Latency | DoH Latency |
| :--- | :--- | :--- | :--- | ---: | ---: |
| `login.microsoftonline.com` | **OK** | `20.190.151.1, 40.126.1.10` | `20.190.151.1, 40.126.1.10` | 4.2 ms | 19.4 ms |
| `outlook.office365.com` | **OK** | `52.96.165.130` | `52.96.165.130` | 3.8 ms | 21.0 ms |
```

---

## Field Use Cases

### 1. Tier 1 Escalation with Automatic Secret & IP Redaction
- **Scenario:** A remote finance user reports intermittent Microsoft 365 login timeouts, and Tier 1 needs to escalate full endpoint telemetry to Tier 3 without leaking bearer tokens or internal RFC 1918 subnets into the PSA ticket.
- **Command:** `msp-snap capture --out snap.json --md ticket.md --html report.html --hosts login.microsoftonline.com,outlook.office365.com --redact-ips`
- **Outcome:** Generates a sanitized `ticket.md` and self-contained `report.html` showing System DNS vs. DoH parity, TLS certificate health, and top processes with internal IPv4s and secrets automatically redacted.

### 2. Split-DNS & Proxy Regression After VPN Client Update
- **Scenario:** Following a VPN client upgrade, users on a branch subnet fail to reach internal SaaS portals while public internet works.
- **Command:** `msp-snap diff baseline.json current.json --md diff.md`
- **Outcome:** Pinpoints the exact routing, proxy environment variable, or System-vs-DoH DNS divergence between the healthy baseline and the broken endpoint in a concise `diff.md` report.

---

## Runnable Examples

End-to-end runnable scripts and sample output are available in [`examples/`](examples/):

- [`examples/demo.sh`](examples/demo.sh) — Bash demo script (captures a redacted snapshot into a temporary directory)
- [`examples/demo.ps1`](examples/demo.ps1) — Windows PowerShell equivalent
- [`examples/sample-ticket.md`](examples/sample-ticket.md) — Real generated Markdown ticket report (with `--redact-ips`)

```bash
./examples/demo.sh
```

---

## Running Tests

```bash
.venv/bin/pytest
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
