# msp-snap

[![CI](https://github.com/Kaathihan/msp-snap/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/msp-snap/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/msp-snap/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/msp-snap/actions/workflows/codeql.yml)

Zero-dependency Python 3.11+ CLI for capturing endpoint diagnostic snapshots and diffing regressions.

Collects OS details, routing, DNS resolution (System vs DNS-over-HTTPS), TLS certificate health, proxy environment variables, top resource processes, and recent critical system errors. Automatically redacts bearer tokens, API keys, URL passwords, emails, and optionally internal IPv4 addresses, then outputs atomic JSON, ticket-ready Markdown, and self-contained HTML reports.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="msp-snap terminal preview" src="assets/hero-light.svg" width="880">
</picture>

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

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

Capture a default snapshot (`snap.json`):

```bash
msp-snap capture
```

Capture JSON, Markdown, and HTML with target host checks and internal IPv4 redaction:

```bash
msp-snap capture \
  --out snap.json \
  --md ticket.md \
  --html report.html \
  --hosts login.microsoftonline.com,outlook.office365.com \
  --redact-ips
```

Compare two snapshots to spot routing, proxy, or DNS drift:

```bash
msp-snap diff baseline.json current.json --md diff.md
```

## Examples

Runnable scripts and sample output live in [`examples/`](examples/):

- [`examples/demo.sh`](examples/demo.sh) (Bash demo into a temporary directory)
- [`examples/demo.ps1`](examples/demo.ps1) (PowerShell equivalent)
- [`examples/sample-ticket.md`](examples/sample-ticket.md) (generated Markdown report with `--redact-ips`)

```bash
./examples/demo.sh
```

## Tests

```bash
.venv/bin/pytest -q
```

18 tests, all offline.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, controls, known limits, and vulnerability reporting.
