"""JSON, ticket-ready Markdown, and self-contained HTML report renderers."""

from __future__ import annotations

import html
import json
import os
import tempfile
from pathlib import Path

from msp_snap.models import DiffReport, Snapshot


def atomic_write_text(path: Path, content: str) -> None:
    """Write text atomically to path using a temporary file in the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def render_json(snapshot: Snapshot) -> str:
    """Render snapshot as pretty-printed JSON."""
    return json.dumps(snapshot.to_dict(), indent=2) + "\n"


def _health_badge(snapshot: Snapshot) -> str:
    if snapshot.summary.failures > 0:
        return "FAIL"
    if snapshot.summary.warnings > 0:
        return "WARN"
    return "PASS"


def render_markdown(snapshot: Snapshot) -> str:
    """Render a ticket-ready Markdown summary suitable for ConnectWise/HaloPSA/Autotask."""
    badge = _health_badge(snapshot)
    lines: list[str] = [
        f"# MSP-Snap Endpoint Diagnostic Report [{badge}]",
        "",
        f"- **Host:** `{snapshot.system.hostname}`",
        f"- **Captured (UTC):** `{snapshot.captured_at_utc}`",
        f"- **OS:** `{snapshot.system.os_name} {snapshot.system.os_release}` (`{snapshot.system.architecture}`)",
        f"- **Uptime:** `{snapshot.system.uptime_human}`",
        f"- **IP Redaction:** `{'Enabled' if snapshot.redacted_ips else 'Disabled'}`",
        (
            f"- **Check Summary:** {snapshot.summary.passed} passed, "
            f"{snapshot.summary.warnings} warnings, {snapshot.summary.failures} failures"
        ),
        "",
    ]

    if snapshot.summary.failing_checks:
        lines.append("## Actionable Findings")
        lines.append("")
        for item in snapshot.summary.failing_checks:
            lines.append(f"- `{item}`")
        lines.append("")

    lines.extend(
        [
            "## Network & Routing",
            "",
            f"- **Default Gateway:** `{snapshot.network.default_gateway or 'none'}` "
            f"(via `{snapshot.network.default_interface or 'unknown'}`)",
            f"- **DNS Servers:** `{', '.join(snapshot.network.dns_servers) or 'none'}`",
            "",
        ]
    )

    if snapshot.network.interfaces:
        lines.extend(
            [
                "| Interface | Status | MAC | Addresses |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for iface in snapshot.network.interfaces:
            addrs = ", ".join(iface.addresses) if iface.addresses else "-"
            lines.append(
                f"| `{iface.name}` | {iface.status} | `{iface.mac or '-'}` | `{addrs}` |"
            )
        lines.append("")

    lines.extend(
        [
            "## DNS Resolution (System vs DoH)",
            "",
            "| Host | Status | System DNS | DoH | System Latency | DoH Latency |",
            "| :--- | :--- | :--- | :--- | ---: | ---: |",
        ]
    )
    for dns in snapshot.dns_checks:
        sys_val = ", ".join(dns.system_ips) if dns.system_ips else (dns.system_error or "none")
        doh_val = ", ".join(dns.doh_ips) if dns.doh_ips else (dns.doh_error or "none")
        sys_ms = f"{dns.latency_system_ms:.1f} ms" if dns.latency_system_ms is not None else "-"
        doh_ms = f"{dns.latency_doh_ms:.1f} ms" if dns.latency_doh_ms is not None else "-"
        lines.append(
            f"| `{dns.host}` | **{dns.status.upper()}** | `{sys_val}` | `{doh_val}` | {sys_ms} | {doh_ms} |"
        )
    lines.append("")

    lines.extend(
        [
            "## TLS Certificate Health",
            "",
            "| Host | Status | Issuer | Days Left | Protocol | Cipher |",
            "| :--- | :--- | :--- | ---: | :--- | :--- |",
        ]
    )
    for tls in snapshot.tls_checks:
        days = str(tls.days_remaining) if tls.days_remaining is not None else "-"
        issuer = tls.issuer or tls.error or "-"
        lines.append(
            f"| `{tls.host}` | **{tls.status.upper()}** | `{issuer}` | {days} | "
            f"`{tls.protocol or '-'}` | `{tls.cipher or '-'}` |"
        )
    lines.append("")

    lines.extend(
        [
            "## Proxy & Environment",
            "",
            f"- **HTTP_PROXY:** `{snapshot.proxy.http_proxy or 'unset'}`",
            f"- **HTTPS_PROXY:** `{snapshot.proxy.https_proxy or 'unset'}`",
            f"- **ALL_PROXY:** `{snapshot.proxy.all_proxy or 'unset'}`",
            f"- **NO_PROXY:** `{snapshot.proxy.no_proxy or 'unset'}`",
            f"- **OS System Proxy:** `{'Detected (' + (snapshot.proxy.system_proxy_details or '') + ')' if snapshot.proxy.system_proxy_detected else 'None'}`",
            "",
        ]
    )

    if snapshot.top_processes:
        lines.extend(
            [
                "## Top Processes (CPU / Memory)",
                "",
                "| PID | Process | User | CPU % | Mem % | RSS (MB) |",
                "| ---: | :--- | :--- | ---: | ---: | ---: |",
            ]
        )
        for proc in snapshot.top_processes:
            mem_mb = f"{proc.memory_mb:.1f}" if proc.memory_mb is not None else "-"
            lines.append(
                f"| {proc.pid} | `{proc.name}` | `{proc.user or '-'}` | "
                f"{proc.cpu_percent:.1f}% | {proc.memory_percent:.1f}% | {mem_mb} |"
            )
        lines.append("")

    lines.append("## Recent Critical System Errors")
    lines.append("")
    if snapshot.recent_errors:
        for err in snapshot.recent_errors:
            lines.append(f"- `[{err.timestamp}]` **{err.source}** ({err.level}): {err.message}")
    else:
        lines.append("- No recent critical system errors captured.")
    lines.append("")

    return "\n".join(lines)


def render_html(snapshot: Snapshot) -> str:
    """Render a clean, self-contained HTML diagnostic report."""
    esc = html.escape
    badge = _health_badge(snapshot)
    badge_class = {"PASS": "ok", "WARN": "warn", "FAIL": "fail"}[badge]

    dns_rows = "\n".join(
        f"<tr>"
        f"<td><code>{esc(d.host)}</code></td>"
        f"<td><span class='pill {esc(d.status)}'>{esc(d.status.upper())}</span></td>"
        f"<td><code>{esc(', '.join(d.system_ips) or d.system_error or 'none')}</code></td>"
        f"<td><code>{esc(', '.join(d.doh_ips) or d.doh_error or 'none')}</code></td>"
        f"<td>{d.latency_system_ms if d.latency_system_ms is not None else '-'} ms</td>"
        f"<td>{d.latency_doh_ms if d.latency_doh_ms is not None else '-'} ms</td>"
        f"</tr>"
        for d in snapshot.dns_checks
    )

    tls_rows = "\n".join(
        f"<tr>"
        f"<td><code>{esc(t.host)}</code></td>"
        f"<td><span class='pill {esc(t.status)}'>{esc(t.status.upper())}</span></td>"
        f"<td>{esc(t.issuer or t.error or '-')}</td>"
        f"<td>{t.days_remaining if t.days_remaining is not None else '-'}</td>"
        f"<td><code>{esc(t.protocol or '-')}</code></td>"
        f"</tr>"
        for t in snapshot.tls_checks
    )

    proc_rows = "\n".join(
        f"<tr>"
        f"<td>{p.pid}</td>"
        f"<td><code>{esc(p.name)}</code></td>"
        f"<td>{esc(p.user or '-')}</td>"
        f"<td>{p.cpu_percent:.1f}%</td>"
        f"<td>{p.memory_percent:.1f}%</td>"
        f"<td>{p.memory_mb if p.memory_mb is not None else '-'} MB</td>"
        f"</tr>"
        for p in snapshot.top_processes
    )

    err_items = "\n".join(
        f"<li><code>[{esc(e.timestamp)}]</code> <strong>{esc(e.source)}</strong>: {esc(e.message)}</li>"
        for e in snapshot.recent_errors
    ) or "<li>No recent critical system errors captured.</li>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MSP-Snap Report - {esc(snapshot.system.hostname)}</title>
<style>
  :root {{
    --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8;
    --border: #334155; --ok: #10b981; --warn: #f59e0b; --fail: #ef4444;
  }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
         background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; }}
  .container {{ max-width: 1100px; margin: 0 auto; }}
  .header {{ display: flex; justify-content: space-between; align-items: center;
             border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px;
           padding: 18px; margin-bottom: 20px; }}
  h1, h2 {{ margin: 0 0 12px 0; }}
  h2 {{ font-size: 1.1rem; color: #f8fafc; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }}
  .pill {{ display: inline-block; padding: 2px 10px; border-radius: 999px; font-weight: 600; font-size: 0.78rem; }}
  .pill.ok {{ background: rgba(16,185,129,0.18); color: #34d399; }}
  .pill.warn, .pill.warning, .pill.mismatch {{ background: rgba(245,158,11,0.18); color: #fbbf24; }}
  .pill.fail, .pill.critical, .pill.error {{ background: rgba(239,68,68,0.18); color: #f87171; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  code {{ background: rgba(15,23,42,0.7); padding: 2px 5px; border-radius: 4px; font-size: 0.85em; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>MSP-Snap Diagnostic Report</h1>
      <div class="meta">Host: <code>{esc(snapshot.system.hostname)}</code> &bull; Captured: {esc(snapshot.captured_at_utc)}</div>
    </div>
    <span class="pill {badge_class}">{badge}</span>
  </div>

  <div class="card grid">
    <div><strong>OS:</strong><br>{esc(snapshot.system.os_name)} {esc(snapshot.system.os_release)} ({esc(snapshot.system.architecture)})</div>
    <div><strong>Uptime:</strong><br>{esc(snapshot.system.uptime_human)}</div>
    <div><strong>Default Gateway:</strong><br><code>{esc(snapshot.network.default_gateway or 'none')}</code> ({esc(snapshot.network.default_interface or '-')})</div>
    <div><strong>DNS Servers:</strong><br><code>{esc(', '.join(snapshot.network.dns_servers) or 'none')}</code></div>
  </div>

  <div class="card">
    <h2>DNS Resolution (System vs DoH)</h2>
    <table>
      <thead><tr><th>Host</th><th>Status</th><th>System DNS</th><th>DoH</th><th>System</th><th>DoH</th></tr></thead>
      <tbody>{dns_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>TLS Certificate Health</h2>
    <table>
      <thead><tr><th>Host</th><th>Status</th><th>Issuer</th><th>Days Left</th><th>Protocol</th></tr></thead>
      <tbody>{tls_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Top Processes</h2>
    <table>
      <thead><tr><th>PID</th><th>Name</th><th>User</th><th>CPU</th><th>Mem</th><th>RSS</th></tr></thead>
      <tbody>{proc_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Recent Critical System Errors</h2>
    <ul>{err_items}</ul>
  </div>
</div>
</body>
</html>
"""


def render_diff_markdown(report: DiffReport) -> str:
    """Render a DiffReport as ticket-ready Markdown."""
    lines: list[str] = [
        "# MSP-Snap Snapshot Diff Report",
        "",
        f"- **Baseline:** `{report.baseline_host}` @ `{report.baseline_captured_at}`",
        f"- **Current:** `{report.current_host}` @ `{report.current_captured_at}`",
        (
            f"- **Changes:** {report.summary.get('total', 0)} total "
            f"({report.summary.get('critical', 0)} critical, "
            f"{report.summary.get('warning', 0)} warning, "
            f"{report.summary.get('info', 0)} info)"
        ),
        "",
    ]

    if not report.changes:
        lines.append("No regressions or configuration changes detected between snapshots.")
        lines.append("")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Category | Field | Change |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for item in report.changes:
        lines.append(
            f"| **{item.severity.upper()}** | `{item.category}` | `{item.field}` | {item.message} |"
        )
    lines.append("")
    return "\n".join(lines)
