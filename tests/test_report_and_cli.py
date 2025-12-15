"""Integration tests for msp_snap.report and msp_snap.cli."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from msp_snap import cli
from msp_snap.models import (
    CheckSummary,
    DnsComparison,
    NetworkInfo,
    ProxyEnvInfo,
    Snapshot,
    SystemInfo,
    TlsInfo,
)
from msp_snap.report import atomic_write_text, render_html, render_json, render_markdown


def _sample_snapshot(hostname: str = "helpdesk-mac") -> Snapshot:
    return Snapshot(
        schema_version="1.0",
        captured_at_utc="2026-12-01T08:00:00+00:00",
        redacted_ips=False,
        target_hosts=["login.microsoftonline.com"],
        system=SystemInfo(
            hostname=hostname,
            os_name="Darwin",
            os_release="24.1.0",
            os_version="Darwin Kernel",
            architecture="arm64",
            python_version="3.14.6",
            uptime_seconds=7200,
            uptime_human="2h 0m",
            boot_time_utc="2026-12-01T06:00:00+00:00",
        ),
        network=NetworkInfo(
            default_gateway="192.168.1.1",
            default_interface="en0",
            dns_servers=["192.168.1.1"],
        ),
        dns_checks=[
            DnsComparison(
                host="login.microsoftonline.com",
                system_ips=["20.190.151.1"],
                doh_ips=["20.190.151.1"],
                matches=True,
                latency_system_ms=4.2,
                latency_doh_ms=18.5,
                status="ok",
            )
        ],
        tls_checks=[
            TlsInfo(
                host="login.microsoftonline.com",
                issuer="DigiCert",
                days_remaining=120,
                protocol="TLSv1.3",
                cipher="TLS_AES_256_GCM_SHA384",
                status="ok",
            )
        ],
        proxy=ProxyEnvInfo(),
        top_processes=[],
        recent_errors=[],
        summary=CheckSummary(
            total_checks=3,
            passed=3,
            warnings=0,
            failures=0,
            failing_checks=[],
        ),
    )


def test_atomic_write_and_json_roundtrip(tmp_path: Path) -> None:
    snap = _sample_snapshot()
    out_file = tmp_path / "nested" / "snap.json"
    atomic_write_text(out_file, render_json(snap))
    assert out_file.exists()
    assert not list(out_file.parent.glob("*.tmp"))

    loaded = Snapshot.from_dict(json.loads(out_file.read_text(encoding="utf-8")))
    assert loaded.system.hostname == "helpdesk-mac"
    assert loaded.dns_checks[0].host == "login.microsoftonline.com"


def test_markdown_and_html_rendering() -> None:
    snap = _sample_snapshot(hostname="<script>alert(1)</script>")
    md = render_markdown(snap)
    assert "MSP-Snap Endpoint Diagnostic Report [PASS]" in md
    assert "login.microsoftonline.com" in md

    html_out = render_html(snap)
    assert "<!DOCTYPE html>" in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_cli_capture_and_diff(tmp_path: Path) -> None:
    base_snap = _sample_snapshot(hostname="ws-01")
    curr_snap = _sample_snapshot(hostname="ws-01")
    curr_snap.network.default_gateway = "10.0.0.1"

    base_json = tmp_path / "base.json"
    curr_json = tmp_path / "curr.json"
    ticket_md = tmp_path / "ticket.md"
    report_html = tmp_path / "report.html"
    diff_md = tmp_path / "diff.md"

    with patch("msp_snap.cli.capture_snapshot", return_value=base_snap):
        rc = cli.main(
            [
                "capture",
                "--out",
                str(base_json),
                "--md",
                str(ticket_md),
                "--html",
                str(report_html),
            ]
        )
        assert rc == 0

    assert base_json.exists()
    assert ticket_md.exists()
    assert report_html.exists()

    atomic_write_text(curr_json, render_json(curr_snap))
    rc_diff = cli.main(["diff", str(base_json), str(curr_json), "--md", str(diff_md), "--quiet"])
    assert rc_diff == 0
    assert diff_md.exists()
    assert "Default gateway changed" in diff_md.read_text(encoding="utf-8")


def test_cli_diff_missing_file_returns_2(tmp_path: Path) -> None:
    rc = cli.main(["diff", str(tmp_path / "missing1.json"), str(tmp_path / "missing2.json")])
    assert rc == 2
