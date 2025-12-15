"""Unit tests for msp_snap.diff."""

from msp_snap.diff import diff_snapshots
from msp_snap.models import (
    CheckSummary,
    DnsComparison,
    NetworkInfo,
    ProxyEnvInfo,
    Snapshot,
    SystemInfo,
    TlsInfo,
)


def _make_snapshot(
    *,
    gateway: str = "192.168.1.1",
    dns_ips: list[str] | None = None,
    dns_status: str = "ok",
    tls_days: int = 90,
    https_proxy: str | None = None,
    failing_checks: list[str] | None = None,
) -> Snapshot:
    return Snapshot(
        schema_version="1.0",
        captured_at_utc="2026-12-01T00:00:00+00:00",
        redacted_ips=False,
        target_hosts=["login.microsoftonline.com"],
        system=SystemInfo(
            hostname="ws-01",
            os_name="Darwin",
            os_release="24.0.0",
            os_version="Darwin Kernel",
            architecture="arm64",
            python_version="3.14.6",
            uptime_seconds=3600,
            uptime_human="1h 0m",
            boot_time_utc="2026-11-30T23:00:00+00:00",
        ),
        network=NetworkInfo(
            default_gateway=gateway,
            default_interface="en0",
            dns_servers=["192.168.1.1"],
        ),
        dns_checks=[
            DnsComparison(
                host="login.microsoftonline.com",
                system_ips=dns_ips or ["20.190.151.1"],
                doh_ips=["20.190.151.1"],
                matches=(dns_status == "ok"),
                status=dns_status,
            )
        ],
        tls_checks=[
            TlsInfo(
                host="login.microsoftonline.com",
                issuer="DigiCert",
                days_remaining=tls_days,
                status="ok" if tls_days > 30 else "critical",
            )
        ],
        proxy=ProxyEnvInfo(https_proxy=https_proxy),
        top_processes=[],
        recent_errors=[],
        summary=CheckSummary(
            total_checks=3,
            passed=3 if not failing_checks else 2,
            warnings=0,
            failures=len(failing_checks or []),
            failing_checks=failing_checks or [],
        ),
    )


def test_diff_identical_snapshots_reports_zero_changes() -> None:
    snap = _make_snapshot()
    report = diff_snapshots(snap, snap)
    assert report.summary["total"] == 0
    assert report.changes == []


def test_diff_detects_regressions() -> None:
    base = _make_snapshot()
    curr = _make_snapshot(
        gateway="10.0.0.1",
        dns_ips=["198.51.100.5"],
        dns_status="mismatch",
        tls_days=10,
        https_proxy="http://proxy.corp:8080",
        failing_checks=["dns_mismatch:login.microsoftonline.com"],
    )
    report = diff_snapshots(base, curr)
    fields = {c.field for c in report.changes}
    assert "network.default_gateway" in fields
    assert "dns.login.microsoftonline.com.system_ips" in fields
    assert "dns.login.microsoftonline.com.status" in fields
    assert "tls.login.microsoftonline.com.days_remaining" in fields
    assert "proxy.https_proxy" in fields
    assert "summary.failing_checks" in fields
    assert report.summary["critical"] >= 2
