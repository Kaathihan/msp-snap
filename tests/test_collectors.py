"""Unit tests for msp_snap.collectors."""

from __future__ import annotations

import datetime as dt
import json
from unittest.mock import MagicMock, patch

from msp_snap.collectors import (
    capture_snapshot,
    collect_tls_for_host,
    compare_dns_for_host,
    format_uptime,
    parse_linux_ip_addr,
    parse_macos_ifconfig,
    parse_ps_output,
)


def test_format_uptime() -> None:
    assert format_uptime(None) == "unknown"
    assert format_uptime(45) == "0m"
    assert format_uptime(3660) == "1h 1m"
    assert format_uptime(90060) == "1d 1h 1m"


def test_parse_macos_ifconfig() -> None:
    sample = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether aa:bb:cc:dd:ee:ff
\tinet 192.168.1.25 netmask 0xffffff00 broadcast 192.168.1.255
\tstatus: active
"""
    ifaces = parse_macos_ifconfig(sample)
    assert len(ifaces) == 2
    en0 = next(i for i in ifaces if i.name == "en0")
    assert en0.mac == "aa:bb:cc:dd:ee:ff"
    assert en0.addresses == ["192.168.1.25"]
    assert en0.status == "active"


def test_parse_linux_ip_addr() -> None:
    sample = """1: lo    inet 127.0.0.1/8 scope host lo\\ valid_lft forever preferred_lft forever
2: eth0    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0\\ valid_lft forever
2: eth0    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff
"""
    ifaces = parse_linux_ip_addr(sample)
    assert len(ifaces) == 2
    eth0 = next(i for i in ifaces if i.name == "eth0")
    assert eth0.addresses == ["10.0.2.15"]
    assert eth0.mac == "52:54:00:12:34:56"


def test_parse_ps_output() -> None:
    sample = """  PID  %CPU %MEM    RSS USER             COMM
  101   1.2  0.5  20480 root             /usr/sbin/syslogd
  202  42.5  3.1 102400 alice            /Applications/Teams.app/Contents/MacOS/Teams
  303   8.0  1.0  51200 alice            /usr/bin/python3
"""
    procs = parse_ps_output(sample, limit=2)
    assert len(procs) == 2
    assert procs[0].pid == 202
    assert procs[0].name == "Teams"
    assert procs[0].cpu_percent == 42.5
    assert procs[0].memory_mb == 100.0


def test_compare_dns_for_host_match_and_mismatch() -> None:
    doh_payload = json.dumps({"Answer": [{"type": 1, "data": "40.126.1.10"}]}).encode("utf-8")

    with (
        patch("msp_snap.collectors.socket.getaddrinfo") as mock_gai,
        patch("msp_snap.collectors.urllib.request.urlopen") as mock_url,
    ):
        mock_gai.return_value = [(2, 1, 6, "", ("40.126.1.10", 0))]
        mock_resp = MagicMock()
        mock_resp.read.return_value = doh_payload
        mock_resp.__enter__.return_value = mock_resp
        mock_url.return_value = mock_resp

        res = compare_dns_for_host("login.microsoftonline.com")
        assert res.status == "ok"
        assert res.matches is True
        assert res.system_ips == ["40.126.1.10"]
        assert res.doh_ips == ["40.126.1.10"]

        # Now simulate DNS hijacking / mismatch
        mock_gai.return_value = [(2, 1, 6, "", ("198.51.100.99", 0))]
        res_mismatch = compare_dns_for_host("login.microsoftonline.com")
        assert res_mismatch.status == "mismatch"
        assert res_mismatch.matches is False


def test_collect_tls_for_host_expiry_statuses() -> None:
    future_ok = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=90)).strftime(
        "%b %d %H:%M:%S %Y GMT"
    )
    future_warn = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=20)).strftime(
        "%b %d %H:%M:%S %Y GMT"
    )
    past_start = "Jan 01 00:00:00 2025 GMT"

    mock_ssock = MagicMock()
    mock_ssock.version.return_value = "TLSv1.3"
    mock_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    mock_ssock.getpeercert.return_value = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "DigiCert Inc"),),),
        "notBefore": past_start,
        "notAfter": future_ok,
        "subjectAltName": (("DNS", "example.com"),),
    }

    with (
        patch("msp_snap.collectors.socket.create_connection") as mock_conn,
        patch("msp_snap.collectors.ssl.create_default_context") as mock_ctx,
    ):
        mock_conn.return_value.__enter__.return_value = MagicMock()
        mock_ctx.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssock

        ok_tls = collect_tls_for_host("example.com")
        assert ok_tls.status == "ok"
        assert ok_tls.issuer == "DigiCert Inc"
        assert ok_tls.days_remaining is not None and ok_tls.days_remaining >= 89

        mock_ssock.getpeercert.return_value["notAfter"] = future_warn
        warn_tls = collect_tls_for_host("example.com")
        assert warn_tls.status == "warning"


def test_capture_snapshot_redacts_and_summarizes() -> None:
    with (
        patch("msp_snap.collectors.collect_network_info") as mock_net,
        patch("msp_snap.collectors.compare_dns_for_host") as mock_dns,
        patch("msp_snap.collectors.collect_tls_for_host") as mock_tls,
        patch("msp_snap.collectors.collect_top_processes", return_value=[]),
        patch("msp_snap.collectors.collect_recent_errors", return_value=[]),
    ):
        from msp_snap.models import DnsComparison, NetworkInfo, TlsInfo

        mock_net.return_value = NetworkInfo(
            default_gateway="192.168.1.1",
            default_interface="en0",
            dns_servers=["192.168.1.1"],
        )
        mock_dns.return_value = DnsComparison(
            host="login.microsoftonline.com",
            system_ips=["20.190.151.1"],
            doh_ips=["20.190.151.1"],
            matches=True,
            status="ok",
        )
        mock_tls.return_value = TlsInfo(
            host="login.microsoftonline.com",
            issuer="DigiCert",
            days_remaining=60,
            status="ok",
        )

        snap = capture_snapshot(
            hosts=["login.microsoftonline.com"],
            redact_ips=True,
        )
        assert snap.redacted_ips is True
        assert snap.network.default_gateway == "192.168.x.x"
        assert snap.summary.total_checks == 3
        assert snap.summary.passed == 3
        assert snap.summary.failures == 0
