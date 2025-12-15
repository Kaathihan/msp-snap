"""System, network, DNS, TLS, proxy, process, and log collectors for msp-snap."""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from msp_snap.models import (
    CheckSummary,
    DnsComparison,
    NetworkInfo,
    NetworkInterface,
    ProcessInfo,
    ProxyEnvInfo,
    Snapshot,
    SystemErrorEntry,
    SystemInfo,
    TlsInfo,
)
from msp_snap.redactor import redact_structure

DEFAULT_HOSTS = ["login.microsoftonline.com", "outlook.office365.com"]
DEFAULT_DOH_URL = "https://1.1.1.1/dns-query"


def _run_cmd(args: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    """Run a subprocess command safely with a timeout, returning (rc, stdout, stderr)."""
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return -1, "", str(exc)


def format_uptime(seconds: int | None) -> str:
    """Format uptime seconds into a concise human-readable duration."""
    if seconds is None or seconds < 0:
        return "unknown"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


def collect_system_info() -> SystemInfo:
    """Collect OS, hostname, architecture, and uptime information."""
    os_name = platform.system()
    uptime_seconds: int | None = None
    boot_time_utc: str | None = None

    if os_name == "Darwin":
        rc, out, _ = _run_cmd(["sysctl", "-n", "kern.boottime"])
        if rc == 0:
            match = re.search(r"sec\s*=\s*(\d+)", out)
            if match:
                boot_ts = int(match.group(1))
                uptime_seconds = max(0, int(time.time()) - boot_ts)
                boot_time_utc = dt.datetime.fromtimestamp(
                    boot_ts, tz=dt.timezone.utc
                ).isoformat()
    elif os_name == "Linux":
        proc_uptime = Path("/proc/uptime")
        if proc_uptime.exists():
            try:
                raw = proc_uptime.read_text(encoding="utf-8").strip().split()[0]
                uptime_seconds = max(0, int(float(raw)))
                boot_ts = int(time.time()) - uptime_seconds
                boot_time_utc = dt.datetime.fromtimestamp(
                    boot_ts, tz=dt.timezone.utc
                ).isoformat()
            except (OSError, ValueError, IndexError):
                pass

    return SystemInfo(
        hostname=socket.gethostname(),
        os_name=os_name,
        os_release=platform.release(),
        os_version=platform.version(),
        architecture=platform.machine(),
        python_version=platform.python_version(),
        uptime_seconds=uptime_seconds,
        uptime_human=format_uptime(uptime_seconds),
        boot_time_utc=boot_time_utc,
    )


def parse_macos_ifconfig(output: str) -> list[NetworkInterface]:
    """Parse macOS `ifconfig` output into NetworkInterface objects."""
    interfaces: list[NetworkInterface] = []
    current: NetworkInterface | None = None

    for line in output.splitlines():
        if not line:
            continue
        if not line[0].isspace():
            if current is not None:
                interfaces.append(current)
            name = line.split(":", 1)[0].strip()
            status = "up" if "UP" in line else "down"
            current = NetworkInterface(name=name, status=status)
            continue

        if current is None:
            continue

        stripped = line.strip()
        if stripped.startswith("ether "):
            parts = stripped.split()
            if len(parts) >= 2:
                current.mac = parts[1]
        elif stripped.startswith("inet "):
            parts = stripped.split()
            if len(parts) >= 2:
                current.addresses.append(parts[1])
        elif stripped.startswith("inet6 "):
            parts = stripped.split()
            if len(parts) >= 2:
                addr = parts[1].split("%", 1)[0]
                current.addresses.append(addr)
        elif stripped.startswith("status:"):
            current.status = stripped.split(":", 1)[1].strip()

    if current is not None:
        interfaces.append(current)

    return [iface for iface in interfaces if iface.addresses or iface.status == "active"]


def parse_linux_ip_addr(output: str) -> list[NetworkInterface]:
    """Parse Linux `ip -o addr` output into NetworkInterface objects."""
    by_name: dict[str, NetworkInterface] = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        name = parts[1].rstrip(":")
        iface = by_name.setdefault(name, NetworkInterface(name=name, status="up"))
        family = parts[2]
        if family in {"inet", "inet6"}:
            addr = parts[3].split("/", 1)[0]
            if addr not in iface.addresses:
                iface.addresses.append(addr)
        elif family == "link/ether":
            iface.mac = parts[3]
    return list(by_name.values())


def _parse_resolv_conf(path: Path = Path("/etc/resolv.conf")) -> list[str]:
    """Extract nameserver IP addresses from /etc/resolv.conf."""
    if not path.exists():
        return []
    servers: list[str] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if stripped.startswith("nameserver "):
                parts = stripped.split()
                if len(parts) >= 2 and parts[1] not in servers:
                    servers.append(parts[1])
    except OSError:
        pass
    return servers


def collect_network_info() -> NetworkInfo:
    """Collect default gateway, default interface, DNS resolvers, and interfaces."""
    os_name = platform.system()
    default_gateway: str | None = None
    default_interface: str | None = None
    dns_servers: list[str] = []
    interfaces: list[NetworkInterface] = []

    if os_name == "Darwin":
        rc, out, _ = _run_cmd(["route", "-n", "get", "default"])
        if rc == 0:
            for line in out.splitlines():
                stripped = line.strip()
                if stripped.startswith("gateway:"):
                    default_gateway = stripped.split(":", 1)[1].strip()
                elif stripped.startswith("interface:"):
                    default_interface = stripped.split(":", 1)[1].strip()

        rc, out, _ = _run_cmd(["scutil", "--dns"])
        if rc == 0:
            for line in out.splitlines():
                stripped = line.strip()
                if stripped.startswith("nameserver["):
                    ip = stripped.split(":", 1)[1].strip()
                    if ip not in dns_servers:
                        dns_servers.append(ip)
        if not dns_servers:
            dns_servers = _parse_resolv_conf()

        rc, out, _ = _run_cmd(["ifconfig"])
        if rc == 0:
            interfaces = parse_macos_ifconfig(out)
    else:
        rc, out, _ = _run_cmd(["ip", "route", "show", "default"])
        if rc == 0:
            match_gw = re.search(r"default via (\S+)", out)
            match_dev = re.search(r"dev (\S+)", out)
            if match_gw:
                default_gateway = match_gw.group(1)
            if match_dev:
                default_interface = match_dev.group(1)

        dns_servers = _parse_resolv_conf()
        rc, out, _ = _run_cmd(["ip", "-o", "addr"])
        if rc == 0:
            interfaces = parse_linux_ip_addr(out)
        else:
            rc, out, _ = _run_cmd(["ifconfig"])
            if rc == 0:
                interfaces = parse_macos_ifconfig(out)

    return NetworkInfo(
        default_gateway=default_gateway,
        default_interface=default_interface,
        dns_servers=dns_servers,
        interfaces=interfaces,
    )


def _resolve_system_dns(host: str) -> tuple[list[str], float | None, str | None]:
    """Resolve host via OS resolver, returning (ips, latency_ms, error)."""
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        ips = sorted({str(info[4][0]) for info in infos if info[4]})
        return ips, latency_ms, None
    except OSError as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return [], latency_ms, str(exc)


def _resolve_doh_dns(
    host: str, doh_url: str = DEFAULT_DOH_URL, timeout: float = 4.0
) -> tuple[list[str], float | None, str | None]:
    """Resolve host via DNS-over-HTTPS JSON API, returning (ips, latency_ms, error)."""
    query = urllib.parse.urlencode({"name": host, "type": "A"})
    url = f"{doh_url}?{query}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": "msp-snap/0.1.0",
        },
    )
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        answers = payload.get("Answer", [])
        ips = sorted(
            {
                str(ans["data"])
                for ans in answers
                if ans.get("type") == 1 and ans.get("data")
            }
        )
        return ips, latency_ms, None
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return [], latency_ms, str(exc)


def compare_dns_for_host(
    host: str, doh_url: str = DEFAULT_DOH_URL, timeout: float = 4.0
) -> DnsComparison:
    """Compare system DNS resolution against DoH for a single host."""
    sys_ips, sys_ms, sys_err = _resolve_system_dns(host)
    doh_ips, doh_ms, doh_err = _resolve_doh_dns(host, doh_url=doh_url, timeout=timeout)

    if sys_err or doh_err:
        status = "error"
        matches = False
    elif not sys_ips or not doh_ips:
        status = "mismatch"
        matches = False
    elif set(sys_ips) & set(doh_ips):
        status = "ok"
        matches = True
    else:
        status = "mismatch"
        matches = False

    return DnsComparison(
        host=host,
        system_ips=sys_ips,
        system_error=sys_err,
        doh_provider=doh_url,
        doh_ips=doh_ips,
        doh_error=doh_err,
        matches=matches,
        latency_system_ms=sys_ms,
        latency_doh_ms=doh_ms,
        status=status,
    )


def _extract_cert_name(rdns: tuple[Any, ...]) -> str | None:
    """Extract commonName or organizationName from an ssl cert subject/issuer tuple."""
    fields: dict[str, str] = {}
    for rdn in rdns:
        for key, value in rdn:
            fields[key] = value
    return fields.get("commonName") or fields.get("organizationName")


def collect_tls_for_host(host: str, port: int = 443, timeout: float = 5.0) -> TlsInfo:
    """Inspect TLS certificate chain, protocol, and expiry for an HTTPS host."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                protocol = ssock.version()
                cipher_info = ssock.cipher()
                cipher = cipher_info[0] if cipher_info else None
                chain_length: int | None = None
                if hasattr(ssock, "get_verified_chain"):
                    try:
                        chain_length = len(ssock.get_verified_chain())
                    except Exception:
                        chain_length = None

        not_before_raw = cert.get("notBefore")
        not_after_raw = cert.get("notAfter")
        days_remaining: int | None = None
        not_before_iso: str | None = None
        not_after_iso: str | None = None

        if not_before_raw:
            ts = ssl.cert_time_to_seconds(not_before_raw)
            not_before_iso = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).isoformat()
        if not_after_raw:
            ts = ssl.cert_time_to_seconds(not_after_raw)
            not_after_dt = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
            not_after_iso = not_after_dt.isoformat()
            delta = not_after_dt - dt.datetime.now(tz=dt.timezone.utc)
            days_remaining = delta.days

        san = [
            str(val)
            for kind, val in cert.get("subjectAltName", ())
            if kind == "DNS"
        ]

        status = "ok"
        if days_remaining is not None:
            if days_remaining < 0 or days_remaining <= 14:
                status = "critical"
            elif days_remaining <= 30:
                status = "warning"

        return TlsInfo(
            host=host,
            port=port,
            subject=_extract_cert_name(cert.get("subject", ())),
            issuer=_extract_cert_name(cert.get("issuer", ())),
            not_before=not_before_iso,
            not_after=not_after_iso,
            days_remaining=days_remaining,
            san=san[:10],
            protocol=protocol,
            cipher=cipher,
            chain_length=chain_length,
            error=None,
            status=status,
        )
    except (ssl.SSLError, OSError, TimeoutError, ValueError) as exc:
        return TlsInfo(
            host=host,
            port=port,
            error=str(exc),
            status="error",
        )


def collect_proxy_info() -> ProxyEnvInfo:
    """Detect proxy environment variables and OS-level proxy configuration."""
    env_ci = {k.upper(): v for k, v in os.environ.items()}
    http_proxy = env_ci.get("HTTP_PROXY")
    https_proxy = env_ci.get("HTTPS_PROXY")
    all_proxy = env_ci.get("ALL_PROXY")
    no_proxy = env_ci.get("NO_PROXY")

    standard_keys = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
    other_proxy_vars = {
        k: v
        for k, v in os.environ.items()
        if "PROXY" in k.upper() and k.upper() not in standard_keys
    }

    system_proxy_detected = False
    system_proxy_details: str | None = None
    if platform.system() == "Darwin":
        rc, out, _ = _run_cmd(["scutil", "--proxy"])
        if rc == 0:
            enabled_flags = re.findall(r"(HTTPEnable|HTTPSEnable|ProxyAutoConfigEnable)\s*:\s*1", out)
            if enabled_flags:
                system_proxy_detected = True
                system_proxy_details = ", ".join(sorted(set(enabled_flags)))

    return ProxyEnvInfo(
        http_proxy=http_proxy,
        https_proxy=https_proxy,
        all_proxy=all_proxy,
        no_proxy=no_proxy,
        other_proxy_vars=other_proxy_vars,
        system_proxy_detected=system_proxy_detected,
        system_proxy_details=system_proxy_details,
    )


def parse_ps_output(output: str, limit: int = 8) -> list[ProcessInfo]:
    """Parse `ps -axo pid,pcpu,pmem,rss,user,comm` output into ProcessInfo list."""
    processes: list[ProcessInfo] = []
    for line in output.splitlines()[1:]:
        parts = line.strip().split(None, 5)
        if len(parts) < 6:
            continue
        try:
            pid = int(parts[0])
            cpu = float(parts[1])
            mem = float(parts[2])
            rss_kb = float(parts[3])
            user = parts[4]
            comm = Path(parts[5]).name or parts[5]
            processes.append(
                ProcessInfo(
                    pid=pid,
                    name=comm,
                    cpu_percent=round(cpu, 1),
                    memory_percent=round(mem, 1),
                    memory_mb=round(rss_kb / 1024.0, 1),
                    user=user,
                )
            )
        except ValueError:
            continue
    processes.sort(key=lambda p: (p.cpu_percent, p.memory_percent), reverse=True)
    return processes[:limit]


def collect_top_processes(limit: int = 8) -> list[ProcessInfo]:
    """Collect top CPU/memory processes using `ps`."""
    rc, out, _ = _run_cmd(["ps", "-axo", "pid,pcpu,pmem,rss,user,comm"], timeout=5.0)
    if rc != 0 or not out.strip():
        return []
    return parse_ps_output(out, limit=limit)


def collect_recent_errors(limit: int = 10) -> list[SystemErrorEntry]:
    """Collect recent critical system errors (macOS unified log / Linux journalctl)."""
    os_name = platform.system()
    entries: list[SystemErrorEntry] = []

    if os_name == "Darwin":
        rc, out, _ = _run_cmd(
            [
                "log",
                "show",
                "--last",
                "5m",
                "--predicate",
                "messageType == 17",
                "--style",
                "compact",
            ],
            timeout=4.0,
        )
        if rc == 0 and out.strip():
            for line in out.splitlines():
                if not line.strip() or line.startswith("Timestamp"):
                    continue
                parts = line.split(None, 4)
                if len(parts) >= 5:
                    entries.append(
                        SystemErrorEntry(
                            timestamp=f"{parts[0]} {parts[1]}",
                            source=parts[3],
                            level="fault",
                            message=parts[4][:240],
                        )
                    )
                if len(entries) >= limit:
                    break
    elif os_name == "Linux":
        rc, out, _ = _run_cmd(
            ["journalctl", "-p", "err", "-n", str(limit), "--no-pager", "-o", "short-iso"],
            timeout=4.0,
        )
        if rc == 0 and out.strip():
            for line in out.splitlines():
                if line.startswith("--") or not line.strip():
                    continue
                parts = line.split(None, 3)
                if len(parts) >= 4:
                    entries.append(
                        SystemErrorEntry(
                            timestamp=parts[0],
                            source=parts[2].rstrip(":"),
                            level="error",
                            message=parts[3][:240],
                        )
                    )

    return entries[:limit]


def _build_summary(
    network: NetworkInfo,
    dns_checks: list[DnsComparison],
    tls_checks: list[TlsInfo],
) -> CheckSummary:
    """Compute pass/warning/failure summary across collected checks."""
    total = 0
    passed = 0
    warnings = 0
    failures = 0
    failing_checks: list[str] = []

    total += 1
    if network.default_gateway and network.dns_servers:
        passed += 1
    elif network.default_gateway or network.dns_servers:
        warnings += 1
    else:
        failures += 1
        failing_checks.append("network:missing_gateway_and_dns")

    for dns in dns_checks:
        total += 1
        if dns.status == "ok":
            passed += 1
        elif dns.status == "mismatch":
            warnings += 1
            failing_checks.append(f"dns_mismatch:{dns.host}")
        else:
            failures += 1
            failing_checks.append(f"dns_error:{dns.host}")

    for tls in tls_checks:
        total += 1
        if tls.status == "ok":
            passed += 1
        elif tls.status == "warning":
            warnings += 1
            failing_checks.append(f"tls_expiring:{tls.host}")
        else:
            failures += 1
            failing_checks.append(f"tls_{tls.status}:{tls.host}")

    return CheckSummary(
        total_checks=total,
        passed=passed,
        warnings=warnings,
        failures=failures,
        failing_checks=failing_checks,
    )


def capture_snapshot(
    hosts: list[str] | None = None,
    *,
    redact_ips: bool = False,
    doh_url: str = DEFAULT_DOH_URL,
) -> Snapshot:
    """Capture a complete, redacted endpoint & network flight-recorder snapshot."""
    target_hosts = [h.strip() for h in (hosts or DEFAULT_HOSTS) if h.strip()]

    system_info = collect_system_info()
    network_info = collect_network_info()
    proxy_info = collect_proxy_info()
    top_processes = collect_top_processes()
    recent_errors = collect_recent_errors()

    dns_checks: list[DnsComparison] = []
    tls_checks: list[TlsInfo] = []

    if target_hosts:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(target_hosts) * 2)) as pool:
            dns_futures = {
                pool.submit(compare_dns_for_host, host, doh_url): host
                for host in target_hosts
            }
            tls_futures = {
                pool.submit(collect_tls_for_host, host): host
                for host in target_hosts
            }
            dns_by_host = {host: fut.result() for fut, host in dns_futures.items()}
            tls_by_host = {host: fut.result() for fut, host in tls_futures.items()}

        dns_checks = [dns_by_host[h] for h in target_hosts]
        tls_checks = [tls_by_host[h] for h in target_hosts]

    summary = _build_summary(network_info, dns_checks, tls_checks)

    snapshot = Snapshot(
        schema_version="1.0",
        captured_at_utc=dt.datetime.now(tz=dt.timezone.utc).isoformat(),
        redacted_ips=redact_ips,
        target_hosts=target_hosts,
        system=system_info,
        network=network_info,
        dns_checks=dns_checks,
        tls_checks=tls_checks,
        proxy=proxy_info,
        top_processes=top_processes,
        recent_errors=recent_errors,
        summary=summary,
    )

    redacted_dict = redact_structure(snapshot.to_dict(), redact_ips=redact_ips)
    return Snapshot.from_dict(redacted_dict)
