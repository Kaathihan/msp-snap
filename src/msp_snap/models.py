"""Data models for msp-snap snapshots and diff reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class SystemInfo:
    """Operating system, host, and uptime metadata."""

    hostname: str
    os_name: str
    os_release: str
    os_version: str
    architecture: str
    python_version: str
    uptime_seconds: int | None
    uptime_human: str
    boot_time_utc: str | None


@dataclass(slots=True)
class NetworkInterface:
    """Network interface address and link state."""

    name: str
    addresses: list[str] = field(default_factory=list)
    mac: str | None = None
    status: str = "unknown"


@dataclass(slots=True)
class NetworkInfo:
    """Host network configuration including default route and DNS resolvers."""

    default_gateway: str | None = None
    default_interface: str | None = None
    dns_servers: list[str] = field(default_factory=list)
    interfaces: list[NetworkInterface] = field(default_factory=list)


@dataclass(slots=True)
class DnsComparison:
    """System DNS vs DNS-over-HTTPS (DoH) resolution comparison for a host."""

    host: str
    system_ips: list[str] = field(default_factory=list)
    system_error: str | None = None
    doh_provider: str = "https://1.1.1.1/dns-query"
    doh_ips: list[str] = field(default_factory=list)
    doh_error: str | None = None
    matches: bool = False
    latency_system_ms: float | None = None
    latency_doh_ms: float | None = None
    status: str = "ok"


@dataclass(slots=True)
class TlsInfo:
    """TLS handshake, certificate chain, and expiry details for an HTTPS host."""

    host: str
    port: int = 443
    subject: str | None = None
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None
    san: list[str] = field(default_factory=list)
    protocol: str | None = None
    cipher: str | None = None
    chain_length: int | None = None
    error: str | None = None
    status: str = "ok"


@dataclass(slots=True)
class ProxyEnvInfo:
    """Detected proxy environment variables and OS proxy settings."""

    http_proxy: str | None = None
    https_proxy: str | None = None
    all_proxy: str | None = None
    no_proxy: str | None = None
    other_proxy_vars: dict[str, str] = field(default_factory=dict)
    system_proxy_detected: bool = False
    system_proxy_details: str | None = None


@dataclass(slots=True)
class ProcessInfo:
    """Top resource-consuming process entry."""

    pid: int
    name: str
    cpu_percent: float
    memory_percent: float
    memory_mb: float | None = None
    user: str | None = None


@dataclass(slots=True)
class SystemErrorEntry:
    """Recent critical system log error entry."""

    timestamp: str
    source: str
    level: str
    message: str


@dataclass(slots=True)
class CheckSummary:
    """Aggregated pass/warn/fail check counts for the snapshot."""

    total_checks: int
    passed: int
    warnings: int
    failures: int
    failing_checks: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Snapshot:
    """Complete endpoint and network flight-recorder snapshot."""

    schema_version: str
    captured_at_utc: str
    redacted_ips: bool
    target_hosts: list[str]
    system: SystemInfo
    network: NetworkInfo
    dns_checks: list[DnsComparison]
    tls_checks: list[TlsInfo]
    proxy: ProxyEnvInfo
    top_processes: list[ProcessInfo]
    recent_errors: list[SystemErrorEntry]
    summary: CheckSummary

    def to_dict(self) -> dict[str, Any]:
        """Serialize the snapshot into a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Snapshot:
        """Reconstruct a Snapshot instance from a parsed JSON dictionary."""
        net_raw = data.get("network", {})
        network = NetworkInfo(
            default_gateway=net_raw.get("default_gateway"),
            default_interface=net_raw.get("default_interface"),
            dns_servers=list(net_raw.get("dns_servers", [])),
            interfaces=[
                NetworkInterface(**iface) for iface in net_raw.get("interfaces", [])
            ],
        )
        return cls(
            schema_version=data.get("schema_version", "1.0"),
            captured_at_utc=data["captured_at_utc"],
            redacted_ips=bool(data.get("redacted_ips", False)),
            target_hosts=list(data.get("target_hosts", [])),
            system=SystemInfo(**data["system"]),
            network=network,
            dns_checks=[DnsComparison(**item) for item in data.get("dns_checks", [])],
            tls_checks=[TlsInfo(**item) for item in data.get("tls_checks", [])],
            proxy=ProxyEnvInfo(**data.get("proxy", {})),
            top_processes=[ProcessInfo(**proc) for proc in data.get("top_processes", [])],
            recent_errors=[
                SystemErrorEntry(**err) for err in data.get("recent_errors", [])
            ],
            summary=CheckSummary(**data["summary"]),
        )


@dataclass(slots=True)
class DiffItem:
    """Single detected change between baseline and current snapshots."""

    category: str
    severity: str  # "info" | "warning" | "critical"
    field: str
    baseline: Any
    current: Any
    message: str


@dataclass(slots=True)
class DiffReport:
    """Comparison report between two snapshots."""

    baseline_captured_at: str
    current_captured_at: str
    baseline_host: str
    current_host: str
    changes: list[DiffItem] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)
