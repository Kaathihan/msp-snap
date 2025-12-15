"""Snapshot comparison engine for msp-snap diff."""

from __future__ import annotations

from msp_snap.models import DiffItem, DiffReport, Snapshot


def diff_snapshots(baseline: Snapshot, current: Snapshot) -> DiffReport:
    """Compare a baseline snapshot against a current snapshot and highlight regressions."""
    changes: list[DiffItem] = []

    # 1. System metadata
    if baseline.system.hostname != current.system.hostname:
        changes.append(
            DiffItem(
                category="system",
                severity="info",
                field="system.hostname",
                baseline=baseline.system.hostname,
                current=current.system.hostname,
                message=f"Hostname changed from {baseline.system.hostname} to {current.system.hostname}",
            )
        )
    if baseline.system.os_version != current.system.os_version:
        changes.append(
            DiffItem(
                category="system",
                severity="info",
                field="system.os_version",
                baseline=baseline.system.os_version,
                current=current.system.os_version,
                message="OS version changed between snapshots",
            )
        )

    # 2. Network gateway, interface, and DNS servers
    if baseline.network.default_gateway != current.network.default_gateway:
        sev = "critical" if not current.network.default_gateway else "warning"
        changes.append(
            DiffItem(
                category="network",
                severity=sev,
                field="network.default_gateway",
                baseline=baseline.network.default_gateway,
                current=current.network.default_gateway,
                message=(
                    f"Default gateway changed: {baseline.network.default_gateway} -> "
                    f"{current.network.default_gateway}"
                ),
            )
        )

    if baseline.network.default_interface != current.network.default_interface:
        changes.append(
            DiffItem(
                category="network",
                severity="warning",
                field="network.default_interface",
                baseline=baseline.network.default_interface,
                current=current.network.default_interface,
                message=(
                    f"Default interface changed: {baseline.network.default_interface} -> "
                    f"{current.network.default_interface}"
                ),
            )
        )

    if sorted(baseline.network.dns_servers) != sorted(current.network.dns_servers):
        changes.append(
            DiffItem(
                category="network",
                severity="warning",
                field="network.dns_servers",
                baseline=baseline.network.dns_servers,
                current=current.network.dns_servers,
                message=(
                    f"Configured DNS servers changed: {baseline.network.dns_servers} -> "
                    f"{current.network.dns_servers}"
                ),
            )
        )

    # 3. DNS comparisons per host
    base_dns = {d.host: d for d in baseline.dns_checks}
    curr_dns = {d.host: d for d in current.dns_checks}
    for host in sorted(set(base_dns) | set(curr_dns)):
        b = base_dns.get(host)
        c = curr_dns.get(host)
        if b is None and c is not None:
            sev = "critical" if c.status == "error" else ("warning" if c.status == "mismatch" else "info")
            changes.append(
                DiffItem(
                    category="dns",
                    severity=sev,
                    field=f"dns.{host}",
                    baseline=None,
                    current=c.status,
                    message=f"New DNS target added: {host} (status={c.status})",
                )
            )
            continue
        if b is not None and c is None:
            changes.append(
                DiffItem(
                    category="dns",
                    severity="info",
                    field=f"dns.{host}",
                    baseline=b.status,
                    current=None,
                    message=f"DNS target removed: {host}",
                )
            )
            continue
        assert b is not None and c is not None

        if sorted(b.system_ips) != sorted(c.system_ips):
            changes.append(
                DiffItem(
                    category="dns",
                    severity="warning" if c.system_ips else "critical",
                    field=f"dns.{host}.system_ips",
                    baseline=b.system_ips,
                    current=c.system_ips,
                    message=f"System DNS IPs changed for {host}: {b.system_ips} -> {c.system_ips}",
                )
            )
        if sorted(b.doh_ips) != sorted(c.doh_ips):
            changes.append(
                DiffItem(
                    category="dns",
                    severity="info",
                    field=f"dns.{host}.doh_ips",
                    baseline=b.doh_ips,
                    current=c.doh_ips,
                    message=f"DoH DNS IPs changed for {host}: {b.doh_ips} -> {c.doh_ips}",
                )
            )
        if b.status != c.status:
            sev = "critical" if c.status == "error" else ("warning" if c.status == "mismatch" else "info")
            changes.append(
                DiffItem(
                    category="dns",
                    severity=sev,
                    field=f"dns.{host}.status",
                    baseline=b.status,
                    current=c.status,
                    message=f"DNS check status changed for {host}: {b.status} -> {c.status}",
                )
            )

    # 4. TLS certificate checks per host
    base_tls = {t.host: t for t in baseline.tls_checks}
    curr_tls = {t.host: t for t in current.tls_checks}
    for host in sorted(set(base_tls) | set(curr_tls)):
        b = base_tls.get(host)
        c = curr_tls.get(host)
        if b is None or c is None:
            continue

        if b.status != c.status:
            sev = "critical" if c.status in {"critical", "error"} else ("warning" if c.status == "warning" else "info")
            changes.append(
                DiffItem(
                    category="tls",
                    severity=sev,
                    field=f"tls.{host}.status",
                    baseline=b.status,
                    current=c.status,
                    message=f"TLS status changed for {host}: {b.status} -> {c.status}",
                )
            )

        if b.issuer != c.issuer:
            changes.append(
                DiffItem(
                    category="tls",
                    severity="warning",
                    field=f"tls.{host}.issuer",
                    baseline=b.issuer,
                    current=c.issuer,
                    message=f"TLS issuer changed for {host}: {b.issuer} -> {c.issuer}",
                )
            )

        if (
            b.days_remaining is not None
            and c.days_remaining is not None
            and (b.days_remaining - c.days_remaining) >= 7
        ):
            sev = "critical" if c.days_remaining <= 14 else "warning"
            changes.append(
                DiffItem(
                    category="tls",
                    severity=sev,
                    field=f"tls.{host}.days_remaining",
                    baseline=b.days_remaining,
                    current=c.days_remaining,
                    message=(
                        f"TLS cert expiry dropped for {host}: "
                        f"{b.days_remaining}d -> {c.days_remaining}d"
                    ),
                )
            )

    # 5. Proxy environment variables
    proxy_fields = ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "system_proxy_detected")
    for pfield in proxy_fields:
        bval = getattr(baseline.proxy, pfield)
        cval = getattr(current.proxy, pfield)
        if bval != cval:
            changes.append(
                DiffItem(
                    category="proxy",
                    severity="warning",
                    field=f"proxy.{pfield}",
                    baseline=bval,
                    current=cval,
                    message=f"Proxy setting {pfield} changed: {bval} -> {cval}",
                )
            )

    if baseline.proxy.other_proxy_vars != current.proxy.other_proxy_vars:
        changes.append(
            DiffItem(
                category="proxy",
                severity="warning",
                field="proxy.other_proxy_vars",
                baseline=baseline.proxy.other_proxy_vars,
                current=current.proxy.other_proxy_vars,
                message="Additional proxy environment variables changed",
            )
        )

    # 6. Failing checks delta
    base_fail = set(baseline.summary.failing_checks)
    curr_fail = set(current.summary.failing_checks)
    for check in sorted(curr_fail - base_fail):
        changes.append(
            DiffItem(
                category="summary",
                severity="critical",
                field="summary.failing_checks",
                baseline=None,
                current=check,
                message=f"New failing check: {check}",
            )
        )
    for check in sorted(base_fail - curr_fail):
        changes.append(
            DiffItem(
                category="summary",
                severity="info",
                field="summary.failing_checks",
                baseline=check,
                current=None,
                message=f"Resolved failing check: {check}",
            )
        )

    summary_counts = {
        "total": len(changes),
        "critical": sum(1 for ch in changes if ch.severity == "critical"),
        "warning": sum(1 for ch in changes if ch.severity == "warning"),
        "info": sum(1 for ch in changes if ch.severity == "info"),
    }

    return DiffReport(
        baseline_captured_at=baseline.captured_at_utc,
        current_captured_at=current.captured_at_utc,
        baseline_host=baseline.system.hostname,
        current_host=current.system.hostname,
        changes=changes,
        summary=summary_counts,
    )
