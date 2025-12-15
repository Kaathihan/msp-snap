"""Command-line interface for msp-snap."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from msp_snap import __version__
from msp_snap.collectors import DEFAULT_DOH_URL, DEFAULT_HOSTS, capture_snapshot
from msp_snap.diff import diff_snapshots
from msp_snap.models import Snapshot
from msp_snap.report import (
    atomic_write_text,
    render_diff_markdown,
    render_html,
    render_json,
    render_markdown,
)


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level ArgumentParser for msp-snap."""
    parser = argparse.ArgumentParser(
        prog="msp-snap",
        description="Ticket-ready endpoint & network flight recorder for MSP technicians.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    capture_p = subparsers.add_parser(
        "capture",
        help="Capture an endpoint & network diagnostic snapshot.",
    )
    capture_p.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output path for JSON snapshot (defaults to snap.json if no other output flag is set).",
    )
    capture_p.add_argument(
        "--md",
        type=Path,
        default=None,
        help="Output path for ticket-ready Markdown report.",
    )
    capture_p.add_argument(
        "--html",
        type=Path,
        default=None,
        help="Output path for self-contained HTML report.",
    )
    capture_p.add_argument(
        "--hosts",
        type=str,
        default=",".join(DEFAULT_HOSTS),
        help="Comma-separated target hostnames for DNS & TLS checks.",
    )
    capture_p.add_argument(
        "--doh-url",
        type=str,
        default=DEFAULT_DOH_URL,
        help="DNS-over-HTTPS JSON endpoint URL.",
    )
    capture_p.add_argument(
        "--redact-ips",
        action="store_true",
        help="Mask internal IPv4 octets (RFC1918, CGNAT, link-local) in output.",
    )
    capture_p.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress stdout summary output.",
    )

    diff_p = subparsers.add_parser(
        "diff",
        help="Compare two JSON snapshots and highlight regressions.",
    )
    diff_p.add_argument("baseline", type=Path, help="Path to baseline snapshot JSON.")
    diff_p.add_argument("current", type=Path, help="Path to current snapshot JSON.")
    diff_p.add_argument(
        "--md",
        type=Path,
        default=None,
        help="Optional output path for Markdown diff report.",
    )
    diff_p.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress stdout diff output.",
    )

    return parser


def _handle_capture(args: argparse.Namespace) -> int:
    hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
    out_path: Path | None = args.out
    if out_path is None and args.md is None and args.html is None:
        out_path = Path("snap.json")

    snapshot = capture_snapshot(
        hosts=hosts,
        redact_ips=args.redact_ips,
        doh_url=args.doh_url,
    )

    written: list[str] = []
    if out_path is not None:
        atomic_write_text(out_path, render_json(snapshot))
        written.append(f"JSON: {out_path}")

    if args.md is not None:
        atomic_write_text(args.md, render_markdown(snapshot))
        written.append(f"Markdown: {args.md}")

    if args.html is not None:
        atomic_write_text(args.html, render_html(snapshot))
        written.append(f"HTML: {args.html}")

    if not args.quiet:
        s = snapshot.summary
        print(
            f"[msp-snap] Host={snapshot.system.hostname} | "
            f"Checks: {s.passed}/{s.total_checks} passed, "
            f"{s.warnings} warnings, {s.failures} failures"
        )
        for item in written:
            print(f"  -> Wrote {item}")

    return 0


def _load_snapshot(path: Path) -> Snapshot:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return Snapshot.from_dict(raw)


def _handle_diff(args: argparse.Namespace) -> int:
    for p in (args.baseline, args.current):
        if not p.exists():
            print(f"Error: snapshot file not found: {p}", file=sys.stderr)
            return 2

    baseline = _load_snapshot(args.baseline)
    current = _load_snapshot(args.current)
    report = diff_snapshots(baseline, current)
    md_text = render_diff_markdown(report)

    if args.md is not None:
        atomic_write_text(args.md, md_text)

    if not args.quiet:
        print(md_text)

    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for msp-snap."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "capture":
        return _handle_capture(args)
    if args.command == "diff":
        return _handle_diff(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
