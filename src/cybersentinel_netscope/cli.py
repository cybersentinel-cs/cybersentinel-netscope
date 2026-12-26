"""Command-line interface for CyberSentinel NetScope."""

import argparse
import csv
import io
import json
import sys
from pathlib import Path

from cybersentinel_netscope import __version__
from cybersentinel_netscope.models import ScanReport
from cybersentinel_netscope.scanner import ScannerError, TCPScanner
from cybersentinel_netscope.targets import TargetError, parse_ports, parse_targets


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cs-netscope",
        description="Bounded TCP discovery for authorized network assessments.",
        epilog="Only scan systems and networks you own or are explicitly authorized to assess.",
    )
    parser.add_argument(
        "target", help="IPv4/IPv6 address or CIDR range; hostnames are not accepted."
    )
    parser.add_argument(
        "--ports",
        default="22,80,443,445,3389",
        help="Comma-separated TCP ports and ranges (default: 22,80,443,445,3389).",
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0, help="Connection timeout, 0.1-5 seconds."
    )
    parser.add_argument("--workers", type=int, default=32, help="Concurrent checks, 1-128.")
    parser.add_argument("--max-hosts", type=int, default=256, help="Maximum target hosts.")
    parser.add_argument(
        "--allow-public",
        action="store_true",
        help="Explicitly permit public IP targets after authorization is confirmed.",
    )
    parser.add_argument(
        "--format", choices=("json", "csv"), default="json", help="Report format."
    )
    parser.add_argument(
        "--open-only", action="store_true", help="Include only TCP endpoints classified as open."
    )
    parser.add_argument("--output", type=Path, help="Write the report to this file.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def render_report(report: ScanReport, output_format: str) -> str:
    """Serialize scan results to JSON or CSV."""
    if output_format == "json":
        return json.dumps(report.to_dict(), indent=2) + "\n"

    output = io.StringIO(newline="")
    fields = ("host", "port", "service_name", "state", "latency_ms", "error")
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for result in report.results:
        writer.writerow({
            "host": result.host,
            "port": result.port,
            "service_name": result.service_name,
            "state": result.state,
            "latency_ms": result.latency_ms,
            "error": result.error or "",
        })
    return output.getvalue()


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        hosts = parse_targets(args.target, max_hosts=args.max_hosts, allow_public=args.allow_public)
        ports = parse_ports(args.ports)
        scanner = TCPScanner(timeout=args.timeout, workers=args.workers)
        results = scanner.scan(hosts, ports)
        if args.open_only:
            results = [result for result in results if result.state == "open"]
    except (TargetError, ScannerError) as exc:
        parser.error(str(exc))

    report = ScanReport(target=args.target, hosts=hosts, ports=ports, results=results)
    rendered = render_report(report, args.format)
    if args.output:
        try:
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing report: {exc}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
