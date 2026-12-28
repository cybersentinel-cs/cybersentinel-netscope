"""Normalize NetScope scan reports for local CyberSentinel suite exchange."""

from typing import Any


def to_integration_report(
    native_report: dict[str, Any], case_id: str | None = None
) -> dict[str, Any]:
    """Convert a native NetScope report into Integration Report schema v1.0."""
    results = native_report.get("results", [])
    open_results = [item for item in results if item.get("state") == "open"]
    findings: list[dict[str, Any]] = []
    for item in open_results:
        host = str(item.get("host", ""))
        port = item.get("port")
        service = str(item.get("service_name") or "unknown")
        findings.append(
            {
                "rule_id": "netscope.tcp.open_port",
                "title": "Open TCP port detected",
                "description": (
                    f"TCP connect succeeded for {host}:{port}. "
                    f"Static service label: {service}. This does not verify the "
                    "application identity or establish that the service is vulnerable."
                ),
                "severity": "info",
                "observables": [
                    {
                        "type": "ip",
                        "value": host,
                        "context": f"TCP port {port}; static service label: {service}",
                    }
                ],
            }
        )

    hosts = native_report.get("hosts", [])
    observables = [
        {"type": "ip", "value": host}
        for host in dict.fromkeys(hosts)
        if isinstance(host, str) and host
    ]
    summary = native_report.get("summary", {})
    errors = int(summary.get("errors", 0))
    report: dict[str, Any] = {
        "schema_version": "1.0",
        "report_type": "network_scan",
        "tool": "CyberSentinel NetScope",
        "tool_version": str(native_report.get("version", "0.1.0")),
        "generated_at": native_report["generated_at"],
        "summary": {
            "status": "partial" if errors else "success",
            **summary,
            "open_port_findings": len(findings),
        },
        "findings": findings,
        "observables": observables,
        "provenance": {
            "scan_method": "tcp_connect",
            "service_identification": "static_port_catalog",
            "target_scope": native_report.get("target"),
        },
        "data": native_report,
    }
    if case_id:
        report["case_id"] = case_id
    return report
