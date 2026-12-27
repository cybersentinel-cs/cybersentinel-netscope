from cybersentinel_netscope.models import ScanReport, ScanResult


def test_report_counts_open_ports_and_serializes():
    report = ScanReport(
        target="127.0.0.1",
        hosts=["127.0.0.1"],
        ports=[80, 443],
        results=[
            ScanResult("127.0.0.1", 80, "open", latency_ms=1.2),
            ScanResult("127.0.0.1", 443, "closed", latency_ms=0.8),
        ],
    )
    assert report.open_count == 1
    payload = report.to_dict()
    assert payload["tool"] == "CyberSentinel NetScope"
    assert payload["results"][0]["state"] == "open"
    assert payload["summary"] == {
        "hosts": 1,
        "ports": 2,
        "checks": 2,
        "open": 1,
        "closed": 1,
        "filtered": 0,
        "errors": 0,
    }


def test_report_uses_common_cybersentinel_envelope():
    report = ScanReport(target="127.0.0.1", hosts=[], ports=[])
    payload = report.to_dict()
    assert payload["report_schema_version"] == "1.0"
    assert payload["report_type"] == "network_scan"
    assert payload["tool"] == "CyberSentinel NetScope"
    assert payload["generated_at"]
