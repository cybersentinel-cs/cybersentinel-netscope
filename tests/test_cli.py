import csv
import json

import pytest

from cybersentinel_netscope.cli import main
from cybersentinel_netscope.models import ScanResult


def test_cli_writes_json_report(monkeypatch, tmp_path):
    output = tmp_path / "scan.json"

    class FakeScanner:
        def __init__(self, timeout, workers):
            assert timeout == 1.0
            assert workers == 32

        def scan(self, hosts, ports):
            assert hosts == ["192.168.1.10"]
            assert ports == [22, 80]
            return [ScanResult(hosts[0], 80, "open", latency_ms=1.0)]

    monkeypatch.setattr("cybersentinel_netscope.cli.TCPScanner", FakeScanner)
    monkeypatch.setattr(
        "sys.argv",
        ["cs-netscope", "192.168.1.10", "--ports", "22,80", "--output", str(output)],
    )
    assert main() == 0
    assert json.loads(output.read_text())["results"][0]["state"] == "open"


def test_cli_writes_csv_report(monkeypatch, tmp_path):
    output = tmp_path / "scan.csv"

    class FakeScanner:
        def __init__(self, timeout, workers):
            pass

        def scan(self, hosts, ports):
            return [ScanResult(hosts[0], 443, "open", service_name="https", latency_ms=2.0)]

    monkeypatch.setattr("cybersentinel_netscope.cli.TCPScanner", FakeScanner)
    monkeypatch.setattr(
        "sys.argv",
        ["cs-netscope", "127.0.0.1", "--ports", "443", "--format", "csv", "--output", str(output)],
    )
    assert main() == 0
    with output.open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["port"] == "443"
    assert rows[0]["service_name"] == "https"
    assert rows[0]["state"] == "open"


def test_cli_rejects_public_target_without_opt_in(monkeypatch):
    monkeypatch.setattr("sys.argv", ["cs-netscope", "8.8.8.8"])
    try:
        main()
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("Expected argparse to reject the public target.")



def test_cli_writes_json_to_stdout(monkeypatch, capsys):
    class FakeScanner:
        def __init__(self, timeout, workers):
            pass

        def scan(self, hosts, ports):
            return [ScanResult(hosts[0], ports[0], "closed")]

    monkeypatch.setattr("cybersentinel_netscope.cli.TCPScanner", FakeScanner)
    monkeypatch.setattr("sys.argv", ["cs-netscope", "127.0.0.1", "--ports", "80"])
    assert main() == 0
    assert '"state": "closed"' in capsys.readouterr().out


def test_cli_reports_output_write_error(monkeypatch, tmp_path, capsys):
    from pathlib import Path

    class FakeScanner:
        def __init__(self, timeout, workers):
            pass

        def scan(self, hosts, ports):
            return [ScanResult(hosts[0], ports[0], "open")]

    def fail_write(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr("cybersentinel_netscope.cli.TCPScanner", FakeScanner)
    monkeypatch.setattr(Path, "write_text", fail_write)
    monkeypatch.setattr(
        "sys.argv",
        ["cs-netscope", "127.0.0.1", "--ports", "80", "--output", str(tmp_path / "report.json")],
    )
    assert main() == 1
    assert "disk full" in capsys.readouterr().err


def test_cli_rejects_invalid_port_specification(monkeypatch):
    monkeypatch.setattr("sys.argv", ["cs-netscope", "127.0.0.1", "--ports", "70000"])
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2


def test_python_module_entrypoint_invokes_cli(monkeypatch):
    import runpy

    monkeypatch.setattr("cybersentinel_netscope.cli.main", lambda: 7)
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("cybersentinel_netscope.__main__", run_name="__main__")
    assert exc_info.value.code == 7



def test_cli_open_only_filters_non_open_results(monkeypatch, tmp_path):
    output = tmp_path / "open.json"

    class FakeScanner:
        def __init__(self, timeout, workers):
            pass

        def scan(self, hosts, ports):
            return [
                ScanResult(hosts[0], 80, "open", service_name="http"),
                ScanResult(hosts[0], 443, "closed", service_name="https"),
            ]

    monkeypatch.setattr("cybersentinel_netscope.cli.TCPScanner", FakeScanner)
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-netscope", "127.0.0.1", "--ports", "80,443",
            "--open-only", "--output", str(output),
        ],
    )
    assert main() == 0
    payload = json.loads(output.read_text())
    assert len(payload["results"]) == 1
    assert payload["results"][0]["port"] == 80
    assert payload["summary"]["open"] == 1
    assert payload["summary"]["checks"] == 1
