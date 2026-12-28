# CyberSentinel NetScope

**CyberSentinel NetScope** is a bounded TCP network discovery and scanning toolkit for authorized security assessments.

## Initial scope

- IPv4 and IPv6 address or CIDR target parsing, including correct four-field IPv6 socket addressing.
- Private, loopback, and link-local targets by default.
- Explicit opt-in for public IP targets.
- Bounded TCP connect checks with configurable timeout and worker count.
- JSON and CSV reports with per-port result summaries and the CyberSentinel common report envelope (schema 1.0).
- Static service labels for common TCP ports, without banner grabbing.
- Optional `--open-only` output filtering.
- No raw packets, stealth modes, exploitation, UDP scanning, or service brute forcing.

## Installation

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Usage

Scan a private host using the default TCP port set:

```bash
cs-netscope 192.168.1.10
```

Scan a small private subnet with selected ports:

```bash
cs-netscope 192.168.1.0/28 --ports 22,80,443,8080
```

Save a JSON report:

```bash
cs-netscope 192.168.1.10 --format json --output report.json
cs-netscope 192.168.1.10 --open-only
cs-netscope 192.168.1.10 --output native-scan.json --integration-output case-scan.json --case-id CASE-2026-001
```

Public targets require an explicit opt-in:

```bash
cs-netscope 203.0.113.10 --allow-public
```

The example address above is reserved for documentation and is not a real scan target.

## Report format

JSON reports include `report_schema_version`, `report_type`, `tool`, `version`, and `generated_at` metadata while retaining NetScope-specific scan fields. Add `--integration-output` to write a second JSON report using CyberSentinel Integration Report v1.0, and optionally `--case-id` to associate it with an analyst-assigned case. The native JSON/CSV report remains unchanged. Only open TCP endpoints become informational findings; closed and filtered results remain in the native data and summary. An open port is not classified as a vulnerability.

## Safety controls

- Targets must be explicit IP addresses or CIDR ranges; hostnames are not resolved.
- Private, loopback, and link-local addresses are permitted by default.
- Public IP targets require `--allow-public`.
- The default target limit is 256 hosts.
- Port lists are limited to 128 unique ports.
- A scan is limited to 8,192 host/port checks.
- Worker concurrency is bounded to 128.
- Connection timeout is limited to five seconds.
- Only ordinary TCP connect checks are performed.
- Service labels come from a static port catalog; NetScope does not fingerprint services or retrieve banners.

Only scan systems and networks you own or are explicitly authorized to assess. Obtain written authorization, define the approved scope, and follow applicable rules of engagement. Public reachability does not imply permission.

## Project status

Version 0.1.0 — Alpha. This release provides conservative TCP connectivity checks, static port labels, and bounded reporting. Service fingerprinting, UDP checks, and advanced discovery are outside the initial scope.

## License

MIT. See [LICENSE](LICENSE).
