# Changelog

All notable changes to CyberSentinel NetScope are documented here.

## [Unreleased]

### Added
- Opt-in CyberSentinel Integration Report v1.0 export with open TCP endpoint observations and IP observables.
- Optional analyst-assigned case ID support while preserving native JSON and CSV reports.

### Fixed
- Use the required four-element socket address tuple for IPv6 TCP connections.

## [0.1.0] - 2026-12-26

### Added
- IPv4 and IPv6 target parsing with bounded CIDR expansion.
- Private-network defaults and explicit public-target opt-in.
- Bounded TCP connect scanning with timeout and worker limits.
- JSON and CSV reports.
- Per-port summary counts, static TCP service labels, and open-only output filtering.
- CLI entry point, safety documentation, automated tests, and GitHub Actions CI.
