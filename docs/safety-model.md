# Safety Model

NetScope is intentionally designed for bounded, authorized TCP connectivity checks.

## Scope controls

- Accept only literal IPv4/IPv6 addresses and CIDR ranges.
- Reject hostnames, URLs, multicast, unspecified, and reserved addresses.
- Permit private, loopback, and link-local targets by default.
- Require `--allow-public` for public IP targets.
- Limit the target expansion to 256 hosts by default.
- Limit each port list to 128 unique TCP ports.
- Limit a scan to 8,192 host/port checks.
- Limit worker concurrency to 128.
- Limit connection timeout to five seconds.
- Use a static local port catalog for conventional service labels; no service fingerprinting or banner retrieval occurs.

## Network behavior

NetScope uses the operating system's standard TCP connect API. It does not craft raw packets, spoof addresses, evade monitoring, exploit services, or attempt authentication. A failed connection is classified as closed, filtered, or error based on the returned socket status; these states are indicators, not definitive firewall conclusions.

## Authorization

The operator is responsible for verifying asset ownership, written authorization, approved target ranges, maintenance windows, and rules of engagement before scanning. The `--allow-public` option changes target validation only; it does not grant authorization.
