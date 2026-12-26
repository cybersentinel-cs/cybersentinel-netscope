"""Strict target and port parsing with conservative scope defaults."""

import ipaddress


class TargetError(ValueError):
    """Raised when a target or port specification is invalid."""


def parse_targets(
    value: str,
    max_hosts: int = 256,
    allow_public: bool = False,
) -> list[str]:
    """Expand one IP address or CIDR range within explicit safety limits."""
    if not isinstance(max_hosts, int) or isinstance(max_hosts, bool) or max_hosts < 1:
        raise TargetError("Maximum host count must be a positive integer.")
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise TargetError("Target must be a valid IPv4/IPv6 address or CIDR range.") from exc

    if network.num_addresses > max_hosts + 2:
        raise TargetError(
            f"Target contains too many addresses; the configured limit is {max_hosts} hosts."
        )

    hosts = list(network.hosts())
    if not hosts:
        raise TargetError("Target range does not contain any usable host addresses.")
    if len(hosts) > max_hosts:
        raise TargetError(f"Target exceeds the maximum of {max_hosts} hosts.")

    for address in hosts:
        if (
            address.is_multicast
            or address.is_unspecified
            or (address.is_reserved and not address.is_loopback)
        ):
            raise TargetError(f"Special-purpose address {address} is not a valid scan target.")
        is_local = address.is_private or address.is_loopback or address.is_link_local
        if not is_local and not allow_public:
            raise TargetError(
                "Public IP targets require the explicit --allow-public option."
            )

    return [str(address) for address in hosts]


def parse_ports(value: str, max_ports: int = 128) -> list[int]:
    """Parse comma-separated ports and inclusive ranges, preserving input order."""
    if not isinstance(max_ports, int) or isinstance(max_ports, bool) or max_ports < 1:
        raise TargetError("Maximum port count must be a positive integer.")
    if not value or not value.strip():
        raise TargetError("At least one TCP port must be specified.")

    ports: list[int] = []
    seen: set[int] = set()
    for token in value.split(","):
        item = token.strip()
        if not item:
            raise TargetError("Empty port entries are not allowed.")
        if "-" in item:
            parts = item.split("-")
            if len(parts) != 2 or not all(part.strip().isdigit() for part in parts):
                raise TargetError(f"Invalid port range: {item}")
            start, end = (int(part.strip()) for part in parts)
            if start > end:
                raise TargetError(f"Port range start exceeds end: {item}")
            if end - start + 1 > max_ports:
                raise TargetError(f"Port range exceeds the maximum of {max_ports} ports.")
            candidates = range(start, end + 1)
        else:
            if not item.isdigit():
                raise TargetError(f"Invalid TCP port: {item}")
            candidates = (int(item),)

        for port in candidates:
            if not 1 <= port <= 65535:
                raise TargetError(f"TCP port must be between 1 and 65535: {port}")
            if port not in seen:
                seen.add(port)
                ports.append(port)
                if len(ports) > max_ports:
                    raise TargetError(f"Port list exceeds the maximum of {max_ports} ports.")

    return ports
