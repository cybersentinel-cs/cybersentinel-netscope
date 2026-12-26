import pytest

from cybersentinel_netscope.targets import TargetError, parse_ports, parse_targets


def test_parse_single_private_ipv4_address():
    assert parse_targets("192.168.1.10") == ["192.168.1.10"]


def test_parse_private_ipv4_cidr():
    assert parse_targets("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]


def test_parse_ipv6_loopback():
    assert parse_targets("::1") == ["::1"]


def test_reject_public_target_without_explicit_opt_in():
    with pytest.raises(TargetError, match="--allow-public"):
        parse_targets("8.8.8.8")


def test_allow_explicit_public_target():
    assert parse_targets("8.8.8.8", allow_public=True) == ["8.8.8.8"]


@pytest.mark.parametrize("target", ["example.com", "https://192.168.1.1", "not-an-ip"])
def test_reject_non_ip_targets(target):
    with pytest.raises(TargetError):
        parse_targets(target)


@pytest.mark.parametrize("target", ["0.0.0.0", "224.0.0.1", "255.255.255.255"])
def test_reject_special_purpose_targets(target):
    with pytest.raises(TargetError):
        parse_targets(target, allow_public=True)


def test_reject_large_network():
    with pytest.raises(TargetError, match="too many addresses"):
        parse_targets("10.0.0.0/16")


def test_reject_invalid_host_limit():
    with pytest.raises(TargetError):
        parse_targets("192.168.1.1", max_hosts=0)
    with pytest.raises(TargetError):
        parse_targets("192.168.1.1", max_hosts=True)


def test_reject_ipv4_slash_31_when_host_limit_is_too_small():
    with pytest.raises(TargetError, match="maximum"):
        parse_targets("192.168.1.0/31", max_hosts=1)


def test_parse_ports_with_ranges_and_deduplication():
    assert parse_ports("22,80-82,443,80") == [22, 80, 81, 82, 443]


@pytest.mark.parametrize("value", ["", "0", "65536", "80-", "90-80", "22,,80", "abc"])
def test_reject_invalid_port_specs(value):
    with pytest.raises(TargetError):
        parse_ports(value)


def test_reject_large_port_range():
    with pytest.raises(TargetError, match="maximum"):
        parse_ports("1-200", max_ports=128)


def test_reject_invalid_port_limit_and_combined_port_count():
    with pytest.raises(TargetError):
        parse_ports("80", max_ports=0)
    with pytest.raises(TargetError, match="maximum"):
        parse_ports("80-81,82", max_ports=2)
