from cybersentinel_netscope.services import service_name


def test_known_tcp_service_labels():
    assert service_name(22) == "ssh"
    assert service_name(80) == "http"
    assert service_name(443) == "https"


def test_unknown_tcp_port_label():
    assert service_name(65000) == "unknown"
