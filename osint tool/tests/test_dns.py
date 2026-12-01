import pytest

from shadowtrace.modules.dns_recon import DnsReconModule


def test_normalize_domain():
    assert DnsReconModule.normalize_domain("HTTPS://Example.COM/path") == "example.com"
    assert DnsReconModule.normalize_domain("sub.example.com.") == "sub.example.com"
    with pytest.raises(ValueError):
        DnsReconModule.normalize_domain("not a domain")


def test_parse_crt_subdomains_dedup_and_filter():
    payload = [
        {"name_value": "example.com\n*.example.com"},
        {"name_value": "api.example.com"},
        {"name_value": "evil-example.com"},
        {"name_value": "API.example.com"},
    ]
    assert DnsReconModule.parse_crt_subdomains(payload, "example.com") == [
        "api.example.com",
        "example.com",
    ]
    assert DnsReconModule.parse_crt_subdomains(None, "example.com") == []
