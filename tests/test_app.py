from __future__ import annotations

import copy
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app as domainscope_app


def dns_record(name: str, record_type: str, records: list[Any], response_code: str = "ok") -> dict[str, Any]:
    return {
        "name": name,
        "record_type": record_type,
        "exists": response_code == "ok" and bool(records),
        "records": records,
        "count": len(records),
        "ttl": 300,
        "response_code": response_code,
        "error": None if response_code == "ok" else response_code,
        "query_time_ms": 1,
    }


def good_dns(domain: str = "example.com") -> dict[str, Any]:
    return {
        "status": "ok",
        "a": dns_record(domain, "A", [{"address": "93.184.216.34", "version": "IPv4", "public": True}]),
        "aaaa": dns_record(domain, "AAAA", [{"address": "2606:2800:220:1:248:1893:25c8:1946", "version": "IPv6", "public": True}]),
        "mx": {
            **dns_record(domain, "MX", [{"preference": 10, "exchange": "mail.example.com", "resolved_public_ips": ["93.184.216.34"], "resolution_error": None}]),
            "duplicates": [],
            "null_mx": False,
            "unique_mx_domains": ["mail.example.com"],
        },
        "ns": {
            **dns_record(domain, "NS", [{"nameserver": "ns1.example.net"}, {"nameserver": "ns2.example.net"}]),
            "nameservers": ["ns1.example.net", "ns2.example.net"],
            "unique_domains": ["ns1.example.net", "ns2.example.net"],
            "resolved_public_ips": [
                {"nameserver": "ns1.example.net", "resolved": True, "public_ips": ["93.184.216.34"], "error": None},
                {"nameserver": "ns2.example.net", "resolved": True, "public_ips": ["93.184.216.35"], "error": None},
            ],
            "duplicates": [],
        },
        "txt": {
            **dns_record(domain, "TXT", [{"value": "v=spf1 include:_spf.example.com -all", "truncated": False}]),
            "spf_records": ["v=spf1 include:_spf.example.com -all"],
            "dmarc_like_records": [],
            "verification_signals": [],
        },
        "caa": {
            **dns_record(domain, "CAA", [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}]),
            "issue": ["letsencrypt.org"],
            "issuewild": [],
            "iodef": [],
            "unknown_tags": [],
        },
        "soa": dns_record(domain, "SOA", [{"mname": "ns1.example.net", "rname": "hostmaster.example.com", "serial": 1, "refresh": 3600, "retry": 600, "expire": 86400, "minimum": 300}]),
        "cname": dns_record(domain, "CNAME", [], "no_answer"),
        "ds": dns_record(domain, "DS", [], "no_answer"),
        "dnskey": dns_record(domain, "DNSKEY", [], "no_answer"),
        "dnssec": {"status": "absent", "ds_present": False, "dnskey_present": False, "evidence": {"ds_count": 0, "dnskey_count": 0, "note": "signal only"}},
    }


def good_rdap(domain: str = "example.com") -> dict[str, Any]:
    return {
        "status": "ok",
        "handle": "EXAMPLE-HANDLE",
        "ldh_name": domain,
        "unicode_name": domain,
        "domain_status": ["active"],
        "registrar_name": "Example Registrar",
        "registrar_handle": "REG-1",
        "registration_date": "2020-01-01T00:00:00Z",
        "expiration_date": (datetime.now(UTC) + timedelta(days=365)).isoformat().replace("+00:00", "Z"),
        "last_changed_date": "2026-01-01T00:00:00Z",
        "nameservers": ["ns1.example.net", "ns2.example.net"],
        "entities": [{"roles": ["registrar"], "name": "Example Registrar", "handle": "REG-1"}],
        "secure_dns": {"delegationSigned": False},
        "notices": ["Terms of Use"],
        "source_url": "https://rdap.example/domain/example.com",
        "query_time_ms": 2,
    }


def good_tls() -> dict[str, Any]:
    return {
        "available": True,
        "trusted": True,
        "verification_error": None,
        "status": "ok",
        "subject": {"common_name": ["example.com"], "organization": [], "country": []},
        "issuer": {"common_name": ["Example CA"], "organization": ["Example CA"], "country": ["US"]},
        "serial_number": "0x01",
        "valid_from": "2026-01-01T00:00:00+00:00",
        "valid_until": (datetime.now(UTC) + timedelta(days=120)).isoformat(),
        "currently_valid": True,
        "days_remaining": 120,
        "signature_algorithm": "sha256",
        "subject_alt_names": ["example.com"],
        "san_count": 1,
        "hostname_covered": True,
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "cipher_bits": 256,
        "query_time_ms": 3,
    }


def http_result(initial: str, final: str, *, server: str | None = None, powered: str | None = None, redirects: list[dict[str, Any]] | None = None, available: bool = True, status_value: str | None = None, error: str | None = None) -> dict[str, Any]:
    return {
        "available": available,
        "initial_url": initial,
        "final_url": final,
        "status_code": 200 if available else None,
        "http_version": "HTTP/2" if available else None,
        "response_time_ms": 10 if available else None,
        "total_time_ms": 10,
        "redirect_count": len(redirects or []),
        "redirect_chain": redirects or [],
        "content_type": "text/html" if available else None,
        "content_length": 123 if available else None,
        "server": server,
        "x_powered_by": powered,
        "via": None,
        "cache_control": None,
        "strict_transport_security": "max-age=31536000" if final.startswith("https://") else None,
        "resolved_public_ips": ["93.184.216.34"] if available else [],
        "error": error,
        "status": status_value,
    }


def good_http(domain: str = "example.com") -> dict[str, Any]:
    redirect = {"hop_number": 1, "from_url": f"http://{domain}/", "status_code": 301, "location": f"https://{domain}/", "next_url": f"https://{domain}/", "changed_domain": False, "changed_scheme": True, "is_https_downgrade": False, "error": None}
    return {
        "https": http_result(f"https://{domain}/", f"https://{domain}/"),
        "http": http_result(f"http://{domain}/", f"https://{domain}/", redirects=[redirect]),
        "status": "ok",
    }


def patch_sources(
    monkeypatch: pytest.MonkeyPatch,
    *,
    dns: dict[str, Any] | None = None,
    rdap: dict[str, Any] | None = None,
    tls: dict[str, Any] | None = None,
    http: dict[str, Any] | None = None,
) -> None:
    async def fake_dns(domain: str) -> dict[str, Any]:
        return copy.deepcopy(dns or good_dns(domain))

    async def fake_rdap(domain: str) -> dict[str, Any]:
        return copy.deepcopy(rdap or good_rdap(domain))

    async def fake_tls(domain: str) -> dict[str, Any]:
        return copy.deepcopy(tls or good_tls())

    async def fake_http(domain: str) -> dict[str, Any]:
        return copy.deepcopy(http or good_http(domain))

    monkeypatch.setattr(domainscope_app, "query_all_dns", fake_dns)
    monkeypatch.setattr(domainscope_app, "fetch_rdap", fake_rdap)
    monkeypatch.setattr(domainscope_app, "inspect_tls", fake_tls)
    monkeypatch.setattr(domainscope_app, "analyze_http", fake_http)


@pytest.fixture(autouse=True)
def clear_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RAPIDAPI_PROXY_SECRET", raising=False)


@pytest.fixture
def client() -> TestClient:
    return TestClient(domainscope_app.app)


def recon(client: TestClient, monkeypatch: pytest.MonkeyPatch, **kwargs: Any) -> dict[str, Any]:
    patch_sources(monkeypatch, **kwargs)
    response = client.get("/v1/recon", params={"domain": kwargs.get("domain", "example.com")})
    assert response.status_code == 200
    return response.json()


def codes(body: dict[str, Any]) -> set[str]:
    return {finding["code"] for finding in body["findings"]}


def test_root(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["service"] == domainscope_app.SERVICE_NAME


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": domainscope_app.VERSION}


def test_valid_domain(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = recon(client, monkeypatch)
    assert body["domain"]["normalized"] == "example.com"
    assert body["recon"]["scan_type"] == "passive_domain_reconnaissance"


def test_idna_domain(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    patch_sources(monkeypatch)
    response = client.get("/v1/recon", params={"domain": "täst.de"})
    assert response.status_code == 200
    assert response.json()["domain"]["normalized"] == "xn--tst-qla.de"


@pytest.mark.parametrize("domain", ["bad_domain.com", "https://example.com", "localhost", "127.0.0.1", "example.local", "example.internal", "example.com:443", "example.com/path"])
def test_invalid_domains(client: TestClient, domain: str) -> None:
    response = client.get("/v1/recon", params={"domain": domain})
    assert response.status_code == 400


def test_nxdomain(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    dns = good_dns()
    dns["status"] = "nxdomain"
    dns["a"]["response_code"] = "nxdomain"
    body = recon(client, monkeypatch, dns=dns)
    assert "DOMAIN_NOT_FOUND" in codes(body)


def test_a_and_aaaa(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = recon(client, monkeypatch)
    assert body["dns"]["a"]["records"][0]["version"] == "IPv4"
    assert body["dns"]["aaaa"]["records"][0]["version"] == "IPv6"


def test_mx(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = recon(client, monkeypatch)
    assert body["dns"]["mx"]["records"][0]["exchange"] == "mail.example.com"


def test_ns(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = recon(client, monkeypatch)
    assert body["dns"]["ns"]["unique_domains"] == ["ns1.example.net", "ns2.example.net"]


def test_txt(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = recon(client, monkeypatch)
    assert body["dns"]["txt"]["spf_records"]


def test_caa(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = recon(client, monkeypatch)
    assert body["dns"]["caa"]["issue"] == ["letsencrypt.org"]


def test_soa(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = recon(client, monkeypatch)
    assert body["dns"]["soa"]["records"][0]["serial"] == 1


def test_ds_and_dnskey(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    dns = good_dns()
    dns["ds"] = dns_record("example.com", "DS", [{"key_tag": 12345, "algorithm": 13, "digest_type": 2, "digest": "abc"}])
    dns["dnskey"] = dns_record("example.com", "DNSKEY", [{"flags": 257, "protocol": 3, "algorithm": 13}])
    dns["dnssec"] = {"status": "enabled", "ds_present": True, "dnskey_present": True, "evidence": {"ds_count": 1, "dnskey_count": 1}}
    body = recon(client, monkeypatch, dns=dns)
    assert body["dns"]["dnssec"]["status"] == "enabled"


def test_dns_timeout(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    dns = good_dns()
    dns["status"] = "timeout"
    dns["a"]["response_code"] = "timeout"
    body = recon(client, monkeypatch, dns=dns)
    assert "DNS_QUERY_TIMEOUT" in codes(body)


def test_rdap_valid(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = recon(client, monkeypatch)
    assert body["rdap"]["registrar_name"] == "Example Registrar"


def test_rdap_without_dates(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    rdap = good_rdap()
    rdap["registration_date"] = None
    rdap["expiration_date"] = None
    body = recon(client, monkeypatch, rdap=rdap)
    assert body["rdap"]["expiration_date"] is None


def test_rdap_unavailable(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    rdap = good_rdap()
    rdap["status"] = "unavailable"
    body = recon(client, monkeypatch, rdap=rdap)
    assert "RDAP_UNAVAILABLE" in codes(body)


def test_rdap_redacted_entities(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    rdap = good_rdap()
    rdap["entities"] = [{"roles": ["registrant"], "name": None, "handle": "REDACTED"}]
    body = recon(client, monkeypatch, rdap=rdap)
    assert body["rdap"]["entities"][0]["handle"] == "REDACTED"


def test_valid_certificate(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = recon(client, monkeypatch)
    assert body["tls"]["available"] is True
    assert body["tls"]["trusted"] is True


def test_expired_certificate(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    tls = good_tls()
    tls["currently_valid"] = False
    tls["days_remaining"] = -1
    body = recon(client, monkeypatch, tls=tls)
    assert "TLS_CERTIFICATE_EXPIRED" in codes(body)


def test_untrusted_certificate(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    tls = good_tls()
    tls["trusted"] = False
    tls["verification_error"] = "self signed"
    body = recon(client, monkeypatch, tls=tls)
    assert "TLS_CERTIFICATE_UNTRUSTED" in codes(body)


def test_obsolete_tls(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    tls = good_tls()
    tls["tls_version"] = "TLSv1"
    body = recon(client, monkeypatch, tls=tls)
    assert "TLS_VERSION_OBSOLETE" in codes(body)


def test_http_redirects_to_https(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    body = recon(client, monkeypatch)
    assert "HTTP_NOT_REDIRECTED_TO_HTTPS" not in codes(body)


def test_http_not_redirected(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    http = good_http()
    http["http"] = http_result("http://example.com/", "http://example.com/")
    body = recon(client, monkeypatch, http=http)
    assert "HTTP_NOT_REDIRECTED_TO_HTTPS" in codes(body)


def test_https_downgrade(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    http = good_http()
    http["https"]["redirect_chain"] = [{"hop_number": 1, "from_url": "https://example.com/", "next_url": "http://example.com/", "is_https_downgrade": True, "changed_domain": False}]
    body = recon(client, monkeypatch, http=http)
    assert "HTTPS_DOWNGRADE" in codes(body)


def test_redirect_to_private_ip(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    http = good_http()
    http["https"] = http_result("https://example.com/", "https://example.com/", available=False, status_value="blocked_redirect", error="Destination resolves to a non-public IP address.")
    body = recon(client, monkeypatch, http=http)
    assert "DNS_PRIVATE_ADDRESS_BLOCKED" in codes(body)


def test_server_header(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    http = good_http()
    http["https"]["server"] = "nginx"
    body = recon(client, monkeypatch, http=http)
    assert "SERVER_HEADER_DISCLOSURE" in codes(body)


def test_x_powered_by(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    http = good_http()
    http["https"]["x_powered_by"] = "Express"
    body = recon(client, monkeypatch, http=http)
    assert "X_POWERED_BY_DISCLOSURE" in codes(body)


def test_rapidapi_secret_correct(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    patch_sources(monkeypatch)
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "expected")
    response = client.get("/v1/recon", params={"domain": "example.com"}, headers={"X-RapidAPI-Proxy-Secret": "expected"})
    assert response.status_code == 200


def test_rapidapi_secret_missing(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "expected")
    response = client.get("/v1/recon", params={"domain": "example.com"})
    assert response.status_code == 403


def test_rapidapi_secret_incorrect(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RAPIDAPI_PROXY_SECRET", "expected")
    response = client.get("/v1/recon", params={"domain": "example.com"}, headers={"X-RapidAPI-Proxy-Secret": "wrong"})
    assert response.status_code == 403
