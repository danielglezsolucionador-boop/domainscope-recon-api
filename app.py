from __future__ import annotations

import asyncio
import hmac
import ipaddress
import os
import socket
import ssl
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, NameOID
from fastapi import FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse


SERVICE_NAME = "DomainScope Recon API"
ENGINE_NAME = "domainscope-recon"
VERSION = "1.0.0"
TOTAL_TIMEOUT_SECONDS = 10.0
DNS_TIMEOUT_SECONDS = 2.0
DNS_LIFETIME_SECONDS = 4.0
MAX_REDIRECTS = 5
MAX_HTTP_BYTES = 128 * 1024
MAX_RDAP_BYTES = 512 * 1024
USER_AGENT = "DomainScopeRecon/1.0 (+https://rapidapi.com/domainscope)"
IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
RDAP_FALLBACK_URL = "https://rdap.org/domain/{domain}"

ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
    }
)
BLOCKED_HOSTNAME_SUFFIXES = (".local", ".internal", ".localhost")
CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.169.253"),
        ipaddress.ip_address("100.100.100.200"),
    }
)


class DomainValidationError(ValueError):
    """Raised when the input is not a public domain name."""


class URLValidationError(ValueError):
    """Raised when an outbound URL is blocked or invalid."""


@dataclass(frozen=True)
class ValidatedURL:
    original_url: str
    normalized_url: str
    hostname: str
    scheme: str
    port: int
    resolved_public_ips: tuple[str, ...]


@dataclass(frozen=True)
class HTTPResult:
    status_code: int
    http_version: str
    response_time_ms: int
    headers: dict[str, str]
    downloaded_bytes: int
    truncated: bool


app = FastAPI(
    title=SERVICE_NAME,
    version=VERSION,
    description=(
        "Passive domain reconnaissance API for DNS, RDAP, TLS certificates, HTTP "
        "redirects, technology exposure signals, findings, and heuristic scoring."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_tags=[
        {"name": "service", "description": "Public service metadata."},
        {"name": "recon", "description": "Commercial passive domain reconnaissance endpoint."},
    ],
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["*"],
)


@app.get("/", tags=["service"], summary="Service metadata")
async def root() -> dict[str, str]:
    return {
        "service": SERVICE_NAME,
        "status": "ok",
        "version": VERSION,
        "documentation": "/docs",
        "commercial_endpoint": "/v1/recon?domain=example.com",
    }


@app.get("/health", tags=["service"], summary="Health check")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": VERSION}


@app.get(
    "/v1/recon",
    tags=["recon"],
    summary="Run passive reconnaissance for a public domain",
    description=(
        "Collects passive DNS, RDAP, TLS, HTTP, and public exposure signals for a "
        "domain without scanning ports, exploiting targets, or probing credentials."
    ),
)
async def recon_endpoint(
    domain: Annotated[
        str,
        Query(
            min_length=1,
            description="Public domain or subdomain. URLs, IPs, paths, ports, and credentials are rejected.",
            examples=["example.com"],
        ),
    ],
    x_rapidapi_proxy_secret: Annotated[
        str | None,
        Header(alias="X-RapidAPI-Proxy-Secret"),
    ] = None,
) -> JSONResponse:
    validate_rapidapi_proxy_secret(x_rapidapi_proxy_secret)
    try:
        async with asyncio.timeout(TOTAL_TIMEOUT_SECONDS):
            report = await build_recon_report(domain)
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Recon timed out before the configured 10 second limit.",
        ) from exc
    except DomainValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except httpx.TimeoutException as exc:
        raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail="External request timed out.") from exc
    except httpx.RequestError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="External request failed.") from exc
    return JSONResponse(status_code=status.HTTP_200_OK, content=report)


def validate_rapidapi_proxy_secret(received_secret: str | None) -> None:
    configured_secret = os.getenv("RAPIDAPI_PROXY_SECRET")
    if not configured_secret:
        return
    if received_secret is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="RapidAPI proxy secret is required.")
    if not hmac.compare_digest(received_secret, configured_secret):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid RapidAPI proxy secret.")


async def build_recon_report(input_domain: str) -> dict[str, Any]:
    started = time.perf_counter()
    analyzed_at = datetime.now(UTC)
    normalized_domain = normalize_domain(input_domain)
    findings: list[dict[str, Any]] = []

    dns_task = query_all_dns(normalized_domain)
    rdap_task = fetch_rdap(normalized_domain)
    tls_task = inspect_tls(normalized_domain)
    http_task = analyze_http(normalized_domain)
    dns, rdap, tls, http = await asyncio.gather(dns_task, rdap_task, tls_task, http_task)

    add_dns_findings(findings, dns)
    add_rdap_findings(findings, rdap)
    add_tls_findings(findings, tls)
    add_http_findings(findings, http)
    exposure = build_exposure(dns, tls, http)
    score_data = calculate_score(findings)
    elapsed_ms = round((time.perf_counter() - started) * 1000)

    return {
        "recon": {
            "id": str(uuid.uuid4()),
            "engine": ENGINE_NAME,
            "engine_version": VERSION,
            "analyzed_at": analyzed_at.isoformat(),
            "input_domain": input_domain,
            "normalized_domain": normalized_domain,
            "total_analysis_time_ms": elapsed_ms,
            "scan_type": "passive_domain_reconnaissance",
        },
        "summary": {
            **score_data,
            "total_findings": len(findings),
            **count_findings_by_severity(findings),
        },
        "domain": {
            "input": input_domain,
            "normalized": normalized_domain,
            "idna": normalized_domain,
            "tld": normalized_domain.rsplit(".", 1)[-1],
            "labels": normalized_domain.split("."),
        },
        "dns": dns,
        "rdap": rdap,
        "tls": tls,
        "http": http,
        "exposure": exposure,
        "findings": findings,
        "data_quality": build_data_quality(dns, rdap, tls, http),
        "limits": build_limits(),
        "disclaimer": (
            "DomainScope Recon API performs passive technical reconnaissance only. It does not "
            "scan ports, exploit vulnerabilities, enumerate directories, test credentials, send "
            "email, or certify that a domain is secure. Results reflect observable public data at "
            "analysis time and may vary by DNS, CDN, network path, and registry availability."
        ),
    }


def normalize_domain(raw_domain: str) -> str:
    value = raw_domain.strip().lower().rstrip(".")
    if not value:
        raise DomainValidationError("Domain is required.")
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc:
        raise DomainValidationError("URLs are not accepted; provide only a domain.")
    if any(char in value for char in ("/", "\\", "@", ":", "?", "#")):
        raise DomainValidationError("Only a domain or subdomain is accepted.")
    if value in BLOCKED_HOSTNAMES or value.endswith(BLOCKED_HOSTNAME_SUFFIXES):
        raise DomainValidationError("Internal or reserved hostnames are not allowed.")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise DomainValidationError("Direct IP addresses are not accepted.")
    try:
        ascii_domain = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise DomainValidationError("Domain contains invalid IDNA characters.") from exc
    if len(ascii_domain) > 253:
        raise DomainValidationError("Domain is too long.")
    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise DomainValidationError("A public domain or subdomain is required.")
    for label in labels:
        if not label:
            raise DomainValidationError("Domain contains an empty label.")
        if len(label) > 63:
            raise DomainValidationError("Domain label is too long.")
        if label.startswith("-") or label.endswith("-"):
            raise DomainValidationError("Domain labels cannot start or end with a hyphen.")
        if not all(char.isalnum() or char == "-" for char in label):
            raise DomainValidationError("Domain contains invalid characters.")
    return ascii_domain


async def query_all_dns(domain: str) -> dict[str, Any]:
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA", "CNAME", "DS", "DNSKEY"]
    results = await asyncio.gather(*(query_dns_record(domain, record_type) for record_type in record_types))
    by_type = {result["record_type"].lower(): result for result in results}
    dnssec = {
        "status": "enabled" if by_type["ds"]["exists"] or by_type["dnskey"]["exists"] else "absent",
        "ds_present": by_type["ds"]["exists"],
        "dnskey_present": by_type["dnskey"]["exists"],
        "evidence": {
            "ds_count": by_type["ds"]["count"],
            "dnskey_count": by_type["dnskey"]["count"],
            "note": "Presence of DS or DNSKEY is a DNSSEC signal, not full cryptographic validation.",
        },
    }
    return {
        "status": summarize_dns_status(results),
        "a": by_type["a"],
        "aaaa": by_type["aaaa"],
        "mx": await enrich_mx(by_type["mx"]),
        "ns": await enrich_ns(by_type["ns"]),
        "txt": classify_txt(by_type["txt"]),
        "caa": classify_caa(by_type["caa"]),
        "soa": by_type["soa"],
        "cname": by_type["cname"],
        "ds": by_type["ds"],
        "dnskey": by_type["dnskey"],
        "dnssec": dnssec,
    }


async def query_dns_record(domain: str, record_type: str) -> dict[str, Any]:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = DNS_TIMEOUT_SECONDS
    resolver.lifetime = DNS_LIFETIME_SECONDS
    started = time.perf_counter()
    try:
        answer = await resolver.resolve(domain, record_type, raise_on_no_answer=True)
    except dns.resolver.NXDOMAIN:
        return dns_result(domain, record_type, "nxdomain", [], "NXDOMAIN", started)
    except dns.resolver.NoAnswer:
        return dns_result(domain, record_type, "no_answer", [], "NoAnswer", started)
    except dns.resolver.NoNameservers:
        return dns_result(domain, record_type, "no_nameservers", [], "NoNameservers", started)
    except dns.exception.Timeout:
        return dns_result(domain, record_type, "timeout", [], "Timeout", started)
    except dns.exception.DNSException as exc:
        return dns_result(domain, record_type, "error", [], exc.__class__.__name__, started)
    ttl = getattr(answer.rrset, "ttl", None)
    records = [normalize_dns_rdata(record_type, rdata) for rdata in answer]
    records = dedupe_records(records)
    if record_type in {"A", "AAAA"}:
        records = [mark_public_ip_record(record) for record in records]
    return dns_result(domain, record_type, "ok", records, None, started, ttl=ttl)


def dns_result(
    name: str,
    record_type: str,
    response_code: str,
    records: list[Any],
    error: str | None,
    started: float,
    *,
    ttl: int | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "record_type": record_type,
        "exists": response_code == "ok" and bool(records),
        "records": records,
        "count": len(records),
        "ttl": ttl,
        "response_code": response_code,
        "error": error,
        "query_time_ms": round((time.perf_counter() - started) * 1000),
    }


def normalize_dns_rdata(record_type: str, rdata: Any) -> Any:
    if record_type in {"A", "AAAA"}:
        return {"address": rdata.to_text(), "version": "IPv6" if record_type == "AAAA" else "IPv4"}
    if record_type == "MX":
        exchange = str(rdata.exchange).rstrip(".").lower()
        if str(rdata.exchange) == ".":
            exchange = "."
        return {"preference": int(rdata.preference), "exchange": exchange}
    if record_type == "NS":
        return {"nameserver": str(rdata.target).rstrip(".").lower()}
    if record_type == "TXT":
        text = "".join(part.decode("utf-8", errors="replace") for part in rdata.strings)
        return {"value": text[:512], "truncated": len(text) > 512}
    if record_type == "CAA":
        tag = rdata.tag.decode("ascii", errors="replace") if isinstance(rdata.tag, bytes) else str(rdata.tag)
        value = rdata.value.decode("utf-8", errors="replace") if isinstance(rdata.value, bytes) else str(rdata.value)
        return {"flags": int(rdata.flags), "tag": tag.lower(), "value": value[:512]}
    if record_type == "SOA":
        return {
            "mname": str(rdata.mname).rstrip(".").lower(),
            "rname": str(rdata.rname).rstrip(".").lower(),
            "serial": int(rdata.serial),
            "refresh": int(rdata.refresh),
            "retry": int(rdata.retry),
            "expire": int(rdata.expire),
            "minimum": int(rdata.minimum),
        }
    if record_type == "CNAME":
        return {"target": str(rdata.target).rstrip(".").lower()}
    if record_type == "DS":
        return {
            "key_tag": int(rdata.key_tag),
            "algorithm": int(rdata.algorithm),
            "digest_type": int(rdata.digest_type),
            "digest": rdata.digest.hex(),
        }
    if record_type == "DNSKEY":
        return {"flags": int(rdata.flags), "protocol": int(rdata.protocol), "algorithm": int(rdata.algorithm)}
    return {"value": rdata.to_text()[:512]}


def mark_public_ip_record(record: dict[str, Any]) -> dict[str, Any]:
    ip = ipaddress.ip_address(record["address"])
    record["public"] = ip.is_global and ip not in CLOUD_METADATA_IPS
    return record


async def enrich_mx(mx: dict[str, Any]) -> dict[str, Any]:
    records = sorted(mx["records"], key=lambda item: (item["preference"], item["exchange"]))
    seen: set[tuple[int, str]] = set()
    duplicates: list[dict[str, Any]] = []
    unique_domains: set[str] = set()
    enriched: list[dict[str, Any]] = []
    null_mx = False
    for record in records:
        key = (record["preference"], record["exchange"])
        if key in seen:
            duplicates.append(record)
        seen.add(key)
        if record["exchange"] == ".":
            null_mx = True
            enriched.append({**record, "resolved_public_ips": [], "resolution_error": None})
            continue
        unique_domains.add(record["exchange"])
        resolution = await resolve_hostname_public(record["exchange"], 443)
        enriched.append({**record, "resolved_public_ips": resolution["public_ips"], "resolution_error": resolution["error"]})
    return {**mx, "records": enriched, "duplicates": duplicates, "null_mx": null_mx, "unique_mx_domains": sorted(unique_domains)}


async def enrich_ns(ns: dict[str, Any]) -> dict[str, Any]:
    nameservers = [record["nameserver"] for record in ns["records"]]
    unique = sorted(set(nameservers))
    resolutions = []
    for nameserver in unique:
        resolution = await resolve_hostname_public(nameserver, 443)
        resolutions.append({"nameserver": nameserver, "resolved": resolution["resolved"], "public_ips": resolution["public_ips"], "error": resolution["error"]})
    duplicates = sorted({item for item in nameservers if nameservers.count(item) > 1})
    return {**ns, "nameservers": nameservers, "unique_domains": unique, "resolved_public_ips": resolutions, "duplicates": duplicates}


def classify_txt(txt: dict[str, Any]) -> dict[str, Any]:
    spf = []
    dmarc_like = []
    verifications = []
    for record in txt["records"]:
        value = record["value"]
        lower = value.lower()
        if lower.startswith("v=spf1"):
            spf.append(value)
        if lower.startswith("v=dmarc1"):
            dmarc_like.append(value)
        if any(token in lower for token in ("google-site-verification", "ms=", "facebook-domain-verification", "apple-domain-verification")):
            verifications.append(value[:160])
    return {**txt, "spf_records": spf, "dmarc_like_records": dmarc_like, "verification_signals": verifications}


def classify_caa(caa: dict[str, Any]) -> dict[str, Any]:
    issue = [record["value"] for record in caa["records"] if record["tag"] == "issue"]
    issuewild = [record["value"] for record in caa["records"] if record["tag"] == "issuewild"]
    iodef = [record["value"] for record in caa["records"] if record["tag"] == "iodef"]
    unknown = sorted({record["tag"] for record in caa["records"] if record["tag"] not in {"issue", "issuewild", "iodef"}})
    return {**caa, "issue": issue, "issuewild": issuewild, "iodef": iodef, "unknown_tags": unknown}


async def fetch_rdap(domain: str) -> dict[str, Any]:
    started = time.perf_counter()
    source_url = None
    try:
        source_url = await discover_rdap_url(domain)
        raw = await fetch_json_url(source_url)
    except httpx.TimeoutException:
        return rdap_unavailable("timeout", source_url, started)
    except (httpx.RequestError, URLValidationError, ValueError):
        fallback = RDAP_FALLBACK_URL.format(domain=quote(domain))
        try:
            raw = await fetch_json_url(fallback)
            source_url = fallback
        except httpx.TimeoutException:
            return rdap_unavailable("timeout", fallback, started)
        except (httpx.RequestError, URLValidationError, ValueError):
            return rdap_unavailable("unavailable", fallback, started)
    return parse_rdap(raw, source_url, started)


async def discover_rdap_url(domain: str) -> str:
    bootstrap = await fetch_json_url(IANA_RDAP_BOOTSTRAP_URL)
    tld = domain.rsplit(".", 1)[-1].lower()
    for service in bootstrap.get("services", []):
        tlds, urls = service
        if tld in [item.lower() for item in tlds] and urls:
            base = str(urls[0]).rstrip("/")
            return f"{base}/domain/{quote(domain)}"
    return RDAP_FALLBACK_URL.format(domain=quote(domain))


async def fetch_json_url(url: str) -> dict[str, Any]:
    validated = await validate_public_url(url, rdap_only=True)
    async with create_http_client(max_bytes=MAX_RDAP_BYTES) as client:
        result = await fetch_http_json(client, validated.normalized_url)
    if result["status_code"] >= 400:
        raise httpx.RequestError("RDAP HTTP error")
    return result["json"]


async def fetch_http_json(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    body = bytearray()
    async with client.stream("GET", url, follow_redirects=False) as response:
        async for chunk in response.aiter_bytes():
            if len(body) + len(chunk) > MAX_RDAP_BYTES:
                break
            body.extend(chunk)
        return {"status_code": response.status_code, "json": httpx.Response(200, content=bytes(body)).json()}


def parse_rdap(raw: dict[str, Any], source_url: str | None, started: float) -> dict[str, Any]:
    events = {event.get("eventAction"): event.get("eventDate") for event in raw.get("events", []) if isinstance(event, dict)}
    registrar = summarize_registrar(raw.get("entities", []))
    return {
        "status": "ok",
        "handle": raw.get("handle"),
        "ldh_name": raw.get("ldhName"),
        "unicode_name": raw.get("unicodeName"),
        "domain_status": raw.get("status", []),
        "registrar_name": registrar["name"],
        "registrar_handle": registrar["handle"],
        "registration_date": events.get("registration"),
        "expiration_date": events.get("expiration"),
        "last_changed_date": events.get("last changed") or events.get("last update of RDAP database"),
        "nameservers": [ns.get("ldhName") for ns in raw.get("nameservers", []) if isinstance(ns, dict) and ns.get("ldhName")],
        "entities": summarize_entities(raw.get("entities", [])),
        "secure_dns": raw.get("secureDNS"),
        "notices": [notice.get("title") for notice in raw.get("notices", []) if isinstance(notice, dict) and notice.get("title")],
        "source_url": source_url,
        "query_time_ms": round((time.perf_counter() - started) * 1000),
    }


def rdap_unavailable(reason: str, source_url: str | None, started: float) -> dict[str, Any]:
    return {
        "status": reason,
        "handle": None,
        "ldh_name": None,
        "unicode_name": None,
        "domain_status": [],
        "registrar_name": None,
        "registrar_handle": None,
        "registration_date": None,
        "expiration_date": None,
        "last_changed_date": None,
        "nameservers": [],
        "entities": [],
        "secure_dns": None,
        "notices": [],
        "source_url": source_url,
        "query_time_ms": round((time.perf_counter() - started) * 1000),
    }


def summarize_registrar(entities: list[Any]) -> dict[str, str | None]:
    for entity in entities:
        roles = entity.get("roles", []) if isinstance(entity, dict) else []
        if "registrar" in roles:
            return {"name": extract_vcard_name(entity), "handle": entity.get("handle")}
    return {"name": None, "handle": None}


def summarize_entities(entities: list[Any]) -> list[dict[str, Any]]:
    summarized = []
    for entity in entities[:20]:
        if not isinstance(entity, dict):
            continue
        summarized.append({"roles": entity.get("roles", []), "name": extract_vcard_name(entity), "handle": entity.get("handle")})
    return summarized


def extract_vcard_name(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for item in vcard[1]:
        if isinstance(item, list) and item and item[0] in {"fn", "org"}:
            return str(item[3])[:160] if len(item) > 3 else None
    return None


async def inspect_tls(domain: str) -> dict[str, Any]:
    started = time.perf_counter()
    resolution = await resolve_hostname_public(domain, 443)
    if not resolution["resolved"]:
        return tls_unavailable("resolution_failed", resolution["error"], started)
    try:
        return await asyncio.to_thread(connect_tls, domain, True, started)
    except (ssl.SSLError, OSError) as verified_error:
        try:
            untrusted = await asyncio.to_thread(connect_tls, domain, False, started)
            untrusted["trusted"] = False
            untrusted["verification_error"] = sanitize_error(str(verified_error))
            return untrusted
        except (ssl.SSLError, OSError) as exc:
            return tls_unavailable("handshake_failed", sanitize_error(str(exc)), started)


def connect_tls(domain: str, verify: bool, started: float) -> dict[str, Any]:
    context = ssl.create_default_context() if verify else ssl._create_unverified_context()
    with socket.create_connection((domain, 443), timeout=4.0) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=domain) as tls_socket:
            cert_der = tls_socket.getpeercert(binary_form=True)
            tls_version = tls_socket.version()
            cipher = tls_socket.cipher()
    cert = x509.load_der_x509_certificate(cert_der, default_backend())
    parsed = parse_certificate(cert, domain)
    parsed.update({
        "available": True,
        "trusted": verify,
        "verification_error": None,
        "tls_version": tls_version,
        "cipher": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else None,
        "query_time_ms": round((time.perf_counter() - started) * 1000),
    })
    return parsed


def tls_unavailable(status_value: str, error: str | None, started: float) -> dict[str, Any]:
    return {
        "available": False,
        "trusted": False,
        "verification_error": error,
        "status": status_value,
        "subject": None,
        "issuer": None,
        "serial_number": None,
        "valid_from": None,
        "valid_until": None,
        "currently_valid": None,
        "days_remaining": None,
        "signature_algorithm": None,
        "subject_alt_names": [],
        "san_count": 0,
        "hostname_covered": None,
        "tls_version": None,
        "cipher": None,
        "cipher_bits": None,
        "query_time_ms": round((time.perf_counter() - started) * 1000),
    }


def parse_certificate(cert: x509.Certificate, domain: str) -> dict[str, Any]:
    now = datetime.now(UTC)
    valid_from = getattr(cert, "not_valid_before_utc", cert.not_valid_before.replace(tzinfo=UTC))
    valid_until = getattr(cert, "not_valid_after_utc", cert.not_valid_after.replace(tzinfo=UTC))
    try:
        san_extension = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = san_extension.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    return {
        "status": "ok",
        "subject": x509_name_to_dict(cert.subject),
        "issuer": x509_name_to_dict(cert.issuer),
        "serial_number": hex(cert.serial_number),
        "valid_from": valid_from.isoformat(),
        "valid_until": valid_until.isoformat(),
        "currently_valid": valid_from <= now <= valid_until,
        "days_remaining": round((valid_until - now).total_seconds() / 86400, 2),
        "signature_algorithm": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None,
        "subject_alt_names": sans[:100],
        "san_count": len(sans),
        "hostname_covered": hostname_matches(domain, sans),
    }


def x509_name_to_dict(name: x509.Name) -> dict[str, list[str]]:
    mapping = {"common_name": NameOID.COMMON_NAME, "organization": NameOID.ORGANIZATION_NAME, "country": NameOID.COUNTRY_NAME}
    return {key: [attr.value for attr in name.get_attributes_for_oid(oid)] for key, oid in mapping.items()}


def hostname_matches(domain: str, sans: list[str]) -> bool:
    for san in sans:
        if san == domain:
            return True
        if san.startswith("*.") and domain.endswith(san[1:]) and domain.count(".") == san.count("."):
            return True
    return False


async def analyze_http(domain: str) -> dict[str, Any]:
    https = await trace_http_url(f"https://{domain}/")
    http = await trace_http_url(f"http://{domain}/")
    return {"https": https, "http": http, "status": "ok" if https["available"] or http["available"] else "unavailable"}


async def trace_http_url(initial_url: str) -> dict[str, Any]:
    started = time.perf_counter()
    redirects: list[dict[str, Any]] = []
    visited: set[str] = set()
    current_url = initial_url
    async with create_http_client(max_bytes=MAX_HTTP_BYTES) as client:
        for hop in range(MAX_REDIRECTS + 1):
            try:
                validated = await validate_public_url(current_url)
            except URLValidationError as exc:
                return http_unavailable(initial_url, current_url, "blocked", str(exc), redirects, started)
            if validated.normalized_url in visited:
                return http_unavailable(initial_url, validated.normalized_url, "redirect_loop", "Redirect loop detected.", redirects, started)
            visited.add(validated.normalized_url)
            try:
                result = await perform_http_request(client, validated.normalized_url)
            except httpx.TimeoutException:
                return http_unavailable(initial_url, validated.normalized_url, "timeout", "timeout", redirects, started)
            except httpx.RequestError:
                return http_unavailable(initial_url, validated.normalized_url, "connection_error", "connection_error", redirects, started)
            location = get_header(result.headers, "location")
            if result.status_code not in REDIRECT_STATUS_CODES or not location:
                return build_http_result(initial_url, validated, result, redirects, started)
            next_url = urljoin(validated.normalized_url, location)
            try:
                next_validated = await validate_public_url(next_url)
            except URLValidationError as exc:
                redirects.append({"hop_number": hop + 1, "from_url": validated.normalized_url, "status_code": result.status_code, "location": sanitize_url_for_output(location), "next_url": sanitize_url_for_output(next_url), "error": str(exc)})
                return http_unavailable(initial_url, validated.normalized_url, "blocked_redirect", str(exc), redirects, started)
            redirects.append({"hop_number": hop + 1, "from_url": validated.normalized_url, "status_code": result.status_code, "location": sanitize_url_for_output(location), "next_url": next_validated.normalized_url, "changed_domain": validated.hostname != next_validated.hostname, "changed_scheme": validated.scheme != next_validated.scheme, "is_https_downgrade": validated.scheme == "https" and next_validated.scheme == "http", "error": None})
            if len(redirects) >= MAX_REDIRECTS:
                return http_unavailable(initial_url, next_validated.normalized_url, "too_many_redirects", "too_many_redirects", redirects, started)
            current_url = next_validated.normalized_url
    return http_unavailable(initial_url, current_url, "unavailable", "unavailable", redirects, started)


async def perform_http_request(client: httpx.AsyncClient, url: str) -> HTTPResult:
    started = time.perf_counter()
    downloaded = 0
    truncated = False
    async with client.stream("GET", url, follow_redirects=False) as response:
        async for chunk in response.aiter_bytes():
            remaining = MAX_HTTP_BYTES - downloaded
            if remaining <= 0:
                truncated = True
                break
            downloaded += min(len(chunk), remaining)
            if len(chunk) > remaining or downloaded >= MAX_HTTP_BYTES:
                truncated = True
                break
        return HTTPResult(response.status_code, response.http_version, round((time.perf_counter() - started) * 1000), {k.lower(): v for k, v in response.headers.items()}, downloaded, truncated)


def build_http_result(initial_url: str, validated: ValidatedURL, result: HTTPResult, redirects: list[dict[str, Any]], started: float) -> dict[str, Any]:
    return {
        "available": True,
        "initial_url": initial_url,
        "final_url": validated.normalized_url,
        "status_code": result.status_code,
        "http_version": result.http_version,
        "response_time_ms": result.response_time_ms,
        "total_time_ms": round((time.perf_counter() - started) * 1000),
        "redirect_count": len(redirects),
        "redirect_chain": redirects,
        "content_type": get_header(result.headers, "content-type"),
        "content_length": parse_int(get_header(result.headers, "content-length")),
        "server": get_header(result.headers, "server"),
        "x_powered_by": get_header(result.headers, "x-powered-by"),
        "via": get_header(result.headers, "via"),
        "cache_control": get_header(result.headers, "cache-control"),
        "strict_transport_security": get_header(result.headers, "strict-transport-security"),
        "resolved_public_ips": list(validated.resolved_public_ips),
        "error": None,
    }


def http_unavailable(initial_url: str, final_url: str, status_value: str, error: str, redirects: list[dict[str, Any]], started: float) -> dict[str, Any]:
    return {
        "available": False,
        "initial_url": initial_url,
        "final_url": final_url,
        "status_code": None,
        "http_version": None,
        "response_time_ms": None,
        "total_time_ms": round((time.perf_counter() - started) * 1000),
        "redirect_count": len(redirects),
        "redirect_chain": redirects,
        "content_type": None,
        "content_length": None,
        "server": None,
        "x_powered_by": None,
        "via": None,
        "cache_control": None,
        "strict_transport_security": None,
        "resolved_public_ips": [],
        "error": error,
        "status": status_value,
    }


def create_http_client(*, max_bytes: int = MAX_HTTP_BYTES) -> httpx.AsyncClient:
    timeout = httpx.Timeout(connect=3.0, read=3.0, write=3.0, pool=1.0)
    limits = httpx.Limits(max_connections=20, max_keepalive_connections=5)
    return httpx.AsyncClient(follow_redirects=False, timeout=timeout, http2=True, limits=limits, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})


async def validate_public_url(raw_url: str, *, rdap_only: bool = False) -> ValidatedURL:
    parsed = safe_urlsplit(raw_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES or (rdap_only and scheme != "https"):
        raise URLValidationError("URL scheme is not allowed.")
    if parsed.username is not None or parsed.password is not None:
        raise URLValidationError("URLs with embedded credentials are not allowed.")
    if not parsed.hostname:
        raise URLValidationError("URL must include a hostname.")
    hostname = normalize_hostname(parsed.hostname)
    if is_blocked_hostname(hostname):
        raise URLValidationError("Hostname is blocked by SSRF policy.")
    port = get_effective_port(parsed, scheme)
    if port not in ALLOWED_PORTS or (rdap_only and port != 443):
        raise URLValidationError("URL port is not allowed.")
    direct_ip = parse_ip_address(hostname)
    if direct_ip is not None:
        ensure_public_ip(direct_ip)
    ips = await resolve_public_ips(hostname, port)
    netloc = f"[{hostname}]" if ":" in hostname and direct_ip else hostname
    if parsed.port is not None:
        netloc = f"{netloc}:{port}"
    normalized_url = urlunsplit((scheme, netloc, parsed.path or "/", normalize_query(parsed.query), ""))
    return ValidatedURL(raw_url, normalized_url, hostname, scheme, port, ips)


async def resolve_hostname_public(hostname: str, port: int) -> dict[str, Any]:
    try:
        ips = await resolve_public_ips(hostname, port)
    except URLValidationError as exc:
        return {"resolved": False, "public_ips": [], "error": str(exc)}
    return {"resolved": True, "public_ips": list(ips), "error": None}


async def resolve_public_ips(hostname: str, port: int) -> tuple[str, ...]:
    try:
        addrinfo = await asyncio.to_thread(socket.getaddrinfo, hostname, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise URLValidationError("Hostname could not be resolved.") from exc
    ips: set[str] = set()
    for item in addrinfo:
        sockaddr = item[4]
        if not sockaddr:
            continue
        ip = ipaddress.ip_address(sockaddr[0])
        ensure_public_ip(ip)
        ips.add(str(ip))
    if not ips:
        raise URLValidationError("Hostname did not resolve to public IP addresses.")
    return tuple(sorted(ips))


def ensure_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ensure_public_ip(ip.ipv4_mapped)
        return
    if ip in CLOUD_METADATA_IPS or not ip.is_global:
        raise URLValidationError("Destination resolves to a non-public IP address.")


def add_dns_findings(findings: list[dict[str, Any]], dns: dict[str, Any]) -> None:
    if dns["status"] == "nxdomain":
        add_finding(findings, "high", "DOMAIN_NOT_FOUND", "Domain not found", "DNS returned NXDOMAIN for one or more core queries.", "Confirm the domain exists and is delegated.", {"dns_status": dns["status"]})
    for key in ("a", "aaaa"):
        for record in dns[key]["records"]:
            if record.get("public") is False:
                add_finding(findings, "high", "DNS_PRIVATE_ADDRESS_BLOCKED", "DNS returned a non-public address", "A or AAAA record contains a non-global IP address.", "Use public globally routable addresses for public domains.", {"record_type": key.upper(), "address": record["address"]})
    if not dns["mx"]["exists"]:
        add_finding(findings, "info", "MX_MISSING", "MX records missing", "No MX records were found.", "Publish MX records if the domain receives email.")
    if not dns["caa"]["exists"]:
        add_finding(findings, "info", "CAA_MISSING", "CAA records missing", "No CAA records were found.", "Consider CAA if certificate issuance restrictions are desired.")
    if dns["dnssec"]["status"] == "absent":
        add_finding(findings, "info", "DNSSEC_SIGNAL_ABSENT", "DNSSEC signal absent", "No DS or DNSKEY records were observed.", "Consider DNSSEC if it fits the domain's operational model.")
    if dns["ns"]["exists"] and len(dns["ns"].get("unique_domains", [])) == 1:
        add_finding(findings, "info", "SINGLE_NAMESERVER", "Single nameserver observed", "Only one unique nameserver was found.", "Consider whether additional DNS resiliency is appropriate.")
    for result in [dns[k] for k in ("a", "aaaa", "mx", "ns", "txt", "caa", "soa", "cname", "ds", "dnskey")]:
        if result["response_code"] == "timeout":
            add_finding(findings, "medium", "DNS_QUERY_TIMEOUT", "DNS query timed out", "A DNS query timed out.", "Retry later and verify authoritative DNS responsiveness.", {"record_type": result["record_type"]})
        if result["response_code"] == "no_nameservers":
            add_finding(findings, "medium", "DNS_NO_NAMESERVERS", "DNS query had no nameservers", "Resolver reported no usable nameservers.", "Review domain delegation and authoritative DNS health.", {"record_type": result["record_type"]})


def add_rdap_findings(findings: list[dict[str, Any]], rdap: dict[str, Any]) -> None:
    if rdap["status"] != "ok":
        add_finding(findings, "info", "RDAP_UNAVAILABLE", "RDAP unavailable", "RDAP information could not be confirmed.", "Retry later or check registry RDAP availability.", {"status": rdap["status"]})
        return
    expiration = parse_datetime(rdap.get("expiration_date"))
    if expiration:
        days = (expiration - datetime.now(UTC)).total_seconds() / 86400
        if days < 0:
            add_finding(findings, "high", "DOMAIN_EXPIRED_SIGNAL", "Domain expiration date is in the past", "RDAP reports an expiration date in the past.", "Verify registry status and renewal state.", {"expiration_date": rdap["expiration_date"]})
        elif days < 30:
            add_finding(findings, "medium", "RDAP_EXPIRATION_SOON", "Domain expires soon", "RDAP reports expiration in less than 30 days.", "Renew or verify automatic renewal.", {"days_remaining": round(days, 2)})


def add_tls_findings(findings: list[dict[str, Any]], tls: dict[str, Any]) -> None:
    if not tls["available"]:
        add_finding(findings, "high", "HTTPS_UNAVAILABLE", "TLS unavailable", "A TLS connection on port 443 was not available.", "Ensure HTTPS is available with a valid certificate.", {"error": tls["verification_error"]})
        return
    if tls["trusted"] is False:
        add_finding(findings, "high", "TLS_CERTIFICATE_UNTRUSTED", "TLS certificate is not trusted", "The certificate could not be verified by the default trust store.", "Install a certificate chaining to a trusted CA.", {"verification_error": tls["verification_error"]})
    if tls["currently_valid"] is False:
        add_finding(findings, "high", "TLS_CERTIFICATE_EXPIRED", "TLS certificate is not currently valid", "The certificate is expired or not yet valid.", "Renew or replace the certificate.", {"valid_until": tls["valid_until"]})
    elif tls["days_remaining"] is not None and tls["days_remaining"] < 30:
        add_finding(findings, "medium", "TLS_CERTIFICATE_EXPIRING_SOON", "TLS certificate expires soon", "The certificate expires in less than 30 days.", "Renew the certificate before expiration.", {"days_remaining": tls["days_remaining"]})
    if tls["hostname_covered"] is False:
        add_finding(findings, "high", "TLS_HOSTNAME_MISMATCH", "TLS hostname mismatch", "The certificate SANs do not cover the requested domain.", "Use a certificate that covers the domain.", {"subject_alt_names": tls["subject_alt_names"][:10]})
    if tls["tls_version"] in {"SSLv3", "TLSv1", "TLSv1.1"}:
        add_finding(findings, "high", "TLS_VERSION_OBSOLETE", "Obsolete TLS version negotiated", "The observed TLS handshake negotiated an obsolete protocol version.", "Disable obsolete TLS versions.", {"tls_version": tls["tls_version"]})
    if tls["san_count"] and tls["san_count"] > 100:
        add_finding(findings, "info", "TLS_SAN_EXCESSIVE", "Certificate has many SANs", "The certificate contains many subject alternative names.", "Confirm this large SAN set is intentional.", {"san_count": tls["san_count"]})


def add_http_findings(findings: list[dict[str, Any]], http: dict[str, Any]) -> None:
    https = http["https"]
    http_plain = http["http"]
    for result in (https, http_plain):
        if result.get("status") == "blocked_redirect":
            add_finding(findings, "high", "DNS_PRIVATE_ADDRESS_BLOCKED", "Redirect target blocked", "A redirect target was blocked because it resolved to a non-public destination.", "Redirect only to public globally routable destinations.", {"initial_url": result["initial_url"], "error": result["error"]})
        if result.get("server"):
            add_finding(findings, "info", "SERVER_HEADER_DISCLOSURE", "Server header exposed", "The response includes a Server header.", "Consider minimizing technology disclosure in HTTP headers.", {"server": result["server"]})
        if result.get("x_powered_by"):
            add_finding(findings, "low", "X_POWERED_BY_DISCLOSURE", "X-Powered-By header exposed", "The response includes X-Powered-By.", "Remove X-Powered-By when not needed.", {"x_powered_by": result["x_powered_by"]})
        for redirect in result.get("redirect_chain", []):
            if redirect.get("changed_domain"):
                add_finding(findings, "info", "CROSS_DOMAIN_REDIRECT", "Cross-domain redirect observed", "A redirect changes hostname.", "Confirm cross-domain redirects are intentional.", {"from_url": redirect["from_url"], "next_url": redirect["next_url"]})
            if redirect.get("is_https_downgrade"):
                add_finding(findings, "high", "HTTPS_DOWNGRADE", "HTTPS downgrade observed", "A redirect moves from HTTPS to HTTP.", "Keep redirects on HTTPS.", {"from_url": redirect["from_url"], "next_url": redirect["next_url"]})
    if http_plain["available"] and not (http_plain["final_url"] or "").startswith("https://"):
        add_finding(findings, "medium", "HTTP_NOT_REDIRECTED_TO_HTTPS", "HTTP does not redirect to HTTPS", "The HTTP endpoint did not end at an HTTPS URL.", "Redirect HTTP traffic to HTTPS.", {"final_url": http_plain["final_url"]})
    if not https["available"]:
        add_finding(findings, "medium", "HTTP_HTTPS_UNAVAILABLE", "HTTPS HTTP response unavailable", "The HTTPS HTTP request did not produce a final response.", "Verify HTTPS web service availability.", {"error": https["error"]})


def build_exposure(dns: dict[str, Any], tls: dict[str, Any], http: dict[str, Any]) -> dict[str, Any]:
    signals: list[dict[str, str]] = []
    for result in (http["https"], http["http"]):
        for header in ("server", "x_powered_by", "via"):
            if result.get(header):
                signals.append({"signal": header, "value": result[header], "confidence": "high", "explanation": f"Observed directly in HTTP {header} header."})
    if tls.get("issuer", {}).get("organization"):
        signals.append({"signal": "tls_issuer", "value": ", ".join(tls["issuer"]["organization"]), "confidence": "medium", "explanation": "Observed in certificate issuer metadata; this does not identify hosting provider."})
    for cname in dns.get("cname", {}).get("records", []):
        signals.append({"signal": "cname", "value": cname["target"], "confidence": "medium", "explanation": "Observed DNS CNAME target; provider inference is not asserted as certainty."})
    for ns in dns.get("ns", {}).get("unique_domains", []):
        signals.append({"signal": "nameserver", "value": ns, "confidence": "low", "explanation": "Nameserver hostname may indicate DNS provider but can be indirect."})
    return {"signals": signals, "count": len(signals), "method": "passive_public_headers_dns_tls_only"}


def build_data_quality(dns: dict[str, Any], rdap: dict[str, Any], tls: dict[str, Any], http: dict[str, Any]) -> dict[str, Any]:
    missing = []
    warnings = []
    if rdap["status"] != "ok":
        missing.append("rdap")
    if not tls["available"]:
        missing.append("tls")
    if not http["https"]["available"] and not http["http"]["available"]:
        missing.append("http")
    if dns["status"] != "ok":
        warnings.append(f"dns_status:{dns['status']}")
    return {"dns_status": dns["status"], "rdap_status": rdap["status"], "tls_status": tls.get("status", "ok" if tls["available"] else "unavailable"), "http_status": http["status"], "missing_sources": missing, "warnings": warnings}


def calculate_score(findings: list[dict[str, Any]]) -> dict[str, Any]:
    weights = {"critical": 35, "high": 14, "medium": 7, "low": 3, "info": 1}
    score = max(0, 100 - sum(weights[f["severity"]] for f in findings))
    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    severities = count_findings_by_severity(findings)
    risk = "critical" if score < 40 or severities["critical"] else "high" if score < 60 or severities["high"] else "medium" if score < 85 or severities["medium"] else "low"
    exposure = "high" if any(f["code"] in {"SERVER_HEADER_DISCLOSURE", "X_POWERED_BY_DISCLOSURE"} for f in findings) and score < 85 else "medium" if severities["info"] > 3 else "low"
    return {"score": score, "grade": grade, "exposure_level": exposure, "risk_level": risk}


def count_findings_by_severity(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


def add_finding(findings: list[dict[str, Any]], severity: str, code: str, title: str, description: str, recommendation: str, evidence: dict[str, Any] | None = None) -> None:
    finding: dict[str, Any] = {"severity": severity, "code": code, "title": title, "description": description, "recommendation": recommendation}
    if evidence is not None:
        finding["evidence"] = evidence
    findings.append(finding)


def summarize_dns_status(results: list[dict[str, Any]]) -> str:
    if any(result["response_code"] == "ok" for result in results):
        return "ok"
    if any(result["response_code"] == "nxdomain" for result in results):
        return "nxdomain"
    if any(result["response_code"] == "timeout" for result in results):
        return "timeout"
    return "unavailable"


def dedupe_records(records: list[Any]) -> list[Any]:
    deduped = []
    seen = set()
    for record in records:
        key = repr(record)
        if key not in seen:
            seen.add(key)
            deduped.append(record)
    return deduped


def safe_urlsplit(raw_url: str):
    try:
        return urlsplit(raw_url)
    except ValueError as exc:
        raise URLValidationError("URL is invalid.") from exc


def normalize_hostname(hostname: str) -> str:
    clean = hostname.strip().strip(".").lower()
    if not clean:
        raise URLValidationError("URL must include a hostname.")
    try:
        return clean.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise URLValidationError("Hostname is invalid.") from exc


def is_blocked_hostname(hostname: str) -> bool:
    return hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_HOSTNAME_SUFFIXES)


def parse_ip_address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def get_effective_port(parsed: Any, scheme: str) -> int:
    try:
        explicit = parsed.port
    except ValueError as exc:
        raise URLValidationError("URL port is invalid.") from exc
    if explicit is not None:
        return explicit
    return 443 if scheme == "https" else 80


def normalize_query(query: str) -> str:
    return urlencode(parse_qsl(query, keep_blank_values=True), doseq=True) if query else ""


def sanitize_url_for_output(value: str) -> str:
    parsed = safe_urlsplit(value)
    if parsed.username is None and parsed.password is None:
        return value[:2048]
    netloc = parsed.hostname or ""
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))[:2048]


def get_header(headers: dict[str, str], name: str) -> str | None:
    return headers.get(name.lower())


def parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    clean = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(clean)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def sanitize_error(value: str) -> str:
    return value.replace("\n", " ")[:300]


def build_limits() -> dict[str, Any]:
    return {
        "total_timeout_seconds": int(TOTAL_TIMEOUT_SECONDS),
        "dns_timeout_seconds": DNS_TIMEOUT_SECONDS,
        "dns_lifetime_seconds": DNS_LIFETIME_SECONDS,
        "max_http_redirects": MAX_REDIRECTS,
        "max_http_response_bytes": MAX_HTTP_BYTES,
        "max_rdap_response_bytes": MAX_RDAP_BYTES,
        "allowed_domain_ports": sorted(ALLOWED_PORTS),
        "rdap_requires_https": True,
        "passive_only": True,
        "port_scanning": False,
        "credential_testing": False,
    }
