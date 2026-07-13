# DomainScope Recon API

DomainScope Recon API is a production-ready FastAPI service for passive technical reconnaissance of public domains. It gathers verifiable public data from DNS, RDAP, TLS certificates, HTTP headers, redirects, and lightweight exposure signals, then returns structured findings, data-quality notes, and a heuristic score.

Version: `1.0.0`

## Commercial Endpoint

```text
GET /v1/recon?domain=example.com
```

Parameter:

| Name | Required | Description |
| --- | --- | --- |
| `domain` | yes | Public domain or subdomain. URLs, paths, ports, credentials, IP addresses, localhost, and internal names are rejected. |

Example:

```bash
curl "https://your-domain.vercel.app/v1/recon?domain=example.com"
```

RapidAPI example:

```bash
curl "https://your-rapidapi-host/v1/recon?domain=example.com" \
  -H "X-RapidAPI-Proxy-Secret: your-secret"
```

## Public Endpoints

```text
GET /
GET /health
```

`/` returns service metadata. `/health` returns status and version.

## What It Analyzes

DomainScope performs passive checks only:

- DNS: `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, `SOA`, `CNAME`, `DS`, `DNSKEY`
- RDAP domain registration data
- Nameservers and public resolution signals
- DNSSEC presence signals from `DS` and `DNSKEY`
- TLS handshake and X.509 certificate metadata
- HTTP and HTTPS responses
- Redirect chains
- HTTP security and disclosure headers
- Public technology exposure signals
- Findings, score, grade, risk level, exposure level, and data quality

It does not perform port scanning, vulnerability exploitation, directory enumeration, credential testing, brute forcing, private-network access, or email activity.

## Example Response

```json
{
  "recon": {
    "id": "3fd84616-b439-4d4d-b862-78396a7d2be7",
    "engine": "domainscope-recon",
    "engine_version": "1.0.0",
    "analyzed_at": "2026-07-13T00:00:00+00:00",
    "input_domain": "example.com",
    "normalized_domain": "example.com",
    "total_analysis_time_ms": 450,
    "scan_type": "passive_domain_reconnaissance"
  },
  "summary": {
    "score": 88,
    "grade": "A",
    "exposure_level": "low",
    "risk_level": "medium",
    "total_findings": 3,
    "critical": 0,
    "high": 0,
    "medium": 1,
    "low": 0,
    "info": 2
  },
  "domain": {
    "input": "example.com",
    "normalized": "example.com",
    "idna": "example.com",
    "tld": "com",
    "labels": ["example", "com"]
  },
  "dns": {},
  "rdap": {},
  "tls": {},
  "http": {},
  "exposure": {},
  "findings": [],
  "data_quality": {},
  "limits": {},
  "disclaimer": "DomainScope Recon API performs passive technical reconnaissance only..."
}
```

## DNS

DNS results include:

- `exists`
- `records`
- `count`
- `ttl`
- `response_code`
- `error`
- `query_time_ms`

`A` and `AAAA` records are classified as IPv4 or IPv6 and marked as public or non-public. Non-global addresses are reported as findings rather than used for further probing.

`MX` records include preference, exchange, null MX detection, duplicates, unique MX domains, and public resolution checks for MX hosts.

`NS` records include nameservers, unique domains, duplicates, and public resolution signals.

`TXT` values are length-limited and classified for SPF, accidental DMARC-like records, and common verification signals without asserting ownership.

`CAA` records include `issue`, `issuewild`, `iodef`, and unknown tags.

DNSSEC is reported as a signal:

- `enabled`
- `absent`
- `unknown`
- `unavailable`

Presence of `DS` or `DNSKEY` is not represented as full cryptographic DNSSEC validation.

## RDAP

RDAP is queried over HTTPS. The implementation prefers IANA RDAP bootstrap discovery when available and falls back to a public RDAP endpoint.

Returned data may include:

- handle
- LDH name
- Unicode name
- status
- registrar name and handle
- registration date
- expiration date
- last changed date
- nameservers
- summarized entities
- secureDNS
- notices
- source URL
- query time

Privacy-sensitive entity details such as postal addresses, phone numbers, and personal email addresses are not returned. Missing RDAP data is represented as `null`, `unknown`, or `unavailable`; it is not invented.

## TLS

For port 443, DomainScope:

- resolves the domain first
- blocks non-global destinations
- uses SNI
- attempts a verified TLS connection
- falls back to an unverified connection only to retrieve public certificate metadata
- marks untrusted certificates clearly

TLS output includes:

- availability
- trust status
- verification error
- subject
- issuer
- serial number
- validity dates
- current validity
- days remaining
- signature algorithm
- subject alternative names
- SAN count
- hostname coverage
- negotiated TLS version
- cipher
- cipher bits

The API does not claim full protocol support based on one negotiated handshake.

## HTTP

DomainScope checks:

1. `https://DOMAIN/`
2. `http://DOMAIN/`

It uses manual redirects with `follow_redirects=False`, streaming, strict timeouts, a maximum of 5 redirects, and a maximum of 128 KB per response.

HTTP output includes:

- initial URL
- final URL
- status code
- HTTP version
- response time
- redirect count
- redirect chain
- content type
- content length
- `Server`
- `X-Powered-By`
- `Via`
- `Cache-Control`
- `Strict-Transport-Security`
- resolved public IPs

Findings include HTTP not redirecting to HTTPS, HTTPS downgrade, cross-domain redirects, disclosure headers, and connection failures.

## Exposure Signals

The `exposure` section is based only on observed public signals:

- `Server`
- `X-Powered-By`
- `Via`
- TLS issuer metadata
- nameservers
- CNAME targets

Each inference includes:

- `signal`
- `value`
- `confidence`
- `explanation`

Ambiguous provider or framework signals are not reported as certainty.

## Scoring

The API returns:

- `score`: 0 to 100
- `grade`: `A+`, `A`, `B`, `C`, `D`, or `F`
- `exposure_level`
- `risk_level`
- total findings
- severity counts

Grade bands:

- `A+`: 95-100
- `A`: 85-94
- `B`: 75-84
- `C`: 60-74
- `D`: 40-59
- `F`: 0-39

Scoring considers HTTPS availability, certificate trust and expiration, TLS version, HTTP-to-HTTPS redirection, DNS health, DNSSEC signals, technology exposure, data quality, and finding severity. Absence of RDAP, CAA, or DNSSEC is not heavily penalized.

## Findings

Each finding contains:

- `severity`
- `code`
- `title`
- `description`
- `recommendation`
- `evidence`, when available

Example codes:

- `DOMAIN_NOT_FOUND`
- `DNS_QUERY_TIMEOUT`
- `DNS_NO_NAMESERVERS`
- `DNSSEC_SIGNAL_ABSENT`
- `MX_MISSING`
- `CAA_MISSING`
- `HTTPS_UNAVAILABLE`
- `HTTP_NOT_REDIRECTED_TO_HTTPS`
- `HTTPS_DOWNGRADE`
- `TLS_CERTIFICATE_EXPIRED`
- `TLS_CERTIFICATE_EXPIRING_SOON`
- `TLS_CERTIFICATE_UNTRUSTED`
- `TLS_HOSTNAME_MISMATCH`
- `TLS_VERSION_OBSOLETE`
- `SERVER_HEADER_DISCLOSURE`
- `X_POWERED_BY_DISCLOSURE`
- `CROSS_DOMAIN_REDIRECT`
- `RDAP_UNAVAILABLE`
- `RDAP_EXPIRATION_SOON`
- `DOMAIN_EXPIRED_SIGNAL`
- `SINGLE_NAMESERVER`
- `DNS_PRIVATE_ADDRESS_BLOCKED`

The API never claims that a domain is compromised.

## HTTP Status Codes

| Code | Meaning |
| --- | --- |
| `200` | Recon completed with available public data |
| `400` | Domain is invalid or blocked |
| `403` | RapidAPI proxy secret is missing or invalid |
| `422` | Required query parameter validation failed |
| `502` | External HTTP/RDAP request failed |
| `504` | Total recon or external request timed out |

NXDOMAIN is represented in structured JSON findings and data quality unless input validation itself fails.

## SSRF Protection

SSRF protection applies to HTTP, RDAP, and TLS work:

- Public domains only; URLs, IPs, paths, ports, and credentials are rejected as input
- HTTP/S outbound connections allow only ports `80` and `443`
- RDAP requires HTTPS and port `443`
- Hostnames such as `localhost`, `metadata`, `.local`, `.internal`, and `.localhost` are rejected
- Hostnames are resolved with `socket.getaddrinfo`
- Every resolved IP must be globally routable
- Private, loopback, reserved, link-local, multicast, unspecified, cloud metadata, and non-public IPv4/IPv6 destinations are blocked
- Redirects are revalidated
- Redirect depth is limited
- Downloads are size-limited
- DNS rebinding risk is reduced by validating immediately before outbound connections

## Limits

- Total timeout: `10` seconds
- DNS timeout: `2` seconds
- DNS lifetime: `4` seconds
- HTTP redirects: `5`
- HTTP response bytes: `128 KB`
- RDAP response bytes: `512 KB`
- Domain ports: `80`, `443`
- RDAP: HTTPS only
- Port scanning: disabled
- Credential testing: disabled
- Storage: none

## Local Development

Use Python 3.12 or newer.

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app:app --reload
```

Run tests:

```bash
python -m pytest
```

## RapidAPI Publishing

Set:

```bash
RAPIDAPI_PROXY_SECRET=your-secret-value
```

RapidAPI should send:

```text
X-RapidAPI-Proxy-Secret: your-secret-value
```

If the variable is unset, `/v1/recon` remains open for local development. If set, `/v1/recon` requires the matching header. `/` and `/health` remain public.

## Vercel Deployment

This project uses a Vercel-compatible Python ASGI entrypoint:

```python
app = FastAPI(...)
```

Deploy steps:

1. Push the project to GitHub.
2. Import it in Vercel.
3. Use Python 3.12 or newer.
4. Add `RAPIDAPI_PROXY_SECRET` in Vercel environment variables.
5. Deploy.

No `vercel.json` is required for this single FastAPI app layout.

Vercel Python runtime reference: <https://vercel.com/docs/functions/runtimes/python>

## Privacy

DomainScope does not store requests or results. It does not use a database, Redis, paid APIs, AI services, browser automation, or persistent processes. RDAP entity output is summarized to avoid returning personal contact details.

## Responsible Use

Use DomainScope only for public domains you own, manage, monitor, or are authorized to assess. The API provides passive technical observations, not legal, compliance, security, or availability certification.

## Limitations

- No port scanning
- No vulnerability exploitation
- No directory enumeration
- No credential testing
- No private-network probing
- No ownership assertion from TXT or exposure signals
- RDAP availability varies by registry
- TLS and HTTP results can vary by CDN, SNI, geography, and runtime network path
