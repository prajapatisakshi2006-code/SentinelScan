"""Safe, bounded checks for explicitly authorized public web assets."""
from __future__ import annotations
import ipaddress, socket, ssl, http.client
from datetime import datetime, timezone
from urllib.parse import urlparse
import re

PORTS = {"SSH": 22, "HTTP": 80, "HTTPS": 443, "SMTP": 25, "DNS": 53, "MySQL": 3306}
HEADERS = {
    "Strict-Transport-Security": ("high", "Enforce HTTPS with a suitable max-age; add includeSubDomains only after validating all subdomains."),
    "Content-Security-Policy": ("medium", "Define a restrictive Content-Security-Policy, starting with report-only to tune it."),
    "X-Content-Type-Options": ("low", "Set X-Content-Type-Options: nosniff."),
    "X-Frame-Options": ("low", "Set a suitable frame policy or use CSP frame-ancestors."),
    "Referrer-Policy": ("low", "Set a privacy-preserving Referrer-Policy such as strict-origin-when-cross-origin."),
    "Permissions-Policy": ("low", "Disable browser capabilities that the application does not need."),
}

class TargetError(ValueError):
    """Target is malformed or unsafe to assess."""

class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection pinned to the already validated DNS answer."""
    def __init__(self, host, address, port, **kwargs):
        super().__init__(host, port, **kwargs); self._address = address
    def connect(self):
        self.sock = socket.create_connection((self._address, self.port), self.timeout, self.source_address)

class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """TLS connection pinned to an IP while retaining hostname verification and SNI."""
    def __init__(self, host, address, port, **kwargs):
        super().__init__(host, port, context=ssl.create_default_context(), **kwargs); self._address = address
    def connect(self):
        raw = socket.create_connection((self._address, self.port), self.timeout, self.source_address)
        try: self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception: raw.close(); raise

def normalize_target(value: str) -> tuple[str, str, str]:
    raw = value.strip()
    if not raw or len(raw) > 253 or any(c.isspace() for c in raw):
        raise TargetError("Enter a valid public hostname (optionally with https://).")
    candidate = raw if "://" in raw else "https://" + raw
    p = urlparse(candidate)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        raise TargetError("Only an http(s) hostname is supported; credentials and custom schemes are rejected.")
    if p.path not in ("", "/") or p.query or p.fragment:
        raise TargetError("Enter a hostname only, without paths, query strings, or fragments.")
    host = p.hostname.rstrip(".").lower()
    if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")):
        raise TargetError("Enter a valid public DNS hostname.")
    if host in ("localhost", "localhost.localdomain") or "." not in host:
        raise TargetError("Local and single-label hostnames are not allowed.")
    try:
        infos = socket.getaddrinfo(host, p.port or (443 if p.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        raise TargetError("The hostname did not resolve to a public address.") from exc
    addresses = {ipaddress.ip_address(item[4][0].split("%", 1)[0]) for item in infos}
    if not addresses or any(not ip.is_global for ip in addresses):
        raise TargetError("Targets must resolve only to globally routable public IP addresses.")
    return host, f"{p.scheme}://{host}{':' + str(p.port) if p.port else ''}", str(sorted(addresses, key=lambda ip: ip.version)[0])

def _finding(severity: str, title: str, detail: str, recommendation: str) -> dict:
    return {"severity": severity, "title": title, "detail": detail, "recommendation": recommendation}

def assess(target: str) -> dict:
    host, base, address = normalize_target(target)
    findings: list[dict] = []
    checks: dict = {"host": host, "url": base, "headers": {}, "ports": [], "technology": {}, "tls": {"checked": False}}
    try:
        parsed = urlparse(base); port = parsed.port or (443 if parsed.scheme == "https" else 80)
        conn = _PinnedHTTPSConnection(host, address, port, timeout=6) if parsed.scheme == "https" else _PinnedHTTPConnection(host, address, port, timeout=6)
        conn.request("GET", "/", headers={"Host": host, "User-Agent": "SentinelScan/1.0 (authorized security assessment)", "Connection": "close"})
        response = conn.getresponse(); headers = {k: v for k, v in response.getheaders()}
        body = response.read(65536).lower()
        checks["http_status"] = response.status
        checks["redirect"] = headers.get("Location") if 300 <= response.status < 400 else None
        checks["technology"] = {k: headers[k] for k in ("Server", "X-Powered-By") if k in headers}
        checks["technology"]["framework_hint"] = "HTML meta generator present" if b'<meta name="generator"' in body else None
        for name, (severity, recommendation) in HEADERS.items():
            present = name in headers
            checks["headers"][name] = {"present": present, "value": headers.get(name, "")[:180]}
            if not present:
                findings.append(_finding(severity, f"Missing {name}", f"The response did not include {name}.", recommendation))
        if any(checks["technology"].values()):
            hints = ", ".join(f"{k}: {v}" for k, v in checks["technology"].items() if v)
            findings.append(_finding("info", "Technology details disclosed", hints, "Remove or minimize version and framework details from public responses."))
        conn.close()
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        findings.append(_finding("medium", "HTTP service unavailable", f"Could not retrieve a response: {type(exc).__name__}.", "Confirm the hostname and service are reachable from the scanner."))
    # Test TLS independently. Certificate verification is mandatory.
    try:
        context = ssl.create_default_context()
        with socket.create_connection((address, 443), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (expiry - datetime.now(timezone.utc)).days
                checks["tls"] = {"checked": True, "valid": days >= 0, "expires": expiry.isoformat(), "days_remaining": days, "version": tls.version()}
                if days < 0:
                    findings.append(_finding("high", "TLS certificate expired", f"Certificate expired {abs(days)} days ago.", "Renew and deploy a valid certificate for this hostname."))
                elif days <= 30:
                    findings.append(_finding("medium", "TLS certificate nearing expiry", f"Certificate expires in {days} days.", "Renew the certificate before expiry and verify automated renewal."))
    except (OSError, ssl.SSLError, KeyError, ValueError) as exc:
        checks["tls"] = {"checked": True, "valid": False, "error": type(exc).__name__}
        findings.append(_finding("high", "TLS validation failed", f"Could not validate a trusted certificate: {type(exc).__name__}.", "Configure HTTPS with a trusted, hostname-matching, current certificate."))
    # Minimal TCP connect checks. No payloads are sent.
    for label, port in PORTS.items():
        try:
            with socket.create_connection((address, port), timeout=0.65):
                checks["ports"].append({"port": port, "service": label, "open": True})
                if port in (22, 25, 3306):
                    findings.append(_finding("medium", f"Public {label} port open", f"TCP port {port} ({label}) accepted a connection.", "Restrict this service to trusted networks or a VPN if public access is unnecessary."))
        except (TimeoutError, OSError):
            checks["ports"].append({"port": port, "service": label, "open": False})
    order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    score = max(0, 100 - sum({"critical": 30, "high": 18, "medium": 9, "low": 3, "info": 0}.get(f["severity"], 0) for f in findings))
    return {"target": host, "scanned_at": datetime.now(timezone.utc).isoformat(), "score": score,
            "grade": "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F",
            "findings": sorted(findings, key=lambda f: order[f["severity"]], reverse=True), "checks": checks}
