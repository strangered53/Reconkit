from __future__ import annotations

import datetime as dt
import hashlib
import http.client
import ipaddress
import socket
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .config import TIMEOUT_SECONDS
from .models import RequestBudget


class SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow redirects only when they remain on the approved host and scheme."""

    def __init__(
        self, approved_host: str, approved_scheme: str = "https", approved_port: int | None = None,
        budget: RequestBudget | None = None,
    ):
        super().__init__()
        self.approved_host = approved_host
        self.approved_scheme = approved_scheme
        self.approved_port = approved_port or (443 if approved_scheme == "https" else 80)
        self.budget = budget

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        redirect_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if (
            parsed.scheme != self.approved_scheme
            or (parsed.hostname or "").lower() != self.approved_host
            or redirect_port != self.approved_port
        ):
            raise urllib.error.HTTPError(
                newurl, code, "redirect left the approved host or scheme", headers, fp
            )
        if self.budget is not None and not self.budget.consume():
            raise urllib.error.HTTPError(newurl, code, "per-host request budget exhausted", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return redirect responses directly so discovery never follows extra requests."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def resolve(domain: str, allowed_private: set[str] | None = None) -> list[str]:
    rows = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    addresses = sorted({str(ipaddress.ip_address(row[4][0])) for row in rows})
    if not addresses:
        raise OSError("hostname resolved to no addresses")
    allowlist = allowed_private or set()
    blocked = [
        address for address in addresses
        if not ipaddress.ip_address(address).is_global and address not in allowlist
    ]
    if blocked:
        raise OSError(
            "DNS resolved to non-public address(es), which are blocked by default: "
            + ", ".join(blocked)
        )
    return addresses


def build_pinned_opener(
    domain: str,
    scheme: str,
    port: int,
    address: str,
    *,
    follow_redirects: bool,
    budget: RequestBudget | None = None,
) -> urllib.request.OpenerDirector:
    """Build an opener that connects to the validated DNS answer, not a fresh lookup."""
    def connection_type(base_type):
        class PinnedConnection(base_type):
            def __init__(self, host, *args, **kwargs):
                super().__init__(host, *args, **kwargs)

                def connect_to_pinned(peer, timeout=None, source_address=None):
                    return socket.create_connection(
                        (address, peer[1]), timeout=timeout, source_address=source_address,
                    )

                self._create_connection = connect_to_pinned

        return PinnedConnection

    class PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, request):
            return self.do_open(connection_type(http.client.HTTPConnection), request)

    class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, request):
            return self.do_open(connection_type(http.client.HTTPSConnection), request)

    redirect_handler = (
        SameHostRedirectHandler(domain, scheme, port, budget)
        if follow_redirects else NoRedirectHandler()
    )
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        PinnedHTTPHandler(),
        PinnedHTTPSHandler(context=ssl.create_default_context()),
        redirect_handler,
    )


def inspect_tls(host: str, address: str, port: int = 443) -> dict[str, object]:
    """Read certificate and negotiated TLS metadata without sending application data."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sockaddr = (address, port, 0, 0) if family == socket.AF_INET6 else (address, port)
    context = ssl.create_default_context()
    try:
        with socket.socket(family, socket.SOCK_STREAM) as raw_socket:
            raw_socket.settimeout(TIMEOUT_SECONDS)
            raw_socket.connect(sockaddr)
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                certificate = tls_socket.getpeercert()
                issuer = ", ".join(
                    f"{key}={value}"
                    for group in certificate.get("issuer", ())
                    for key, value in group
                )
                subject = ", ".join(
                    f"{key}={value}"
                    for group in certificate.get("subject", ())
                    for key, value in group
                )
                not_after = certificate.get("notAfter")
                expires = dt.datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(not_after), tz=dt.timezone.utc
                ) if not_after else None
                sans = [
                    value for kind, value in certificate.get("subjectAltName", ())
                    if kind == "DNS"
                ]
                return {
                    "tls_version": tls_socket.version(),
                    "cipher": tls_socket.cipher()[0] if tls_socket.cipher() else None,
                    "certificate_sha256": hashlib.sha256(tls_socket.getpeercert(binary_form=True)).hexdigest(),
                    "verification": "valid",
                    "issuer": issuer,
                    "subject": subject,
                    "not_before": certificate.get("notBefore"),
                    "not_after": expires.isoformat() if expires else None,
                    "days_remaining": (expires - dt.datetime.now(dt.timezone.utc)).days if expires else None,
                    "hostnames": sans[:20],
                }
    except ssl.SSLCertVerificationError as exc:
        verification_error = str(exc)
        try:
            unverified_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            unverified_context.check_hostname = False
            unverified_context.verify_mode = ssl.CERT_NONE
            with socket.socket(family, socket.SOCK_STREAM) as raw_socket:
                raw_socket.settimeout(TIMEOUT_SECONDS)
                raw_socket.connect(sockaddr)
                with unverified_context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                    certificate = tls_socket.getpeercert(binary_form=True)
                    return {
                        "tls_version": tls_socket.version(),
                        "cipher": tls_socket.cipher()[0] if tls_socket.cipher() else None,
                        "certificate_sha256": hashlib.sha256(certificate).hexdigest(),
                        "verification": "invalid",
                        "verification_error": verification_error,
                        "metadata_note": "Certificate identity details were unavailable because verification failed.",
                    }
        except (OSError, ssl.SSLError, ValueError) as metadata_exc:
            return {"verification": "invalid", "verification_error": verification_error,
                    "error": str(metadata_exc)}
    except (OSError, ssl.SSLError, ValueError) as exc:
        return {"error": str(exc), "verification": "unavailable"}


