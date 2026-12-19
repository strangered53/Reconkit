#!/usr/bin/env python3
"""ReconKit: small, scope-bound DNS and HTTPS header inventory."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
from html import escape as html_escape, unescape as html_unescape
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import sys
import time
from html.parser import HTMLParser
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, quote, urljoin, urlparse


TIMEOUT_SECONDS = 5
USER_AGENT = "ReconKit/0.1 (authorized security inventory)"
MAX_PAGE_BYTES = 128 * 1024
MAX_SCOPED_PORTS = 32
MAX_SITE_LINKS = 100
MAX_SITE_FORMS = 50
MAX_PATH_WORDS = 1000
MAX_PATH_PROBES = 2000
PATH_TIMEOUT_SECONDS = 3
PATH_REQUEST_DELAY = 0.1
PATH_BODY_LIMIT = 512
MAX_DEEP_REQUESTS = 30
MAX_DEEP_ASSETS = 20
MAX_DEEP_SOURCE_MAPS = 5
DEEP_BODY_LIMIT = 256 * 1024
DEFAULT_PATHS = (
    "robots.txt", "sitemap.xml", "security.txt", ".well-known/", "admin/", "login/",
    "dashboard/", "api/", "graphql", "docs/", "swagger/", "uploads/", "assets/", "static/",
    "backup/", "backups/", "dev/", "test/", "staging/", "status", "health", "debug/",
    "flag", "flag.txt", "flag.php", "flags/", "challenge/", "secret/", "hidden/",
    ".git/", ".git/HEAD", ".git/config", ".env", ".env.local", "config/", "server-info",
    "phpinfo.php", "config.php.bak", "backup.zip", "site.zip", "dump.sql", "database.sql",
    "wp-admin/", "wp-login.php", "administrator/", "robots.txt.bak",
)
PORT_CONNECT_TIMEOUT = 0.5
SAFE_HEADERS = (
    "server",
    "content-type",
    "content-length",
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "location",
    "x-powered-by",
    "x-generator",
    "x-aspnet-version",
)


@dataclass
class Result:
    domain: str
    addresses: list[str]
    http_status: int | None
    headers: dict[str, str]
    technologies: list[Technology]
    port_scan_requested: bool
    port_scan_address: str | None
    open_ports: list[int]
    error: str | None = None
    dns_records: dict[str, list[str]] = field(default_factory=dict)
    dns_errors: dict[str, str] = field(default_factory=dict)
    tls_info: dict[str, object] | None = None
    security_findings: list[dict[str, str]] = field(default_factory=list)
    port_services: list[dict[str, str | int]] = field(default_factory=list)
    site_links: list[dict[str, object]] = field(default_factory=list)
    forms: list[dict[str, object]] = field(default_factory=list)
    path_discovery_requested: bool = False
    path_discovery_checked: int = 0
    path_findings: list[dict[str, object]] = field(default_factory=list)
    path_discovery_note: str | None = None
    path_soft404_filtered: int = 0
    http_observation: WebObservation | None = None
    https_port: int = 443
    client_hints: dict[str, list[str]] = field(default_factory=dict)
    deep_recon_requested: bool = False
    deep_recon: dict[str, object] = field(default_factory=dict)
    https_observation: WebObservation | None = None


@dataclass
class Technology:
    category: str
    name: str
    version: str | None
    evidence: str


@dataclass
class WebObservation:
    scheme: str
    port: int
    status: int | None
    headers: dict[str, str]
    technologies: list[Technology]
    site_links: list[dict[str, object]]
    forms: list[dict[str, object]]
    security_findings: list[dict[str, str]]
    error: str | None = None
    path_discovery_checked: int = 0
    path_findings: list[dict[str, object]] = field(default_factory=list)
    path_discovery_note: str | None = None
    path_soft404_filtered: int = 0
    client_hints: dict[str, list[str]] = field(default_factory=dict)
    deep_recon_requested: bool = False
    deep_recon: dict[str, object] = field(default_factory=dict)


class SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow redirects only when they remain on the approved host and scheme."""

    def __init__(self, approved_host: str, approved_scheme: str = "https", approved_port: int | None = None):
        super().__init__()
        self.approved_host = approved_host
        self.approved_scheme = approved_scheme
        self.approved_port = approved_port or (443 if approved_scheme == "https" else 80)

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
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return redirect responses directly so discovery never follows extra requests."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def normalize_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if not value or "*" in value or "/" in value or ":" in value:
        raise ValueError(f"invalid domain entry: {value!r}")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ValueError("scope entries must be domain names, not IP addresses")
    if len(value) > 253 or any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        or not all(ch.isalnum() or ch == "-" for ch in label)
        for label in value.split(".")
    ):
        raise ValueError(f"invalid domain entry: {value!r}")
    return value


def load_scope(path: Path) -> tuple[str, list[str], list[int]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read scope file: {exc}") from exc
    if not isinstance(data, dict) or data.get("authorized") is not True:
        raise ValueError('scope file must set "authorized" to true')
    targets = data.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError('scope file must contain a non-empty "targets" list')
    domains = list(dict.fromkeys(normalize_domain(str(item)) for item in targets))
    configured_ports = data.get("ports", [])
    if not isinstance(configured_ports, list):
        raise ValueError('scope "ports" must be a list of TCP port numbers')
    if len(configured_ports) > MAX_SCOPED_PORTS:
        raise ValueError(f"scope may list at most {MAX_SCOPED_PORTS} TCP ports")
    if any(type(port) is not int or not 1 <= port <= 65535 for port in configured_ports):
        raise ValueError('scope "ports" entries must be integers from 1 to 65535')
    ports = list(dict.fromkeys(configured_ports))
    return str(data.get("engagement", "Unnamed engagement")), domains, ports


def resolve(domain: str) -> list[str]:
    rows = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
    return sorted({row[4][0] for row in rows})


def collect_dns_records(domain: str) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Collect common DNS records with dnspython when installed."""
    records: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return {}, {"DNS": "Install project dependencies with: python3 -m pip install -r requirements.txt"}

    resolver = dns.resolver.Resolver()
    for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        try:
            answers = resolver.resolve(domain, record_type, lifetime=3)
            values: list[str] = []
            for answer in answers:
                if record_type == "MX":
                    value = f"{answer.preference} {answer.exchange.to_text().rstrip('.') }"
                elif record_type == "NS":
                    value = answer.target.to_text().rstrip(".")
                elif record_type == "TXT":
                    value = "".join(part.decode("utf-8", "replace") for part in answer.strings)
                elif record_type == "CAA":
                    value = f"{answer.flags} {answer.tag} {answer.value.decode('utf-8', 'replace')}"
                else:
                    value = answer.to_text()
                values.append(value)
            records[record_type] = values
        except dns.resolver.NoAnswer:
            records[record_type] = []
        except dns.resolver.NXDOMAIN:
            errors[record_type] = "domain does not exist"
        except (dns.exception.Timeout, dns.resolver.NoNameservers) as exc:
            errors[record_type] = str(exc)
    return records, errors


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
                    "issuer": issuer,
                    "subject": subject,
                    "not_before": certificate.get("notBefore"),
                    "not_after": expires.isoformat() if expires else None,
                    "days_remaining": (expires - dt.datetime.now(dt.timezone.utc)).days if expires else None,
                    "hostnames": sans[:20],
                }
    except (OSError, ssl.SSLError, ValueError) as exc:
        return {"error": str(exc)}


def check_security_headers(headers: dict[str, str], secure_transport: bool = True) -> list[dict[str, str]]:
    """Return advisory findings for missing or weak browser security headers."""
    findings: list[dict[str, str]] = []
    normalized = {name.lower(): value.strip() for name, value in headers.items()}

    def finding(severity: str, title: str, detail: str) -> None:
        findings.append({"severity": severity, "title": title, "detail": detail})

    if secure_transport and "strict-transport-security" not in normalized:
        finding("Medium", "HSTS missing", "HTTPS responses do not advertise Strict-Transport-Security.")
    if not secure_transport:
        finding("Medium", "HTTP endpoint available", "This endpoint uses unencrypted HTTP; confirm it redirects users to HTTPS.")
    if "content-security-policy" not in normalized:
        finding("Medium", "CSP missing", "No Content-Security-Policy was observed on the landing response.")
    if normalized.get("x-content-type-options", "").lower() != "nosniff":
        finding("Low", "X-Content-Type-Options missing or weak", "Expected the value nosniff.")
    csp = normalized.get("content-security-policy", "").lower()
    if "x-frame-options" not in normalized and "frame-ancestors" not in csp:
        finding("Low", "Clickjacking protection not observed", "Neither X-Frame-Options nor CSP frame-ancestors was present.")
    if "referrer-policy" not in normalized:
        finding("Info", "Referrer-Policy missing", "No Referrer-Policy was observed.")
    if "permissions-policy" not in normalized:
        finding("Info", "Permissions-Policy missing", "No Permissions-Policy was observed.")
    return findings


class SiteMapParser(HTMLParser):
    """Collect visible same-host link and form metadata without submitting forms."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.forms: list[dict[str, object]] = []
        self.current_form: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): value or "" for key, value in attrs}
        if tag in ("a", "area") and attributes.get("href"):
            self.hrefs.append(attributes["href"])
        if tag == "form":
            self.finish_form()
            self.current_form = {
                "action": attributes.get("action", ""),
                "method": attributes.get("method", "GET").upper(),
                "fields": [],
            }
        elif self.current_form is not None and tag in ("input", "select", "textarea", "button"):
            name = attributes.get("name", "").strip()
            if name:
                fields = self.current_form["fields"]
                if isinstance(fields, list) and name not in fields:
                    fields.append(name)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self.finish_form()

    def finish_form(self) -> None:
        if self.current_form is not None and len(self.forms) < MAX_SITE_FORMS:
            self.forms.append(self.current_form)
        self.current_form = None


class ClientHintParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.assets: list[str] = []
        self.comments: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): value or "" for key, value in attrs}
        if tag == "script" and attributes.get("src"):
            self.assets.append(attributes["src"])
        if tag == "link" and attributes.get("href"):
            rel = attributes.get("rel", "").lower().split()
            as_type = attributes.get("as", "").lower()
            if "modulepreload" in rel or ("preload" in rel and as_type == "script"):
                self.assets.append(attributes["href"])

    def handle_comment(self, data: str) -> None:
        comment = " ".join(data.split())
        if comment and len(self.comments) < 12:
            self.comments.append(comment[:280])


def extract_site_map(page: str, domain: str) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Extract same-host routes and forms; never follows links or records input values."""
    parser = SiteMapParser()
    parser.feed(page)
    base_url = f"https://{domain}/"

    def in_scope_path(reference: str) -> tuple[str, tuple[str, ...]] | None:
        resolved = urlparse(urljoin(base_url, reference.strip()))
        if resolved.scheme not in ("http", "https") or (resolved.hostname or "").lower() != domain:
            return None
        parameter_names = sorted({name for name, _ in parse_qsl(resolved.query, keep_blank_values=True)})
        return resolved.path or "/", tuple(parameter_names)

    links: list[dict[str, object]] = []
    seen_links: set[tuple[str, tuple[str, ...]]] = set()
    for href in parser.hrefs:
        route = in_scope_path(href)
        if route and route not in seen_links:
            seen_links.add(route)
            links.append({"path": route[0], "query_parameters": list(route[1])})
            if len(links) >= MAX_SITE_LINKS:
                break

    forms: list[dict[str, object]] = []
    seen_forms: set[tuple[str, str, tuple[str, ...]]] = set()
    for form in parser.forms:
        route = in_scope_path(str(form["action"]))
        if route is None:
            continue
        fields = tuple(sorted(set(form["fields"])))
        method = str(form["method"])
        if method not in ("GET", "POST"):
            method = "OTHER"
        key = (route[0], method, fields)
        if key not in seen_forms:
            seen_forms.add(key)
            forms.append({"action": route[0], "method": method, "fields": list(fields)})
            if len(forms) >= MAX_SITE_FORMS:
                break
    return links, forms


def extract_client_hints(page: str, domain: str, scheme: str, port: int) -> dict[str, list[str]]:
    """Read script references and source hints from already-fetched markup only."""
    parser = ClientHintParser()
    parser.feed(page)
    base_url = f"{scheme}://{domain}:{port}/"

    def local_reference(reference: str) -> str | None:
        parsed = urlparse(urljoin(base_url, reference.strip()))
        expected_default = 443 if scheme == "https" else 80
        try:
            ref_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return None
        if parsed.scheme not in ("http", "https") or (parsed.hostname or "").lower() != domain:
            return None
        if ref_port != port and ref_port != expected_default:
            return None
        params = sorted({name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)})
        suffix = f" (query keys: {', '.join(params)})" if params else ""
        return (parsed.path or "/") + suffix

    scripts = list(dict.fromkeys(
        local for item in parser.assets if (local := local_reference(item)) is not None
    ))[:30]
    source_maps: list[str] = []
    for match in re.finditer(r"(?i)sourceMappingURL\s*=\s*([^\s*]+)", page):
        reference = match.group(1).strip("'\";,)")
        local = local_reference(reference)
        if local and local not in source_maps:
            source_maps.append(local)
        if len(source_maps) >= 30:
            break

    api_routes: list[str] = []
    api_pattern = r"(?i)(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*['\"]([^'\"]+)"
    for match in re.finditer(api_pattern, page):
        local = local_reference(match.group(1))
        if local and local not in api_routes:
            api_routes.append(local)
        if len(api_routes) >= 30:
            break
    return {
        "scripts": scripts,
        "source_maps": source_maps,
        "api_routes": api_routes,
        "html_comments": parser.comments,
    }


def deep_page_recon(
    domain: str,
    scheme: str,
    port: int,
    client_hints: dict[str, list[str]],
) -> dict[str, object]:
    """Bounded same-origin CTF recon for robots, sitemap, JS, and source maps."""
    origin = f"{scheme}://{domain}:{port}/"
    opener = urllib.request.build_opener(NoRedirectHandler())
    checked = 0
    note = None

    def local_path(reference: str, base_url: str = origin) -> str | None:
        parsed = urlparse(urljoin(base_url, reference.strip()))
        default_port = 443 if parsed.scheme == "https" else 80
        try:
            reference_port = parsed.port or default_port
        except ValueError:
            return None
        if parsed.scheme != scheme or (parsed.hostname or "").lower() != domain or reference_port != port:
            return None
        return parsed.path or "/"

    def fetch(path: str) -> tuple[int | None, dict[str, str], bytes]:
        nonlocal checked, note
        if checked >= MAX_DEEP_REQUESTS:
            note = f"Stopped at the {MAX_DEEP_REQUESTS}-request deep recon limit."
            return None, {}, b""
        request_url = urljoin(origin, path.lstrip("/"))
        request = urllib.request.Request(
            request_url,
            headers={"User-Agent": USER_AGENT, "Range": f"bytes=0-{DEEP_BODY_LIMIT - 1}"},
        )
        checked += 1
        try:
            with opener.open(request, timeout=PATH_TIMEOUT_SECONDS) as response:
                headers = {key.lower(): value for key, value in response.headers.items()}
                body = response.read(DEEP_BODY_LIMIT)
                status = response.status
        except urllib.error.HTTPError as exc:
            headers = {key.lower(): value for key, value in exc.headers.items()} if exc.headers else {}
            try:
                body = exc.read(DEEP_BODY_LIMIT)
            except OSError:
                body = b""
            status = exc.code
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            return None, {}, b""
        time.sleep(PATH_REQUEST_DELAY)
        if status in (429, 503):
            note = f"Stopped after HTTP {status} to avoid continuing during rate limiting or service overload."
        return status, headers, body

    robots_status, _, robots_body = fetch("/robots.txt")
    robots_paths: list[str] = []
    sitemap_refs: list[str] = []
    if robots_status is not None and robots_status < 400:
        for line in robots_body.decode("utf-8", "replace").splitlines():
            directive, separator, value = line.partition(":")
            if not separator:
                continue
            value = value.strip()
            if directive.strip().lower() in ("allow", "disallow") and value.startswith("/"):
                rule = f"{directive.strip().title()} {value}"
                if rule not in robots_paths:
                    robots_paths.append(rule)
            elif directive.strip().lower() == "sitemap":
                local = local_path(value)
                if local and local not in sitemap_refs:
                    sitemap_refs.append(local)
    sitemap_refs = (sitemap_refs or ["/sitemap.xml"])[:3]

    sitemap_paths: list[str] = []
    for sitemap_path in sitemap_refs:
        if checked >= MAX_DEEP_REQUESTS or note:
            break
        status, _, sitemap_body = fetch(sitemap_path)
        if status is None or status >= 400:
            continue
        text = sitemap_body.decode("utf-8", "replace")
        for match in re.finditer(r"(?is)<loc[^>]*>(.*?)</loc>", text):
            reference = html_unescape(match.group(1).strip())
            local = local_path(reference)
            if local and local not in sitemap_paths:
                sitemap_paths.append(local)
            if len(sitemap_paths) >= 100:
                break

    scripts: list[dict[str, object]] = []
    source_map_refs: list[str] = []
    api_routes: list[str] = []
    version_findings: list[dict[str, str]] = []
    seen_versions: set[tuple[str, str]] = set()
    asset_patterns = (
        ("jQuery", r"(?i)jQuery(?: JavaScript Library)?\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
        ("Bootstrap", r"(?i)Bootstrap\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
        ("Lodash", r"(?i)lodash\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
        ("Vue.js", r"(?i)Vue\.js\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
    )
    api_pattern = r"(?i)(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*['\"]([^'\"]+)"
    path_pattern = r"['\"](/(?:api|graphql|rest|v[0-9]+/)[^'\"\s]*)['\"]"
    script_refs = [item.split(" (query keys:", 1)[0] for item in client_hints.get("scripts", [])]
    for script_path in script_refs[:MAX_DEEP_ASSETS]:
        local = local_path(script_path)
        if not local or checked >= MAX_DEEP_REQUESTS or note:
            break
        status, headers, body = fetch(local)
        content = body.decode("utf-8", "replace")
        scripts.append({
            "path": local,
            "status": status,
            "bytes_read": len(body),
            "content_type": headers.get("content-type", ""),
        })
        for pattern in (api_pattern, path_pattern):
            for match in re.finditer(pattern, content):
                route = local_path(match.group(1))
                if route and route not in api_routes:
                    api_routes.append(route)
                if len(api_routes) >= 100:
                    break
        for name, pattern in asset_patterns:
            match = re.search(pattern, content)
            if match and (name, match.group(1)) not in seen_versions:
                seen_versions.add((name, match.group(1)))
                version_findings.append({
                    "name": name,
                    "version": match.group(1),
                    "evidence": f"Version banner in {local}",
                })
        for match in re.finditer(r"(?i)sourceMappingURL\s*=\s*([^\s*]+)", content):
            map_path = local_path(match.group(1).strip("'\";,)") )
            if map_path and map_path not in source_map_refs:
                source_map_refs.append(map_path)

    source_maps: list[dict[str, object]] = []
    all_maps = list(dict.fromkeys(
        [path.split(" (query keys:", 1)[0] for path in client_hints.get("source_maps", [])] + source_map_refs
    ))[:MAX_DEEP_SOURCE_MAPS]
    for map_path in all_maps:
        local = local_path(map_path)
        if not local or checked >= MAX_DEEP_REQUESTS or note:
            break
        status, _, body = fetch(local)
        source_names: list[str] = []
        try:
            source_map = json.loads(body.decode("utf-8", "replace"))
            source_names = [str(source) for source in source_map.get("sources", [])[:100]]
        except (json.JSONDecodeError, AttributeError, TypeError):
            pass
        source_maps.append({"path": local, "status": status, "source_names": source_names})

    return {
        "requests_made": checked,
        "robots_status": robots_status,
        "robots_paths": robots_paths[:100],
        "sitemap_paths": sitemap_paths,
        "scripts": scripts,
        "api_routes": api_routes[:100],
        "source_maps": source_maps,
        "version_findings": version_findings,
        "note": note,
    }


def load_path_wordlist(path: Path | None) -> list[str]:
    if path is None:
        return list(DEFAULT_PATHS)
    try:
        entries = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"cannot read path wordlist: {exc}") from exc
    paths: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        candidate = entry.strip().lstrip("/")
        if not candidate or candidate.startswith("#"):
            continue
        if (
            "://" in candidate
            or "\\" in candidate
            or "?" in candidate
            or "#" in candidate
            or any(part == ".." for part in candidate.split("/"))
        ):
            continue
        if candidate not in seen:
            seen.add(candidate)
            paths.append(candidate)
        if len(paths) > MAX_PATH_WORDS:
            raise ValueError(f"path wordlist may contain at most {MAX_PATH_WORDS} usable entries")
    if not paths:
        raise ValueError("path wordlist contains no usable entries")
    return paths


def parse_extensions(value: str) -> list[str]:
    extensions: list[str] = []
    for raw_extension in value.split(","):
        extension = raw_extension.strip().lower().lstrip(".")
        if not extension:
            continue
        if not re.fullmatch(r"[a-z0-9][a-z0-9._+-]{0,15}", extension):
            raise ValueError(f"invalid file extension: {raw_extension!r}")
        if extension not in extensions:
            extensions.append(extension)
    if len(extensions) > 20:
        raise ValueError("use at most 20 path extensions")
    return extensions


def discover_paths(
    domain: str,
    paths: list[str],
    scheme: str = "https",
    port: int = 443,
    extensions: list[str] | None = None,
) -> tuple[list[dict[str, object]], int, str | None, int]:
    """Try bounded relative paths and filter pages matching a random soft-404 baseline."""
    opener = urllib.request.build_opener(NoRedirectHandler())
    findings: list[dict[str, object]] = []
    checked = 0
    note = None
    filtered = 0

    candidates: list[str] = []
    seen: set[str] = set()
    for word in paths[:MAX_PATH_WORDS]:
        base = word.strip().strip("/")
        if not base:
            continue
        variants = [base]
        final_component = base.rsplit("/", 1)[-1]
        if word.endswith("/"):
            variants.append(base + "/")
        elif "." not in final_component:
            variants.append(base + "/")
            for extension in extensions or []:
                variants.append(f"{base}.{extension}")
        for variant in variants:
            if variant not in seen:
                seen.add(variant)
                candidates.append(variant)
            if len(candidates) >= MAX_PATH_PROBES - 1:
                note = f"Probe list capped at {MAX_PATH_PROBES - 1} candidates plus one soft-404 baseline request."
                break
        if len(candidates) >= MAX_PATH_PROBES - 1:
            break

    def request_path(path: str) -> tuple[int | None, dict[str, str], bytes, str]:
        nonlocal checked
        encoded_path = quote(path, safe="/-._~")
        request = urllib.request.Request(
            f"{scheme}://{domain}:{port}/{encoded_path}",
            headers={"User-Agent": USER_AGENT, "Range": f"bytes=0-{PATH_BODY_LIMIT - 1}"},
        )
        checked += 1
        try:
            with opener.open(request, timeout=PATH_TIMEOUT_SECONDS) as response:
                headers = dict(response.headers.items())
                body = response.read(PATH_BODY_LIMIT)
                status = response.status
                final_url = response.geturl()
        except urllib.error.HTTPError as exc:
            status = exc.code
            headers = dict(exc.headers.items()) if exc.headers else {}
            final_url = exc.geturl()
            try:
                body = exc.read(PATH_BODY_LIMIT)
            except OSError:
                body = b""
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return None, {}, b"", request.full_url
        time.sleep(PATH_REQUEST_DELAY)
        return status, headers, body, final_url

    def response_signature(status: int | None, headers: dict[str, str], body: bytes, path: str) -> tuple[object, ...]:
        text = body.decode("utf-8", "replace")
        for value in (path, quote(path, safe="/-._~")):
            if value:
                text = re.sub(re.escape(value), "__PATH__", text, flags=re.IGNORECASE)
        normalized = " ".join(text.split())
        content_type = next((value for key, value in headers.items() if key.lower() == "content-type"), "")
        location = next((value for key, value in headers.items() if key.lower() == "location"), "")
        location_path = urlparse(location).path if location else ""
        for value in (path, quote(path, safe="/-._~")):
            if value:
                location_path = re.sub(re.escape(value), "__PATH__", location_path, flags=re.IGNORECASE)
        return (
            status,
            content_type.split(";", 1)[0].strip().lower(),
            location_path,
            hashlib.sha256(normalized.encode()).hexdigest(),
        )

    nonce_path = f".reconkit-missing-{secrets.token_hex(6)}"
    baseline_status, baseline_headers, baseline_body, _ = request_path(nonce_path)
    baseline_signature = response_signature(baseline_status, baseline_headers, baseline_body, nonce_path)
    if baseline_status in (429, 503):
        return [], checked, f"Stopped after HTTP {baseline_status} on the soft-404 calibration request.", filtered

    for path in candidates:
        status, headers, body, final_url = request_path(path)
        if status in (429, 503):
            note = f"Stopped after HTTP {status} response to avoid continuing during rate limiting or service overload."
            break
        signature = response_signature(status, headers, body, path)
        if status is not None and status < 400 and signature == baseline_signature:
            filtered += 1
            continue
        if status is not None and (200 <= status < 400 or status in (401, 403, 405)):
            final_path = urlparse(final_url).path or "/"
            findings.append({
                "path": "/" + path,
                "status": status,
                "content_type": next((value for key, value in headers.items() if key.lower() == "content-type"), ""),
                "content_length": next((value for key, value in headers.items() if key.lower() == "content-length"), ""),
                "redirected_to": next((value for key, value in headers.items() if key.lower() == "location"), "") or (final_path if final_path != "/" + path else ""),
            })
    return findings, checked, note, filtered


PORT_SERVICE_NAMES = {
    21: "FTP (likely)", 22: "SSH (likely)", 25: "SMTP (likely)", 53: "DNS (likely)",
    80: "HTTP (likely)", 110: "POP3 (likely)", 143: "IMAP (likely)", 443: "HTTPS (likely)",
    445: "SMB (likely)", 465: "SMTPS (likely)", 587: "SMTP submission (likely)",
    993: "IMAPS (likely)", 995: "POP3S (likely)", 1433: "MS SQL Server (likely)",
    1521: "Oracle DB (likely)", 3306: "MySQL (likely)", 3389: "RDP (likely)",
    5432: "PostgreSQL (likely)", 5900: "VNC (likely)", 6379: "Redis (likely)",
    8080: "HTTP alternate (likely)", 8443: "HTTPS alternate (likely)",
    9200: "Elasticsearch HTTP (likely)", 27017: "MongoDB (likely)",
}


def classify_port(port: int) -> dict[str, str | int]:
    return {
        "port": port,
        "likely_service": PORT_SERVICE_NAMES.get(port, "Unknown service"),
        "basis": "port-number convention; service not verified",
    }


def scan_tcp_ports(addresses: list[str], ports: list[int]) -> tuple[str | None, list[int]]:
    """Check only explicitly scoped TCP ports on one resolved target address."""
    if not addresses or not ports:
        return None, []
    ipv4 = next((address for address in addresses if ":" not in address), None)
    address = ipv4 or addresses[0]
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    open_ports: list[int] = []
    for port in ports:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(PORT_CONNECT_TIMEOUT)
                sockaddr = (address, port, 0, 0) if family == socket.AF_INET6 else (address, port)
                if sock.connect_ex(sockaddr) == 0:
                    open_ports.append(port)
        except OSError:
            continue
    return address, open_ports


def detect_technologies(headers: dict[str, str], page: str) -> list[Technology]:
    findings: list[Technology] = []
    seen: set[tuple[str, str, str | None]] = set()

    def add(category: str, name: str, version: str | None, evidence: str) -> None:
        key = (category, name.lower(), version)
        if key not in seen:
            seen.add(key)
            findings.append(Technology(category, name, version, evidence))

    server = headers.get("server", "")
    for match in re.finditer(r"(?i)\b(nginx|apache|openresty|caddy|lighttpd|iis)\b(?:[/ ]([0-9][\w.+~-]*))?", server):
        name = "IIS" if match.group(1).lower() == "iis" else match.group(1)
        add("Web server", name, match.group(2), f"Server: {server}")

    application_servers = (
        (r"(?i)\b(Werkzeug|gunicorn|uvicorn)(?:[/ ]([0-9][\w.+~-]*))?", "Python"),
        (r"(?i)\b(Puma)(?:[/ ]([0-9][\w.+~-]*))?", "Ruby"),
        (r"(?i)\b(Tomcat|Jetty|WildFly)(?:[/ ]([0-9][\w.+~-]*))?", "Java"),
        (r"(?i)\b(Kestrel)(?:[/ ]([0-9][\w.+~-]*))?", ".NET"),
    )
    inferred_languages: list[tuple[str, str]] = []
    for pattern, language in application_servers:
        match = re.search(pattern, server)
        if match:
            add("Application server", match.group(1), match.group(2), f"Server: {server}")
            inferred_languages.append((language, match.group(1)))

    powered = headers.get("x-powered-by", "")
    powered_patterns = (
        (r"(?i)\bPHP[/ ]([0-9][\w.+~-]*)", "PHP", "Language/runtime"),
        (r"(?i)\bASP\.NET(?:\s+([0-9][\w.+~-]*))?", "ASP.NET", "Framework"),
        (r"(?i)\bExpress(?:\s+([0-9][\w.+~-]*))?", "Express", "Framework"),
        (r"(?i)\bNode\.js[/ ]([0-9][\w.+~-]*)", "Node.js", "Language/runtime"),
        (r"(?i)\bPython[/ ]([0-9][\w.+~-]*)", "Python", "Language/runtime"),
        (r"(?i)\bRuby[/ ]([0-9][\w.+~-]*)", "Ruby", "Language/runtime"),
        (r"(?i)\bJava[/ ]([0-9][\w.+~-]*)", "Java", "Language/runtime"),
        (r"(?i)\b\.NET[/ ]([0-9][\w.+~-]*)", ".NET", "Language/runtime"),
    )
    for pattern, name, category in powered_patterns:
        match = re.search(pattern, powered)
        if match:
            add(category, name, match.group(1), f"X-Powered-By: {powered}")
            if name == "Express":
                inferred_languages.append(("Node.js", "Express"))
    if headers.get("x-aspnet-version"):
        add("Framework", "ASP.NET", headers["x-aspnet-version"], "X-AspNet-Version header")

    disclosed_runtime = " ".join((server, powered, headers.get("x-aspnet-version", "")))
    runtime_patterns = (
        (r"(?i)\bPHP[/ ]([0-9][\w.+~-]*)", "PHP"),
        (r"(?i)\bPython[/ ]([0-9][\w.+~-]*)", "Python"),
        (r"(?i)\bNode\.js[/ ]([0-9][\w.+~-]*)", "Node.js"),
        (r"(?i)\bRuby[/ ]([0-9][\w.+~-]*)", "Ruby"),
        (r"(?i)\bJava[/ ]([0-9][\w.+~-]*)", "Java"),
        (r"(?i)\b\.NET[/ ]([0-9][\w.+~-]*)", ".NET"),
    )
    for pattern, name in runtime_patterns:
        match = re.search(pattern, disclosed_runtime)
        if match:
            add("Language/runtime", name, match.group(1), "Version disclosed in response headers")
    for language, server_name in inferred_languages:
        if not any(item.category == "Language/runtime" and item.name == language for item in findings):
            add(
                "Language/runtime",
                language,
                None,
                f"{server_name} indicates this language family; runtime version not disclosed",
            )

    generator = headers.get("x-generator", "")
    meta = re.search(
        r"(?is)<meta\b[^>]*\bname\s*=\s*['\"]generator['\"][^>]*\bcontent\s*=\s*['\"]([^'\"]+)",
        page,
    ) or re.search(
        r"(?is)<meta\b[^>]*\bcontent\s*=\s*['\"]([^'\"]+)['\"][^>]*\bname\s*=\s*['\"]generator['\"]",
        page,
    )
    if meta:
        generator = generator or meta.group(1).strip()
        evidence = f"HTML meta generator: {meta.group(1).strip()}"
    else:
        evidence = f"X-Generator: {generator}" if generator else ""

    cms_patterns = (
        (r"(?i)\bWordPress\b(?:\s|[/v])?([0-9][\w.-]*)?", "WordPress"),
        (r"(?i)\bDrupal\b(?:\s|[/v])?([0-9][\w.-]*)?", "Drupal"),
        (r"(?i)\bJoomla!?\b(?:\s|[/v])?([0-9][\w.-]*)?", "Joomla"),
    )
    for pattern, name in cms_patterns:
        match = re.search(pattern, generator)
        if match:
            add("CMS", name, match.group(1), evidence)

    lower_page = page.lower()
    for marker, name, evidence_text in (
        ("/wp-content/", "WordPress", "HTML contains /wp-content/"),
        ("/wp-includes/", "WordPress", "HTML contains /wp-includes/"),
        ("drupal.settings", "Drupal", "HTML contains Drupal.settings"),
        ("/sites/default/files/", "Drupal", "HTML contains /sites/default/files/"),
        ("joomla!", "Joomla", "HTML contains Joomla marker"),
        ("__next_data__", "Next.js", "HTML contains __NEXT_DATA__"),
        ("data-reactroot", "React", "HTML contains data-reactroot"),
        ("data-v-app", "Vue.js", "HTML contains data-v-app"),
    ):
        if marker in lower_page:
            category = "Framework" if name in ("Next.js", "React", "Vue.js") else "CMS"
            add(category, name, None, evidence_text)
    angular = re.search(r"(?i)\bng-version\s*=\s*['\"]([^'\"]+)", page)
    if angular:
        add("Framework", "Angular", angular.group(1), 'HTML ng-version attribute')

    # Many sites publish library versions in static asset paths or query strings.
    asset_signatures = (
        ("jQuery", r"jquery(?:[-/@]|/)(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
        ("Bootstrap", r"bootstrap(?:[-/@]|/)(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
        ("React", r"(?:react-dom|react)(?:[-/@]|/)(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
        ("Vue.js", r"vue(?:[-/@]|/)(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
        ("Angular", r"@angular/(?:core|common)@([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
        ("Lodash", r"lodash(?:[-/@]|/)(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
        ("Alpine.js", r"alpinejs(?:[-/@]|/)(?:v)?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
    )
    for name, pattern in asset_signatures:
        for match in re.finditer(pattern, page, re.IGNORECASE):
            evidence = page[max(0, match.start() - 40):min(len(page), match.end() + 60)]
            evidence = " ".join(evidence.split())
            add("Frontend library", name, match.group(1), f"Versioned asset reference: {evidence}")

    # Older CMS themes commonly expose dependency versions as ?ver= in asset URLs.
    for library, name in (("jquery", "jQuery"), ("bootstrap", "Bootstrap")):
        pattern = rf"(?i)({library}[^\s\"'<>]{{0,120}}?[?&](?:ver|version)=)([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
        for match in re.finditer(pattern, page):
            add(
                "Frontend library",
                name,
                match.group(2),
                f"Version query on {name} asset: {match.group(1)}{match.group(2)}",
            )

    # Report likely implementation languages separately from exact disclosures.
    for item in list(findings):
        if item.category == "CMS" and item.name in ("WordPress", "Drupal", "Joomla"):
            add(
                "Language/runtime",
                "PHP",
                None,
                f"Inferred from the {item.name} CMS signature; PHP version not disclosed",
            )
        if (item.category == "Framework" and item.name in ("Next.js", "React", "Vue.js", "Angular")) or (
            item.category == "Frontend library" and item.name in ("jQuery", "React", "Vue.js", "Angular", "Alpine.js")
        ):
            add(
                "Language/runtime",
                "JavaScript (frontend)",
                None,
                f"Inferred from the {item.name} frontend signature; JavaScript engine version not disclosed",
            )
    return findings


def inspect_web(domain: str, scheme: str, port: int) -> tuple[int | None, dict[str, str], str, str | None]:
    request = urllib.request.Request(
        f"{scheme}://{domain}:{port}/", headers={"User-Agent": USER_AGENT}
    )
    opener = urllib.request.build_opener(SameHostRedirectHandler(domain, scheme, port))
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            headers = {
                name.lower(): value.strip()
                for name in SAFE_HEADERS
                if (value := response.headers.get(name)) is not None
            }
            raw_body = response.read(MAX_PAGE_BYTES)
            charset = response.headers.get_content_charset() or "utf-8"
            try:
                body = raw_body.decode(charset, errors="replace")
            except LookupError:
                body = raw_body.decode("utf-8", errors="replace")
            return response.status, headers, body, None
    except urllib.error.HTTPError as exc:
        headers = {
            name.lower(): value.strip()
            for name in SAFE_HEADERS
            if (value := exc.headers.get(name)) is not None
        } if exc.headers else {}
        try:
            body = exc.read(MAX_PAGE_BYTES).decode("utf-8", errors="replace")
        except OSError:
            body = ""
        # HTTP 3xx/4xx responses are useful recon results, not transport failures.
        # Keep their status and selected headers, including Location on redirects.
        return exc.code, headers, body, None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return None, {}, "", str(exc)


def observe_web(
    domain: str,
    scheme: str,
    port: int,
    path_words: list[str] | None = None,
    deep_recon: bool = False,
    extensions: list[str] | None = None,
) -> WebObservation:
    status, headers, page, error = inspect_web(domain, scheme, port)
    links, forms = extract_site_map(page, domain)
    client_hints = extract_client_hints(page, domain, scheme, port)
    path_findings: list[dict[str, object]] = []
    path_checked = 0
    path_note = None
    soft404_filtered = 0
    if path_words is not None:
        path_findings, path_checked, path_note, soft404_filtered = discover_paths(
            domain, path_words, scheme, port, extensions
        )
    deep_data = deep_page_recon(domain, scheme, port, client_hints) if deep_recon else {}
    technologies = detect_technologies(headers, page)
    if deep_data:
        for item in deep_data.get("version_findings", []):
            if isinstance(item, dict):
                technologies.append(Technology(
                    "Frontend library",
                    str(item.get("name", "Unknown")),
                    str(item.get("version", "")) or None,
                    str(item.get("evidence", "Version detected in fetched asset")),
                ))
    return WebObservation(
        scheme=scheme,
        port=port,
        status=status,
        headers=headers,
        technologies=technologies,
        site_links=links,
        forms=forms,
        security_findings=check_security_headers(headers, secure_transport=(scheme == "https")),
        error=error,
        path_discovery_checked=path_checked,
        path_findings=path_findings,
        path_discovery_note=path_note,
        path_soft404_filtered=soft404_filtered,
        client_hints=client_hints,
        deep_recon_requested=deep_recon,
        deep_recon=deep_data,
    )


def collect(
    domain: str,
    ports: list[int],
    path_words: list[str] | None = None,
    http_port: int = 80,
    https_port: int = 443,
    deep_recon: bool = False,
    extensions: list[str] | None = None,
) -> Result:
    try:
        addresses = resolve(domain)
    except (socket.gaierror, OSError) as exc:
        return Result(
            domain, [], None, {}, [], bool(ports), None, [], f"DNS lookup failed: {exc}",
            path_discovery_requested=path_words is not None,
            path_discovery_note="DNS lookup failed; path discovery was skipped." if path_words is not None else None,
            http_observation=WebObservation(
                scheme="http", port=http_port, status=None, headers={}, technologies=[],
                site_links=[], forms=[], security_findings=[],
                error="DNS lookup failed; HTTP request was skipped.",
            ),
            https_observation=WebObservation(
                scheme="https", port=https_port, status=None, headers={}, technologies=[],
                site_links=[], forms=[], security_findings=[],
                error="DNS lookup failed; HTTPS request was skipped.",
            ),
            https_port=https_port,
        )
    https_observation = observe_web(domain, "https", https_port, path_words, deep_recon, extensions)
    http_observation = observe_web(domain, "http", http_port, path_words, deep_recon, extensions)
    dns_records, dns_errors = collect_dns_records(domain)
    tls_address = next((address for address in addresses if ":" not in address), addresses[0])
    tls_info = inspect_tls(domain, tls_address, https_port)
    scanned_address, open_ports = scan_tcp_ports(addresses, ports)
    return Result(
        domain,
        addresses,
        https_observation.status,
        https_observation.headers,
        https_observation.technologies,
        bool(ports),
        scanned_address,
        open_ports,
        https_observation.error,
        dns_records=dns_records,
        dns_errors=dns_errors,
        tls_info=tls_info,
        security_findings=https_observation.security_findings,
        port_services=[classify_port(port) for port in open_ports],
        site_links=https_observation.site_links,
        forms=https_observation.forms,
        path_discovery_requested=path_words is not None,
        path_discovery_checked=https_observation.path_discovery_checked,
        path_findings=https_observation.path_findings,
        path_discovery_note=https_observation.path_discovery_note,
        path_soft404_filtered=https_observation.path_soft404_filtered,
        http_observation=http_observation,
        https_port=https_port,
        client_hints=https_observation.client_hints,
        deep_recon_requested=deep_recon,
        deep_recon=https_observation.deep_recon,
        https_observation=https_observation,
    )


def markdown_report(engagement: str, results: list[Result]) -> str:
    def cell(value: str) -> str:
        return value.replace("|", "\\|").replace("\n", " ").replace("\r", " ")

    def append_deep(lines: list[str], data: dict[str, object], scheme: str) -> None:
        lines.extend(["", f"#### Deep CTF recon · {scheme.upper()}", ""])
        lines.append(f"- Same-host requests made: {data.get('requests_made', 0)}")
        lines.append(f"- robots.txt status: {data.get('robots_status') or 'unavailable'}")
        for label, key in (("Robots rules", "robots_paths"), ("Sitemap paths", "sitemap_paths"), ("API routes in bundles", "api_routes")):
            values = data.get(key, [])
            if isinstance(values, list) and values:
                lines.append(f"**{label}:**")
                lines.extend(f"- `{cell(str(value))}`" for value in values)
        scripts = data.get("scripts", [])
        if isinstance(scripts, list) and scripts:
            lines.extend(["", "**JavaScript assets inspected:**"])
            for item in scripts:
                if isinstance(item, dict):
                    lines.append(f"- `{cell(str(item.get('path', '')) )}` · status {item.get('status') or 'unavailable'} · {item.get('bytes_read', 0)} bytes read")
        maps = data.get("source_maps", [])
        if isinstance(maps, list) and maps:
            lines.extend(["", "**Source maps:**"])
            for item in maps:
                if isinstance(item, dict):
                    sources = item.get("source_names", [])
                    lines.append(f"- `{cell(str(item.get('path', '')) )}` · {', '.join(cell(str(source)) for source in sources) if sources else 'no source names read'}")
        if data.get("note"):
            lines.append(f"- Note: {cell(str(data['note']))}")

    generated = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    technology_count = sum(
        len(result.technologies) + (len(result.http_observation.technologies) if result.http_observation else 0)
        for result in results
    )
    open_port_count = sum(len(result.open_ports) for result in results)
    security_count = sum(
        len(result.security_findings) + (len(result.http_observation.security_findings) if result.http_observation else 0)
        for result in results
    )
    path_count = sum(
        len(result.path_findings) + (len(result.http_observation.path_findings) if result.http_observation else 0)
        for result in results
    )
    lines = [
        f"# ◈ ReconKit | {cell(engagement)}",
        "",
        f"> **Web surface assessment** · Generated {generated} · {len(results)} scoped target(s)",
        "",
        "ReconKit checks only targets listed in the authorized scope. Technology and service labels are evidence-based hints; versions or services may be hidden or undisclosed.",
        "",
        "## Engagement overview",
        "",
        "| Targets | Technology findings | Open TCP ports | Header findings | Paths found |",
        "| ---: | ---: | ---: | ---: | ---: |",
        f"| {len(results)} | {technology_count} | {open_port_count} | {security_count} | {path_count} |",
        "",
        "## Target overview",
        "",
        "| Target | HTTP | HTTPS | DNS addresses | Technologies | Open ports | Paths found |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for result in results:
        https = f"✅ {result.http_status}" if result.http_status and result.http_status < 400 else f"⚠️ {result.http_status or 'unavailable'}"
        http_status = result.http_observation.status if result.http_observation else None
        http = f"✅ {http_status}" if http_status and http_status < 400 else f"⚠️ {http_status or 'unavailable'}"
        techs = len(result.technologies) + (len(result.http_observation.technologies) if result.http_observation else 0)
        paths_found = len(result.path_findings) + (len(result.http_observation.path_findings) if result.http_observation else 0)
        lines.append(
            f"| `{cell(result.domain)}` | {http} | {https} | {len(result.addresses)} | {techs} | {len(result.open_ports) if result.port_scan_requested else 'not scanned'} | {paths_found if result.path_discovery_requested else 'not scanned'} |"
        )
    lines.extend([
        "",
        f"> HTTP and HTTPS checks inspect up to {MAX_PAGE_BYTES:,} bytes per landing page. The page map lists same-host routes; it does not request them or submit forms.",
        "",
        "## Detailed findings",
        "",
    ])
    for result in results:
        lines.extend([f"### {cell(result.domain)}", ""])
        lines.append(f"- DNS addresses: {', '.join(result.addresses) if result.addresses else 'none'}")
        lines.append(f"- HTTPS status (port {result.https_port}): {result.http_status if result.http_status is not None else 'unavailable'}")
        if result.port_scan_requested:
            lines.append(f"- TCP ports checked on {result.port_scan_address or 'no resolved address'}: {', '.join(map(str, result.open_ports)) if result.open_ports else 'none open'}")
            if result.port_services:
                lines.extend(["", "| Open port | Likely service | Basis |", "| --- | --- | --- |"])
                for item in result.port_services:
                    lines.append(f"| {item['port']} | {cell(str(item['likely_service']))} | {cell(str(item['basis']))} |")
        else:
            lines.append("- TCP port scan: not requested")
        if result.error:
            lines.append(f"- Note: {result.error.replace(chr(10), ' ')}")
        if result.http_observation:
            observation = result.http_observation
            lines.extend(["", f"#### HTTP (port {observation.port})", ""])
            lines.append(f"- Status: {observation.status if observation.status is not None else 'unavailable'}")
            if observation.error:
                lines.append(f"- Note: {cell(observation.error)}")
            if observation.technologies:
                lines.extend(["", "| Category | Technology | Version | Evidence |", "| --- | --- | --- | --- |"])
                for item in observation.technologies:
                    lines.append(f"| {cell(item.category)} | {cell(item.name)} | {cell(item.version or 'not disclosed')} | {cell(item.evidence)} |")
            else:
                lines.append("No recognizable technology signatures in the HTTP response.")
            if observation.headers:
                lines.extend(["", "HTTP response headers:", "", "| Header | Value |", "| --- | --- |"])
                for name, value in sorted(observation.headers.items()):
                    lines.append(f"| `{cell(name)}` | {cell(value)} |")
            if observation.security_findings:
                lines.extend(["", "HTTP security header review:"])
                for finding in observation.security_findings:
                    lines.append(f"- **{finding['severity']}: {cell(finding['title'])}** — {cell(finding['detail'])}")
            if observation.path_discovery_checked:
                lines.extend(["", f"HTTP path discovery sent {observation.path_discovery_checked} request(s); {len(observation.path_findings)} likely paths found and {observation.path_soft404_filtered} soft-404 result(s) filtered."])
                for item in observation.path_findings:
                    lines.append(f"- `{cell(str(item['path']))}` · HTTP {item['status']} · {cell(str(item['content_type']) or 'unknown')}")
            if observation.site_links:
                lines.extend(["", "HTTP page-map links:"])
                for item in observation.site_links:
                    lines.append(f"- `{cell(str(item['path']))}`")
            if observation.forms:
                lines.extend(["", "HTTP forms (not submitted; field names only):"])
                for item in observation.forms:
                    fields = item.get("fields", [])
                    lines.append(f"- `{cell(str(item['method']))}` `{cell(str(item['action']))}` · fields: {cell(', '.join(fields)) if fields else 'none'}")
            if any(observation.client_hints.values()):
                lines.extend(["", "HTTP client-side hints:"])
                for key, label in (("scripts", "Scripts"), ("source_maps", "Source maps"),
                                   ("api_routes", "API routes"), ("html_comments", "HTML comments")):
                    values = observation.client_hints.get(key, [])
                    if values:
                        lines.append(f"**{label}:**")
                        lines.extend(f"- `{cell(value)}`" for value in values)
            if observation.deep_recon_requested:
                append_deep(lines, observation.deep_recon, "http")
        lines.extend(["", f"#### HTTPS (port {result.https_port})", ""])
        lines.extend(["", "#### Detected technologies", ""])
        if result.technologies:
            lines.extend(["| Category | Technology | Version | Evidence |", "| --- | --- | --- | --- |"])
            for item in result.technologies:
                version = item.version or "not disclosed"
                lines.append(
                    f"| {cell(item.category)} | {cell(item.name)} | {cell(version)} | {cell(item.evidence)} |"
                )
        else:
            lines.append("No recognizable technology signatures were found in the response.")
        if result.headers:
            lines.extend(["", "| Header | Value |", "| --- | --- |"])
            for name, value in sorted(result.headers.items()):
                lines.append(f"| `{cell(name)}` | {cell(value)} |")
        if result.dns_records or result.dns_errors:
            lines.extend(["", "#### DNS records", ""])
            for record_type, values in result.dns_records.items():
                lines.append(f"- **{record_type}:** {', '.join(cell(value) for value in values) if values else 'no records'}")
            for record_type, error in result.dns_errors.items():
                lines.append(f"- **{record_type}:** lookup issue: {cell(error)}")
        if result.tls_info:
            lines.extend(["", f"#### TLS certificate · port {result.https_port}", ""])
            if result.tls_info.get("error"):
                lines.append(f"- Inspection error: {cell(str(result.tls_info['error']))}")
            else:
                for label, key in (("TLS version", "tls_version"), ("Cipher", "cipher"),
                                   ("Issuer", "issuer"), ("Subject", "subject"),
                                   ("Valid from", "not_before"), ("Expires", "not_after"),
                                   ("Days remaining", "days_remaining"), ("Certificate hostnames", "hostnames")):
                    value = result.tls_info.get(key)
                    lines.append(f"- **{label}:** {cell(', '.join(value) if isinstance(value, list) else str(value)) if value is not None else 'unavailable'}")
        lines.extend(["", "#### Security header review", ""])
        if result.security_findings:
            for finding in result.security_findings:
                lines.append(f"- **{finding['severity']}: {cell(finding['title'])}** — {cell(finding['detail'])}")
        else:
            lines.append("No missing-header findings from the configured checks.")
        lines.extend(["", "#### Same-host page map", ""])
        if result.site_links:
            lines.append("**Links** (paths and query parameter names only):")
            for item in result.site_links:
                params = item.get("query_parameters", [])
                suffix = f" · parameters: {', '.join(params)}" if params else ""
                lines.append(f"- `{cell(str(item['path']))}`{cell(suffix)}")
        else:
            lines.append("No same-host links found in the inspected page.")
        if result.forms:
            lines.extend(["", "**Forms** (not submitted; values are not collected):"])
            for item in result.forms:
                fields = item.get("fields", [])
                detail = f" · fields: {', '.join(fields)}" if fields else ""
                lines.append(f"- `{cell(str(item['method']))}` `{cell(str(item['action']))}`{cell(detail)}")
        if any(result.client_hints.values()):
            lines.extend(["", "#### Client-side CTF hints", ""])
            for label, key in (("Scripts", "scripts"), ("Source maps", "source_maps"),
                               ("API routes", "api_routes"), ("HTML comments", "html_comments")):
                values = result.client_hints.get(key, [])
                if values:
                    lines.append(f"**{label}:**")
                    lines.extend(f"- `{cell(value)}`" for value in values)
        if result.deep_recon_requested:
            append_deep(lines, result.deep_recon, "https")
        lines.extend(["", "#### Wordlist path discovery", ""])
        if result.path_discovery_requested:
            lines.append(f"Sent {result.path_discovery_checked} request(s); {len(result.path_findings)} likely paths found and {result.path_soft404_filtered} soft-404 result(s) filtered.")
            if result.path_discovery_note:
                lines.append(f"- Note: {cell(result.path_discovery_note)}")
            if result.path_findings:
                lines.extend(["", "| Path | Status | Content type | Content length | Redirect target |", "| --- | ---: | --- | ---: | --- |"])
                for item in result.path_findings:
                    lines.append(
                        f"| `{cell(str(item['path']))}` | {item['status']} | {cell(str(item['content_type']) or 'unknown')} | {cell(str(item['content_length']) or 'unknown')} | {cell(str(item['redirected_to']) or '—')} |"
                    )
        else:
            lines.append("Not requested.")
        lines.append("")
    return "\n".join(lines)


def html_report(engagement: str, results: list[Result]) -> str:
    esc = lambda value: html_escape(str(value), quote=True)

    def render_client_hints(hints: dict[str, list[str]]) -> str:
        labels = (("scripts", "Script assets"), ("source_maps", "Source maps"),
                  ("api_routes", "API routes"), ("html_comments", "HTML comments"))
        sections = []
        for key, label in labels:
            values = hints.get(key, [])
            if values:
                items = "".join(f"<li>{esc(value)}</li>" for value in values)
                sections.append(f"<details><summary>{esc(label)} · {len(values)}</summary><ul>{items}</ul></details>")
        return "".join(sections) or '<p class="empty">No client-side hints found in the page source.</p>'

    def render_deep(data: dict[str, object], enabled: bool) -> str:
        if not enabled:
            return '<p class="empty">Not requested.</p>'
        parts = [f'<p class="muted">{data.get("requests_made", 0)} bounded same-host request(s) · robots.txt HTTP {esc(data.get("robots_status") or "unavailable")}</p>']
        for label, key in (("robots.txt paths", "robots_paths"), ("sitemap paths", "sitemap_paths"),
                           ("API routes", "api_routes")):
            values = data.get(key, [])
            if isinstance(values, list) and values:
                items = "".join("<li><code>" + esc(value) + "</code></li>" for value in values)
                parts.append("<h4>" + esc(label) + "</h4><ul>" + items + "</ul>")
        scripts = data.get("scripts", [])
        if isinstance(scripts, list) and scripts:
            parts.append("<h4>JavaScript assets inspected</h4><ul>" + "".join(
                f"<li><code>{esc(item.get('path', ''))}</code> · HTTP {esc(item.get('status') or 'unavailable')} · {item.get('bytes_read', 0)} bytes</li>"
                for item in scripts if isinstance(item, dict)
            ) + "</ul>")
        maps = data.get("source_maps", [])
        if isinstance(maps, list) and maps:
            parts.append("<h4>Source maps</h4><ul>" + "".join(
                f"<li><code>{esc(item.get('path', ''))}</code> · {esc(', '.join(item.get('source_names', [])) or 'no source names')}</li>"
                for item in maps if isinstance(item, dict)
            ) + "</ul>")
        if data.get("note"):
            parts.append(f'<p class="warn-text">{esc(data["note"])}</p>')
        return "".join(parts)

    generated = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    technology_count = sum(
        len(result.technologies) + (len(result.http_observation.technologies) if result.http_observation else 0)
        for result in results
    )
    open_port_count = sum(len(result.open_ports) for result in results)
    security_count = sum(
        len(result.security_findings) + (len(result.http_observation.security_findings) if result.http_observation else 0)
        for result in results
    )
    path_count = sum(
        len(result.path_findings) + (len(result.http_observation.path_findings) if result.http_observation else 0)
        for result in results
    )
    cards: list[str] = []
    for result in results:
        status = str(result.http_status) if result.http_status is not None else "Unavailable"
        status_class = "good" if result.http_status and result.http_status < 400 else "warn"
        http_status = result.http_observation.status if result.http_observation else None
        http_badge_class = "good" if http_status and http_status < 400 else "warn"
        technology_total = len(result.technologies) + (len(result.http_observation.technologies) if result.http_observation else 0)
        security_total = len(result.security_findings) + (len(result.http_observation.security_findings) if result.http_observation else 0)
        paths_total = len(result.path_findings) + (len(result.http_observation.path_findings) if result.http_observation else 0)
        technologies = "".join(
            f"<tr><td>{esc(item.category)}</td><td>{esc(item.name)}</td><td>{esc(item.version or 'Not disclosed')}</td><td>{esc(item.evidence)}</td></tr>"
            for item in result.technologies
        ) or '<tr><td colspan="4" class="empty">No technology signatures detected.</td></tr>'
        ports = "".join(
            f"<tr><td>{item['port']}/tcp</td><td>{esc(item['likely_service'])}</td><td>{esc(item['basis'])}</td></tr>"
            for item in result.port_services
        )
        if not ports:
            ports = f'<tr><td colspan="3" class="empty">{"No open ports found in the scoped list." if result.port_scan_requested else "Port scan not requested."}</td></tr>'
        dns_rows = "".join(
            f"<tr><td>{esc(kind)}</td><td>{esc(', '.join(values) if values else 'No records')}</td></tr>"
            for kind, values in result.dns_records.items()
        )
        dns_rows += "".join(
            f"<tr><td>{esc(kind)}</td><td class=\"warn-text\">Lookup issue: {esc(error)}</td></tr>"
            for kind, error in result.dns_errors.items()
        )
        if not dns_rows:
            dns_rows = '<tr><td colspan="2" class="empty">No DNS record data available.</td></tr>'
        tls_rows = ""
        if result.tls_info:
            if result.tls_info.get("error"):
                tls_rows = f'<p class="warn-text">TLS inspection: {esc(result.tls_info["error"])}</p>'
            else:
                tls_labels = (("Protocol", "tls_version"), ("Cipher", "cipher"), ("Issuer", "issuer"),
                              ("Subject", "subject"), ("Valid from", "not_before"), ("Expires", "not_after"),
                              ("Days remaining", "days_remaining"), ("Certificate hostnames", "hostnames"))
                tls_rows = "".join(
                    f"<div class=\"detail\"><span>{esc(label)}</span><strong>{esc(', '.join(value) if isinstance(value, list) else value if value is not None else 'Unavailable')}</strong></div>"
                    for label, key in tls_labels
                    for value in [result.tls_info.get(key)]
                )
        else:
            tls_rows = '<p class="empty">No TLS result available.</p>'
        findings = "".join(
            f"<li><span class=\"severity {esc(finding['severity'].lower())}\">{esc(finding['severity'])}</span><strong>{esc(finding['title'])}</strong><p>{esc(finding['detail'])}</p></li>"
            for finding in result.security_findings
        ) or '<li class="empty">No missing-header findings from the configured checks.</li>'
        link_items_list = []
        for item in result.site_links:
            params = item.get("query_parameters", [])
            params_text = f' <span class="muted">params: {esc(", ".join(params))}</span>' if params else ""
            link_items_list.append(f"<li><code>{esc(item['path'])}</code>{params_text}</li>")
        link_items = "".join(link_items_list) or '<li class="empty">No same-host links found.</li>'
        form_items_list = []
        for item in result.forms:
            fields = item.get("fields", [])
            fields_text = f' <span class="muted">fields: {esc(", ".join(fields))}</span>' if fields else ""
            form_items_list.append(
                f"<li><span class=\"method\">{esc(item['method'])}</span> <code>{esc(item['action'])}</code>{fields_text}</li>"
            )
        form_items = "".join(form_items_list) or '<li class="empty">No same-host forms found.</li>'
        header_rows = "".join(
            f"<tr><td><code>{esc(name)}</code></td><td>{esc(value)}</td></tr>"
            for name, value in sorted(result.headers.items())
        ) or '<tr><td colspan="2" class="empty">No response headers captured.</td></tr>'
        if result.path_discovery_requested:
            path_rows = "".join(
                f"<tr><td><code>{esc(item['path'])}</code></td><td>{item['status']}</td><td>{esc(item['content_type'] or 'unknown')}</td><td>{esc(item['content_length'] or 'unknown')}</td></tr>"
                for item in result.path_findings
            ) or '<tr><td colspan="4" class="empty">No likely paths found.</td></tr>'
            path_note = f'<p class="warn-text">{esc(result.path_discovery_note)}</p>' if result.path_discovery_note else ""
            path_section = f'<p class="muted">{result.path_discovery_checked} request(s) · {result.path_soft404_filtered} soft-404 result(s) filtered.</p>{path_note}<div class="table-wrap"><table><thead><tr><th>Path</th><th>Status</th><th>Type</th><th>Length</th></tr></thead><tbody>{path_rows}</tbody></table></div>'
        else:
            path_section = '<p class="empty">Not requested.</p>'
        note = f'<p class="warn-text">{esc(result.error)}</p>' if result.error else ""
        http_observation = result.http_observation
        if http_observation:
            http_technologies = "".join(
                f"<tr><td>{esc(item.category)}</td><td>{esc(item.name)}</td><td>{esc(item.version or 'Not disclosed')}</td><td>{esc(item.evidence)}</td></tr>"
                for item in http_observation.technologies
            ) or '<tr><td colspan="4" class="empty">No technology signatures detected over HTTP.</td></tr>'
            http_path_rows = "".join(
                f"<tr><td><code>{esc(item['path'])}</code></td><td>{item['status']}</td><td>{esc(item['content_type'] or 'unknown')}</td></tr>"
                for item in http_observation.path_findings
            ) or '<tr><td colspan="3" class="empty">No likely HTTP paths found.</td></tr>'
            http_findings = "".join(
                f"<li><span class=\"severity {esc(finding['severity'].lower())}\">{esc(finding['severity'])}</span><strong>{esc(finding['title'])}</strong><p>{esc(finding['detail'])}</p></li>"
                for finding in http_observation.security_findings
            ) or '<li class="empty">No HTTP header findings.</li>'
            http_headers = "".join(
                f"<tr><td><code>{esc(name)}</code></td><td>{esc(value)}</td></tr>"
                for name, value in sorted(http_observation.headers.items())
            ) or '<tr><td colspan="2" class="empty">No HTTP headers captured.</td></tr>'
            http_note = f'<p class="warn-text">{esc(http_observation.error)}</p>' if http_observation.error else ""
            http_section = f'<p><span class="badge {http_badge_class}">HTTP {esc(http_status if http_status is not None else "Unavailable")} · {http_observation.port}</span></p>{http_note}<div class="table-wrap"><table><thead><tr><th>Category</th><th>Technology</th><th>Version</th><th>Evidence</th></tr></thead><tbody>{http_technologies}</tbody></table></div><h3 class="subheading">Client-side CTF hints</h3>{render_client_hints(http_observation.client_hints)}<h3 class="subheading">Deep CTF recon</h3>{render_deep(http_observation.deep_recon, http_observation.deep_recon_requested)}<h3 class="subheading">Path discovery</h3><p class="muted">{http_observation.path_discovery_checked} requests · {len(http_observation.path_findings)} likely paths · {http_observation.path_soft404_filtered} soft-404 filtered</p><div class="table-wrap"><table><thead><tr><th>Path</th><th>Status</th><th>Type</th></tr></thead><tbody>{http_path_rows}</tbody></table></div><h3 class="subheading">Security headers</h3><ul class="finding-list">{http_findings}</ul><h3 class="subheading">Response headers</h3><div class="table-wrap"><table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>{http_headers}</tbody></table></div>'
        else:
            http_section = '<p class="empty">HTTP observation unavailable.</p>'
        cards.append(f"""
        <article class="target-card">
          <header class="target-heading"><div><p class="eyebrow">SCOPED TARGET</p><h2>{esc(result.domain)}</h2></div><div><span class="badge {http_badge_class}">HTTP {esc(http_status if http_status is not None else 'Unavailable')} · {http_observation.port if http_observation else 80}</span> <span class="badge {status_class}">HTTPS {esc(status)} · {result.https_port}</span></div></header>
          {note}
          <div class="metrics"><div><span>DNS addresses</span><strong>{len(result.addresses)}</strong></div><div><span>Technologies</span><strong>{technology_total}</strong></div><div><span>Open ports</span><strong>{len(result.open_ports) if result.port_scan_requested else '—'}</strong></div><div><span>Header findings</span><strong>{security_total}</strong></div><div><span>Paths found</span><strong>{paths_total if result.path_discovery_requested else '—'}</strong></div></div>
          <div class="section-grid">
            <section><h3>HTTP · port {http_observation.port if http_observation else 80}</h3>{http_section}</section>
            <section><h3>Client-side CTF hints · HTTPS</h3>{render_client_hints(result.client_hints)}</section>
            <section><h3>Deep CTF recon · HTTPS</h3>{render_deep(result.deep_recon, result.deep_recon_requested)}</section>
            <section><h3>Technology profile</h3><div class="table-wrap"><table><thead><tr><th>Category</th><th>Technology</th><th>Version</th><th>Evidence</th></tr></thead><tbody>{technologies}</tbody></table></div></section>
            <section><h3>Ports</h3><div class="table-wrap"><table><thead><tr><th>Port</th><th>Likely service</th><th>Basis</th></tr></thead><tbody>{ports}</tbody></table></div></section>
            <section><h3>TLS certificate</h3>{tls_rows}</section>
            <section><h3>DNS records</h3><div class="table-wrap"><table><thead><tr><th>Type</th><th>Values</th></tr></thead><tbody>{dns_rows}</tbody></table></div></section>
            <section><h3>Security headers</h3><ul class="finding-list">{findings}</ul></section>
            <section><h3>Same-host links</h3><ul class="route-list">{link_items}</ul></section>
            <section><h3>Forms · not submitted</h3><ul class="route-list">{form_items}</ul></section>
            <section><h3>Wordlist path discovery</h3>{path_section}</section>
            <section><h3>Response headers</h3><div class="table-wrap"><table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>{header_rows}</tbody></table></div></section>
          </div>
        </article>""")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>ReconKit · {esc(engagement)}</title><style>
:root{{--bg:#0b1020;--panel:#121a2e;--panel2:#17223a;--line:#293653;--text:#e8eefc;--muted:#9baaca;--cyan:#63d7e8;--violet:#a995ff;--green:#5de0ad;--yellow:#ffd166;--red:#ff7185}}
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(ellipse at top left,#19264a 0,#0b1020 48%);color:var(--text);font:15px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}
.wrap{{max-width:1280px;margin:auto;padding:44px 24px 72px}}.hero{{padding:32px;border:1px solid var(--line);border-radius:22px;background:linear-gradient(135deg,rgba(99,215,232,.1),rgba(169,149,255,.1) 55%,rgba(18,26,46,.9));box-shadow:0 24px 80px #03071480}}
.brand{{color:var(--cyan);font-size:12px;font-weight:800;letter-spacing:.16em}}h1{{margin:8px 0 4px;font-size:clamp(28px,5vw,42px);letter-spacing:-.04em}}.subtitle,.muted,.eyebrow,.empty{{color:var(--muted)}}.subtitle{{margin:0}}.overview{{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:14px;margin:22px 0 36px}}.stat{{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px}}.stat span,.metrics span{{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}}.stat strong{{font-size:28px;display:block;margin-top:4px}}
.brand{{color:var(--cyan);font-size:12px;font-weight:800;letter-spacing:.16em}}h1{{margin:8px 0 4px;font-size:clamp(28px,5vw,42px);letter-spacing:-.04em}}.subtitle,.muted,.eyebrow,.empty{{color:var(--muted)}}.subtitle{{margin:0}}.overview{{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:14px;margin:22px 0 36px}}.stat{{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px}}.stat span,.metrics span{{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}}.stat strong{{font-size:28px;display:block;margin-top:4px}}details{{margin:7px 0;padding:9px 11px;border:1px solid #27334c;border-radius:9px}}summary{{cursor:pointer;color:var(--violet);font-weight:650}}details ul{{margin-top:8px}}
.target-card{{margin:22px 0;padding:24px;border:1px solid var(--line);border-radius:20px;background:rgba(18,26,46,.92);box-shadow:0 16px 48px #03071455}}.target-heading{{display:flex;align-items:center;justify-content:space-between;gap:16px}}.eyebrow{{font-size:10px;font-weight:800;letter-spacing:.15em;margin:0}}h2{{font-size:25px;letter-spacing:-.025em;margin:2px 0 0;overflow-wrap:anywhere}}.badge,.method,.severity{{display:inline-flex;border-radius:999px;padding:5px 10px;font-size:12px;font-weight:750;white-space:nowrap}}.badge.good{{color:var(--green);background:#12352f}}.badge.warn{{color:var(--yellow);background:#3a301b}}.metrics{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:20px 0}}.metrics>div{{padding:13px 15px;background:var(--panel2);border-radius:12px}}.metrics strong{{display:block;font-size:20px;margin-top:3px}}.section-grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}}.section-grid section{{min-width:0;border:1px solid var(--line);border-radius:14px;padding:16px;background:#0f172a}}h3{{font-size:14px;margin:0 0 12px;color:var(--cyan);letter-spacing:.02em}}.table-wrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:13px}}th{{color:var(--muted);text-align:left;font-size:10px;text-transform:uppercase;letter-spacing:.08em}}th,td{{padding:8px 9px;border-bottom:1px solid #27334c;vertical-align:top}}td{{overflow-wrap:anywhere}}tr:last-child td{{border-bottom:0}}code{{color:#bbaeff;background:#1b2340;padding:2px 6px;border-radius:6px;overflow-wrap:anywhere}}.detail{{display:flex;justify-content:space-between;gap:18px;padding:7px 0;border-bottom:1px solid #27334c;font-size:13px}}.detail span{{color:var(--muted)}}.detail strong{{text-align:right;overflow-wrap:anywhere}}ul{{padding-left:18px;margin:0}}li{{margin:7px 0}}.finding-list{{list-style:none;padding:0}}.finding-list li{{padding:10px;border:1px solid #27334c;border-radius:10px}}.finding-list p{{color:var(--muted);font-size:12px;margin:5px 0 0}}.severity{{font-size:10px;margin-right:7px;padding:3px 7px}}.severity.medium{{color:var(--yellow);background:#3a301b}}.severity.low{{color:var(--cyan);background:#12313b}}.severity.info{{color:var(--muted);background:#242d42}}.method{{padding:2px 7px;background:#252040;color:var(--violet);font-size:10px}}.warn-text{{color:var(--yellow)}}.footer{{color:var(--muted);font-size:12px;text-align:center;margin-top:30px}}
@media(max-width:760px){{.overview,.metrics{{grid-template-columns:repeat(2,minmax(0,1fr))}}.section-grid{{grid-template-columns:1fr}}.wrap{{padding:20px 14px 48px}}.hero{{padding:24px}}.target-card{{padding:17px}}}}
</style></head><body><main class="wrap">
<section class="hero"><div class="brand">◈ RECONKIT / WEB SURFACE REPORT</div><h1>{esc(engagement)}</h1><p class="subtitle">Generated {esc(generated)} · {len(results)} authorized target(s)</p></section>
<section class="overview"><div class="stat"><span>Targets</span><strong>{len(results)}</strong></div><div class="stat"><span>Technology findings</span><strong>{technology_count}</strong></div><div class="stat"><span>Open TCP ports</span><strong>{open_port_count}</strong></div><div class="stat"><span>Header findings</span><strong>{security_count}</strong></div><div class="stat"><span>Paths found</span><strong>{path_count}</strong></div></section>
{''.join(cards)}
<p class="footer">Only explicitly scoped hosts were queried. Technology versions are shown when disclosed; port service names are estimates based on port numbers.</p>
</main></body></html>"""


def write_json_report(engagement: str, results: list[Result], path: Path) -> None:
    result_payloads = []
    protocol_only_fields = {
        "http_status", "headers", "technologies", "security_findings", "site_links", "forms",
        "path_discovery_requested", "path_discovery_checked", "path_findings", "path_discovery_note",
        "path_soft404_filtered", "http_observation", "https_observation", "client_hints",
        "deep_recon_requested", "deep_recon", "error", "tls_info", "https_port",
    }
    for result in results:
        payload = asdict(result)
        for field_name in protocol_only_fields:
            payload.pop(field_name, None)
        https_payload = asdict(result.https_observation) if result.https_observation else None
        if https_payload is not None:
            https_payload["tls_info"] = result.tls_info
        payload["protocols"] = {
            "http": asdict(result.http_observation) if result.http_observation else None,
            "https": https_payload,
        }
        result_payloads.append(payload)
    report = {
        "engagement": engagement,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "results": result_payloads,
    }
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


class ConsoleView:
    """Small, dependency-free terminal dashboard."""

    COLORS = {
        "cyan": "\033[38;5;81m",
        "violet": "\033[38;5;141m",
        "green": "\033[38;5;114m",
        "yellow": "\033[38;5;221m",
        "red": "\033[38;5;203m",
        "muted": "\033[38;5;245m",
        "bold": "\033[1m",
        "reset": "\033[0m",
    }

    def __init__(self, no_color: bool = False):
        self.color_enabled = sys.stdout.isatty() and not no_color and "NO_COLOR" not in os.environ

    def style(self, value: str, *styles: str) -> str:
        if not self.color_enabled:
            return value
        return "".join(self.COLORS[item] for item in styles) + value + self.COLORS["reset"]

    def banner(self, engagement: str, count: int) -> None:
        print()
        print(self.style("  ◈ RECONKIT", "bold", "cyan") + self.style("  /  WEB STACK INVENTORY", "muted"))
        print(self.style("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "violet"))
        print(f"  {self.style('ENGAGEMENT', 'muted')}  {engagement}")
        print(f"  {self.style('SCOPE', 'muted')}       {count} approved domain{'s' if count != 1 else ''}")
        print()

    def result(self, index: int, total: int, result: Result) -> None:
        status = str(result.http_status) if result.http_status is not None else "unavailable"
        status_color = "green" if result.http_status and result.http_status < 400 else "yellow"
        findings = result.technologies
        marker = self.style("●", status_color)
        print(f"  {self.style(f'[{index:02}/{total:02}]', 'muted')} {marker} {self.style(result.domain, 'bold')}")
        http_status = result.http_observation.status if result.http_observation else None
        http_text = str(http_status) if http_status is not None else "unavailable"
        http_port = result.http_observation.port if result.http_observation else 80
        print(f"       HTTP:{http_port} {http_text}   ·   HTTPS:{result.https_port} {self.style(status, status_color)}   ·   DNS {len(result.addresses)} address(es)")
        if result.http_observation:
            if result.http_observation.error:
                print(f"       {self.style('!', 'yellow')} HTTP connection: {result.http_observation.error}")
            location = result.http_observation.headers.get("location")
            if location:
                print(f"       {self.style('↳ HTTP redirect', 'cyan')} {location}")
            for item in result.http_observation.technologies:
                version = item.version or "version not disclosed"
                print(f"       {self.style('↳ HTTP', 'cyan')} {self.style(item.category, 'muted')}: {item.name} · {version}")
        if findings:
            for item in findings:
                version = item.version or "version not disclosed"
                print(f"       {self.style('↳', 'violet')} {self.style(item.category, 'muted')}: {item.name} · {version}")
        else:
            print(f"       {self.style('↳', 'muted')} No technology signatures disclosed")
        if result.error:
            print(f"       {self.style('!', 'yellow')} {result.error.replace(chr(10), ' ')}")
        if result.port_scan_requested:
            address = result.port_scan_address or "no resolved address"
            opened = ", ".join(str(port) for port in result.open_ports) if result.open_ports else "none open"
            print(f"       {self.style('↳', 'violet')} TCP ports on {address}: {opened}")
            for item in result.port_services:
                print(f"          {item['port']}/tcp · {item['likely_service']}")
        if result.tls_info:
            tls_version = result.tls_info.get("tls_version") or result.tls_info.get("error", "unavailable")
            expires = result.tls_info.get("not_after")
            print(f"       {self.style('↳', 'violet')} TLS:{result.https_port} {tls_version}" + (f" · expires {expires}" if expires else ""))
        if result.dns_records:
            record_summary = ", ".join(
                f"{kind} {len(values)}" for kind, values in result.dns_records.items() if values
            )
            if record_summary:
                print(f"       {self.style('↳', 'violet')} DNS records: {record_summary}")
        if result.security_findings:
            print(f"       {self.style('↳', 'yellow')} Security header findings: {len(result.security_findings)}")
        if result.site_links or result.forms:
            print(f"       {self.style('↳', 'violet')} Page map: {len(result.site_links)} links · {len(result.forms)} forms")
        hint_count = sum(len(values) for values in result.client_hints.values())
        if hint_count:
            print(f"       {self.style('↳', 'violet')} Client-side hints: {hint_count} (scripts, maps, API routes, comments)")
        if result.deep_recon_requested:
            requests = result.deep_recon.get("requests_made", 0)
            sitemap_paths = len(result.deep_recon.get("sitemap_paths", []))
            api_routes = len(result.deep_recon.get("api_routes", []))
            print(f"       {self.style('↳', 'cyan')} Deep HTTPS recon: {requests} bounded requests · {sitemap_paths} sitemap route(s) · {api_routes} API route(s)")
            if result.http_observation and result.http_observation.deep_recon_requested:
                http_data = result.http_observation.deep_recon
                print(f"       {self.style('↳', 'cyan')} Deep HTTP recon: {http_data.get('requests_made', 0)} bounded requests")
        if result.path_discovery_requested:
            print(f"       {self.style('↳', 'violet')} Path discovery: {len(result.path_findings)} likely path(s) · {result.path_soft404_filtered} soft-404 filtered")
            if result.http_observation:
                print(f"          HTTP: {len(result.http_observation.path_findings)} likely path(s) · {result.http_observation.path_soft404_filtered} soft-404 filtered")
            if result.path_discovery_note:
                print(f"       {self.style('!', 'yellow')} {result.path_discovery_note}")

    def complete(self, results: list[Result], report: Path) -> None:
        count = sum(
            len(result.technologies) + (len(result.http_observation.technologies) if result.http_observation else 0)
            for result in results
        )
        print()
        print(self.style("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", "violet"))
        print(f"  {self.style('COMPLETE', 'bold', 'green')}  {len(results)} domains · {count} technology finding(s)")
        print(f"  {self.style('REPORT', 'muted')}    {report}")
        print()


def main() -> int:
    parser = argparse.ArgumentParser(description="DNS and HTTPS header inventory for approved domains")
    parser.add_argument("--scope", required=True, type=Path, help="JSON scope file")
    parser.add_argument("--output", type=Path, default=Path("reconkit-report.html"))
    parser.add_argument("--json-output", type=Path, help="also write a JSON report to this path")
    parser.add_argument("--no-color", action="store_true", help="disable terminal colors")
    parser.add_argument("--scan-ports", action="store_true", help="check only TCP ports listed in the scope file")
    parser.add_argument("--discover-paths", action="store_true", help="check a bounded path wordlist on each scoped host")
    parser.add_argument("--deep-recon", action="store_true", help="inspect robots, sitemap, and bounded same-host JS assets")
    parser.add_argument("--wordlist", type=Path, help="optional newline-delimited relative paths (maximum 1000)")
    parser.add_argument("--extensions", help="comma-separated path suffixes, e.g. php,html,txt,bak")
    parser.add_argument("--http-port", type=int, default=80, help="HTTP web port (default: 80)")
    parser.add_argument("--https-port", type=int, default=443, help="HTTPS web port (default: 443)")
    args = parser.parse_args()
    try:
        engagement, domains, scoped_ports = load_scope(args.scope)
        if args.scan_ports and not scoped_ports:
            raise ValueError('add an explicit "ports" list to the scope file before using --scan-ports')
        if not 1 <= args.http_port <= 65535 or not 1 <= args.https_port <= 65535:
            raise ValueError("HTTP and HTTPS ports must be from 1 to 65535")
        if args.http_port != 80 and args.http_port not in scoped_ports:
            raise ValueError("custom --http-port must also appear in the scope file's ports list")
        if args.https_port != 443 and args.https_port not in scoped_ports:
            raise ValueError("custom --https-port must also appear in the scope file's ports list")
        if args.wordlist and not args.discover_paths:
            raise ValueError("use --wordlist together with --discover-paths")
        if args.extensions and not args.discover_paths:
            raise ValueError("use --extensions together with --discover-paths")
        path_words = load_path_wordlist(args.wordlist) if args.discover_paths else None
        extensions = parse_extensions(args.extensions) if args.extensions else []
        console = ConsoleView(no_color=args.no_color)
        console.banner(engagement, len(domains))
        results = []
        for index, domain in enumerate(domains, start=1):
            result = collect(
                domain,
                scoped_ports if args.scan_ports else [],
                path_words,
                http_port=args.http_port,
                https_port=args.https_port,
                deep_recon=args.deep_recon,
                extensions=extensions,
            )
            results.append(result)
            console.result(index, len(domains), result)
        report_content = (
            html_report(engagement, results)
            if args.output.suffix.lower() in (".html", ".htm")
            else markdown_report(engagement, results)
        )
        args.output.write_text(report_content, encoding="utf-8")
        if args.json_output:
            write_json_report(engagement, results, args.json_output)
    except (ValueError, OSError) as exc:
        print(f"ReconKit: {exc}", file=sys.stderr)
        return 2
    console.complete(results, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
