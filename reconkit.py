#!/usr/bin/env python3
"""ReconKit: small, scope-bound DNS and HTTPS header inventory."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse


from reconkit_core.config import (
    MAX_PAGE_BYTES, MAX_SCOPED_PORTS, TIMEOUT_SECONDS, USER_AGENT,
)
from reconkit_core.discovery import (
    deep_page_recon, discover_paths, extract_client_hints, extract_site_map,
    load_path_wordlist, parse_extensions,
)
from reconkit_core.fingerprint import detect_technologies
from reconkit_core.models import RequestBudget, Result, Technology, WebObservation
from reconkit_core.network import (
    build_pinned_opener, inspect_tls, resolve,
)
from reconkit_core.ports import classify_port, scan_tcp_ports
from reconkit_core.reporters import (
    html_report, markdown_report, write_json_report, write_report_file,
)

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
    "cache-control",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "location",
    "x-powered-by",
    "x-generator",
    "x-aspnet-version",
)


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


def load_scope(
    path: Path,
) -> tuple[str, list[str], list[int], dict[str, set[str]], dict[str, str]]:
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
    raw_allowlist = data.get("private_ip_allowlist", {})
    if not isinstance(raw_allowlist, dict):
        raise ValueError('scope "private_ip_allowlist" must map scoped domains to IP address lists')
    private_ip_allowlist: dict[str, set[str]] = {}
    for raw_domain, raw_addresses in raw_allowlist.items():
        domain = normalize_domain(str(raw_domain))
        if domain not in domains:
            raise ValueError(f'private IP allowlist domain is not in "targets": {domain}')
        if not isinstance(raw_addresses, list) or not raw_addresses:
            raise ValueError(f'private IP allowlist for {domain} must be a non-empty list')
        addresses: set[str] = set()
        for raw_address in raw_addresses:
            if not isinstance(raw_address, str):
                raise ValueError(f'private IP allowlist entries for {domain} must be IP address strings')
            try:
                address = ipaddress.ip_address(raw_address)
            except ValueError as exc:
                raise ValueError(f'invalid private IP allowlist address for {domain}: {raw_address!r}') from exc
            if (
                not address.is_private or address.is_reserved or address.is_loopback
                or address.is_link_local or address.is_multicast or address.is_unspecified
            ):
                raise ValueError(f'private IP allowlist only accepts private unicast addresses: {raw_address!r}')
            addresses.add(str(address))
        private_ip_allowlist[domain] = addresses
    authorization = data.get("authorization", {})
    if not isinstance(authorization, dict):
        raise ValueError('scope "authorization" must be an object with approval metadata')
    authorization_metadata: dict[str, str] = {}
    for key in ("reference", "owner", "expires"):
        value = authorization.get(key)
        if value is None:
            continue
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f'scope authorization "{key}" must be a non-empty string')
        authorization_metadata[key] = value.strip()
    if "expires" in authorization_metadata:
        try:
            expiry = dt.date.fromisoformat(authorization_metadata["expires"])
        except ValueError as exc:
            raise ValueError('scope authorization "expires" must use YYYY-MM-DD') from exc
        if expiry < dt.datetime.now(dt.timezone.utc).date():
            raise ValueError("scope authorization has expired")
    return (
        str(data.get("engagement", "Unnamed engagement")), domains, ports,
        private_ip_allowlist, authorization_metadata,
    )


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


def current_commit_id() -> str:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=Path(__file__).resolve().parent,
            check=True,
            capture_output=True,
            text=True,
            timeout=1,
        )
    except (OSError, subprocess.SubprocessError):
        return "unavailable"
    return completed.stdout.strip() or "unavailable"


def validate_report_paths(scope_path: Path, output_path: Path, json_path: Path | None) -> None:
    scope = scope_path.expanduser().resolve()
    output = output_path.expanduser().resolve()
    json_output = json_path.expanduser().resolve() if json_path else None
    if output == scope or json_output == scope:
        raise ValueError("report output paths must not overwrite the scope file")
    if json_output is not None and output == json_output:
        raise ValueError("HTML/Markdown and JSON report paths must be different")
    project_root = Path(__file__).resolve().parent
    protected = {
        (project_root / name).resolve()
        for name in (
            "reconkit.py", "README.md", "PUBLIC_READINESS_REVIEW.md", "LICENSE",
            ".gitignore", "pyproject.toml",
        )
    }
    protected.update(path.resolve() for path in project_root.glob("scope*.json"))
    protected.update(path.resolve() for path in project_root.glob("requirements*"))
    for source_dir in (project_root / "reconkit_core", project_root / "tests"):
        if source_dir.exists():
            protected.update(path.resolve() for path in source_dir.glob("*.py"))
    if output in protected or json_output in protected:
        raise ValueError("report output paths must not overwrite ReconKit source or scope files")
    if (output.exists() and output.is_dir()) or (
        json_output is not None and json_output.exists() and json_output.is_dir()
    ):
        raise ValueError("report output paths must be files, not directories")


def check_security_headers(
    headers: dict[str, str], secure_transport: bool = True, status: int | None = None,
    domain: str | None = None, https_port: int = 443,
) -> list[dict[str, str]]:
    """Return advisory findings for missing or weak browser security headers."""
    findings: list[dict[str, str]] = []
    normalized = {name.lower(): value.strip() for name, value in headers.items()}

    def finding(severity: str, title: str, detail: str) -> None:
        findings.append({"severity": severity, "title": title, "detail": detail})

    location = normalized.get("location", "")
    https_redirect = (
        status in (301, 302, 303, 307, 308)
        and urlparse(location).scheme.lower() == "https"
        and (urlparse(location).hostname or "").lower() == (domain or "").lower()
        and (urlparse(location).port or 443) == https_port
    )
    if secure_transport:
        hsts = normalized.get("strict-transport-security", "")
        if not hsts:
            finding("Medium", "HSTS missing", "HTTPS responses do not advertise Strict-Transport-Security.")
        else:
            max_age = re.search(r"(?i)(?:^|;)\s*max-age\s*=\s*(\d+)", hsts)
            if not max_age or int(max_age.group(1)) < 15_552_000:
                finding("Low", "HSTS max-age is short or invalid", "Consider a max-age of at least 15,552,000 seconds after validating the HTTPS deployment.")
            if "includesubdomains" not in hsts.lower():
                finding("Info", "HSTS omits includeSubDomains", "Review whether HSTS should cover all subdomains in the approved domain.")
    if not secure_transport and not https_redirect:
        finding("Medium", "HTTP endpoint available", "This endpoint uses unencrypted HTTP and did not return an HTTPS redirect.")
    if "content-security-policy" not in normalized:
        finding("Medium", "CSP missing", "No Content-Security-Policy was observed on the landing response.")
    if normalized.get("x-content-type-options", "").lower() != "nosniff":
        finding("Low", "X-Content-Type-Options missing or weak", "Expected the value nosniff.")
    csp = normalized.get("content-security-policy", "").lower()
    if csp and "default-src" not in csp and "script-src" not in csp:
        finding("Low", "CSP has no default or script policy", "Review the policy because it does not declare default-src or script-src.")
    if "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        finding("Low", "CSP allows unsafe script behavior", "The observed policy includes unsafe-inline or unsafe-eval; assess whether the exception is necessary.")
    if "x-frame-options" not in normalized and "frame-ancestors" not in csp:
        finding("Low", "Clickjacking protection not observed", "Neither X-Frame-Options nor CSP frame-ancestors was present.")
    if "referrer-policy" not in normalized:
        finding("Info", "Referrer-Policy missing", "No Referrer-Policy was observed.")
    if "permissions-policy" not in normalized:
        finding("Info", "Permissions-Policy missing", "No Permissions-Policy was observed.")
    if normalized.get("access-control-allow-origin") == "*":
        finding("Low", "Wildcard CORS origin", "The response allows cross-origin reads from any origin; check whether this is intended.")
    cookie_policy = normalized.get("set-cookie-policy", "")
    if cookie_policy:
        if secure_transport and "secure=no" in cookie_policy:
            finding("Medium", "Cookie without Secure attribute", "At least one response cookie lacks Secure on an HTTPS response.")
        if "httponly=no" in cookie_policy:
            finding("Low", "Cookie without HttpOnly attribute", "At least one response cookie lacks HttpOnly.")
        if "samesite=missing" in cookie_policy:
            finding("Low", "Cookie without SameSite attribute", "At least one response cookie does not declare SameSite.")
    cache_control = normalized.get("cache-control", "").lower()
    if not cache_control:
        finding("Info", "Cache-Control not observed", "Review caching behavior for pages that may contain sensitive data.")
    elif "no-store" not in cache_control and "private" not in cache_control:
        finding("Info", "Response may be publicly cached", "Cache-Control does not include no-store or private; confirm this is appropriate for the page.")
    return findings


def inspect_web(
    domain: str, scheme: str, port: int, address: str, budget: RequestBudget
) -> tuple[int | None, dict[str, str], str, str | None]:
    request = urllib.request.Request(
        f"{scheme}://{domain}:{port}/", headers={"User-Agent": USER_AGENT}
    )
    opener = build_pinned_opener(domain, scheme, port, address, follow_redirects=True, budget=budget)
    if not budget.consume():
        return None, {}, "", f"Per-host request budget of {budget.limit} exhausted."
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            headers = {
                name.lower(): value.strip()
                for name in SAFE_HEADERS
                if (value := response.headers.get(name)) is not None
            }
            cookie_headers = response.headers.get_all("Set-Cookie", [])
            if cookie_headers:
                attributes = [
                    {part.strip().split("=", 1)[0].lower() for part in value.split(";")[1:]}
                    for value in cookie_headers
                ]
                same_site_values = [
                    next((part.split("=", 1)[1].strip().lower() for part in value.split(";")[1:]
                          if part.strip().lower().startswith("samesite=")), "missing")
                    for value in cookie_headers
                ]
                headers["set-cookie-policy"] = (
                    f"count={len(cookie_headers)}; secure={'yes' if all('secure' in item for item in attributes) else 'no'}; "
                    f"httponly={'yes' if all('httponly' in item for item in attributes) else 'no'}; "
                    f"samesite={','.join(sorted(set(same_site_values)))}"
                )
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
    address: str | None = None,
    budget: RequestBudget | None = None,
    https_port_for_redirect: int = 443,
) -> WebObservation:
    if address is None:
        return WebObservation(
            scheme=scheme, port=port, status=None, headers={}, technologies=[], site_links=[],
            forms=[], security_findings=[], error="No validated public DNS address was available.",
        )
    budget = budget or RequestBudget(100)
    status, headers, page, error = inspect_web(domain, scheme, port, address, budget)
    links, forms = extract_site_map(page, domain)
    client_hints = extract_client_hints(page, domain, scheme, port)
    path_findings: list[dict[str, object]] = []
    path_checked = 0
    path_note = None
    soft404_filtered = 0
    if path_words is not None:
        path_findings, path_checked, path_note, soft404_filtered = discover_paths(
            domain, path_words, scheme, port, extensions, address, budget
        )
    deep_data = deep_page_recon(domain, scheme, port, client_hints, address, budget) if deep_recon else {}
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
        security_findings=check_security_headers(
            headers, secure_transport=(scheme == "https"), status=status, domain=domain,
            https_port=https_port_for_redirect,
        ),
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
    allowed_private: set[str] | None = None,
    budget: RequestBudget | None = None,
) -> Result:
    budget = budget or RequestBudget(100)
    try:
        addresses = resolve(domain, allowed_private)
    except (socket.gaierror, OSError) as exc:
        return Result(
            domain, [], None, {}, [], bool(ports), None, [], f"Target resolution failed or was blocked: {exc}",
            path_discovery_requested=path_words is not None,
            path_discovery_note="Target resolution failed or was blocked; path discovery was skipped." if path_words is not None else None,
            http_observation=WebObservation(
                scheme="http", port=http_port, status=None, headers={}, technologies=[],
                site_links=[], forms=[], security_findings=[],
                error="Target resolution failed or was blocked; HTTP request was skipped.",
            ),
            https_observation=WebObservation(
                scheme="https", port=https_port, status=None, headers={}, technologies=[],
                site_links=[], forms=[], security_findings=[],
                error="Target resolution failed or was blocked; HTTPS request was skipped.",
            ),
            https_port=https_port,
        )
    primary_address = addresses[0]
    https_observation = observe_web(
        domain, "https", https_port, path_words, deep_recon, extensions, primary_address, budget
    )
    http_observation = observe_web(
        domain, "http", http_port, path_words, deep_recon, extensions, primary_address, budget,
        https_port_for_redirect=https_port,
    )
    dns_records, dns_errors = collect_dns_records(domain)
    tls_address = next((address for address in addresses if ":" not in address), primary_address)
    tls_info = inspect_tls(domain, tls_address, https_port)
    port_scan_results = scan_tcp_ports(addresses, ports)
    scanned_address = port_scan_results[0]["address"] if port_scan_results else None
    open_ports = sorted({
        int(port)
        for item in port_scan_results
        for port in item.get("open_ports", [])
    })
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
        port_scan_results=port_scan_results,
        request_count=budget.used,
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
        print(f"       {self.style('↳', 'muted')} {result.request_count} HTTP request(s) used from the shared per-host budget")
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
            for item in result.port_scan_results:
                opened = item.get("open_ports", [])
                ports_text = ", ".join(str(port) for port in opened) if opened else "none open"
                print(f"       {self.style('↳', 'violet')} TCP ports on {item.get('address')}: {ports_text}")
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

    def cancelled(self, report: Path) -> None:
        print(f"  {self.style('CANCELLED', 'yellow')}  Scan stopped by keyboard interrupt; report contains completed targets only.")
        print(f"  {self.style('REPORT', 'muted')}    {report}")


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
    parser.add_argument("--max-requests-per-host", type=int, default=100,
                        help="shared HTTP request cap across both protocols and enabled modules (default: 100)")
    parser.add_argument("--request-delay", type=float, default=0.1,
                        help="minimum seconds between HTTP requests to each host (default: 0.1)")
    args = parser.parse_args()
    try:
        engagement, domains, scoped_ports, private_ip_allowlist, authorization = load_scope(args.scope)
        scope_hash = hashlib.sha256(args.scope.read_bytes()).hexdigest()
        commit_id = current_commit_id()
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
        validate_report_paths(args.scope, args.output, args.json_output)
        if not 1 <= args.max_requests_per_host <= 10000:
            raise ValueError("--max-requests-per-host must be from 1 to 10000")
        if not 0 <= args.request_delay <= 10:
            raise ValueError("--request-delay must be from 0 to 10 seconds")
        path_words = load_path_wordlist(args.wordlist) if args.discover_paths else None
        extensions = parse_extensions(args.extensions) if args.extensions else []
        console = ConsoleView(no_color=args.no_color)
        console.banner(engagement, len(domains))
        results = []
        cancelled = False
        for index, domain in enumerate(domains, start=1):
            try:
                result = collect(
                    domain,
                    scoped_ports if args.scan_ports else [],
                    path_words,
                    http_port=args.http_port,
                    https_port=args.https_port,
                    deep_recon=args.deep_recon,
                    extensions=extensions,
                    allowed_private=private_ip_allowlist.get(domain),
                    budget=RequestBudget(args.max_requests_per_host, args.request_delay),
                )
            except KeyboardInterrupt:
                cancelled = True
                break
            results.append(result)
            console.result(index, len(domains), result)
        report_content = (
            html_report(engagement, results, scope_hash, authorization, commit_id, cancelled)
            if args.output.suffix.lower() in (".html", ".htm")
            else markdown_report(engagement, results, scope_hash, authorization, commit_id, cancelled)
        )
        write_report_file(args.output, report_content)
        if args.json_output:
            write_json_report(
                engagement, results, args.json_output, scope_hash, authorization, commit_id, cancelled
            )
    except (ValueError, OSError) as exc:
        print(f"ReconKit: {exc}", file=sys.stderr)
        return 2
    if cancelled:
        console.cancelled(args.output)
    else:
        console.complete(results, args.output)
    return 130 if cancelled else 0


if __name__ == "__main__":
    raise SystemExit(main())
