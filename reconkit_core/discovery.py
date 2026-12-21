from __future__ import annotations

import hashlib
import json
import re
import secrets
from html import unescape as html_unescape
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, quote, urljoin, urlparse
import urllib.error
import urllib.request

from .config import (
    DEFAULT_PATHS, DEEP_BODY_LIMIT, MAX_DEEP_ASSETS, MAX_DEEP_REQUESTS, MAX_DEEP_SOURCE_MAPS,
    MAX_PATH_PROBES, MAX_PATH_WORDS, MAX_SITE_FORMS, MAX_SITE_LINKS,
    PATH_BODY_LIMIT, PATH_REQUEST_DELAY, PATH_TIMEOUT_SECONDS, USER_AGENT,
)
from .models import RequestBudget
from .network import build_pinned_opener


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
    address: str,
    budget: RequestBudget,
) -> dict[str, object]:
    """Bounded same-origin CTF recon for robots, sitemap, JS, and source maps."""
    origin = f"{scheme}://{domain}:{port}/"
    opener = build_pinned_opener(domain, scheme, port, address, follow_redirects=False, budget=budget)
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
        if not budget.consume():
            note = f"Stopped at the per-host request budget of {budget.limit}."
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
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return None, {}, b""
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
    address: str | None = None,
    budget: RequestBudget | None = None,
) -> tuple[list[dict[str, object]], int, str | None, int]:
    """Try bounded relative paths and filter pages matching a random soft-404 baseline."""
    if address is None:
        return [], 0, "Path discovery skipped because no validated address was supplied.", 0
    budget = budget or RequestBudget(MAX_PATH_PROBES * 2, PATH_REQUEST_DELAY)
    opener = build_pinned_opener(domain, scheme, port, address, follow_redirects=False, budget=budget)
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
        if not budget.consume():
            return None, {}, b"", ""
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
    if checked == 0:
        return [], 0, f"Stopped at the per-host request budget of {budget.limit}.", filtered
    baseline_signature = response_signature(baseline_status, baseline_headers, baseline_body, nonce_path)
    if baseline_status in (429, 503):
        return [], checked, f"Stopped after HTTP {baseline_status} on the soft-404 calibration request.", filtered

    for path in candidates:
        status, headers, body, final_url = request_path(path)
        if status is None and budget.used >= budget.limit:
            note = f"Stopped at the per-host request budget of {budget.limit}."
            break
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


