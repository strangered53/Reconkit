from __future__ import annotations

import re

from .models import Technology


def detect_technologies(headers: dict[str, str], page: str) -> list[Technology]:
    findings: list[Technology] = []
    seen: set[tuple[str, str, str | None]] = set()

    def add(category: str, name: str, version: str | None, evidence: str) -> None:
        key = (category, name.lower(), version)
        if key not in seen:
            seen.add(key)
            evidence_lower = evidence.lower()
            evidence_source = (
                "response_header" if evidence_lower.startswith(("server:", "x-", "version disclosed"))
                else "asset_reference" if "asset" in evidence_lower or "version query" in evidence_lower
                else "html" if "html" in evidence_lower or "marker" in evidence_lower
                else "inferred" if "indicates" in evidence_lower or "inferred" in evidence_lower
                else "response"
            )
            confidence = "low" if evidence_source == "inferred" else (
                "high" if version is not None and evidence_source == "response_header" else "medium"
            )
            findings.append(Technology(category, name, version, evidence, confidence, evidence_source))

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


