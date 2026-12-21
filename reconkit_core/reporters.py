from __future__ import annotations

import datetime as dt
from dataclasses import asdict
from html import escape as html_escape
import json
import os
from pathlib import Path
import tempfile

from .config import MAX_PAGE_BYTES, TOOL_VERSION
from .models import Result
from .ports import classify_port


def markdown_report(
    engagement: str, results: list[Result], config_hash: str | None = None,
    authorization: dict[str, str] | None = None, commit_id: str = "unavailable",
    cancelled: bool = False,
) -> str:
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
        f"- ReconKit version: {TOOL_VERSION}",
        f"- Commit: {commit_id}",
        f"- Scope config SHA-256: {config_hash or 'unavailable'}",
        f"- Authorization metadata: {cell(json.dumps(authorization or {}, sort_keys=True)) or 'not supplied'}",
        f"- Scan status: {'cancelled; only completed targets included' if cancelled else 'complete'}",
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
        lines.append(f"- HTTP requests: {result.request_count}")
        lines.append(f"- HTTPS status (port {result.https_port}): {result.http_status if result.http_status is not None else 'unavailable'}")
        if result.port_scan_requested:
            lines.extend(["- TCP port checks by resolved address:"])
            for item in result.port_scan_results:
                opened = item.get("open_ports", [])
                lines.append(f"  - `{item.get('address', 'unknown')}`: {', '.join(map(str, opened)) if opened else 'none open'}")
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
                lines.extend(["", "| Category | Technology | Version | Confidence | Evidence source | Evidence |", "| --- | --- | --- | --- | --- | --- |"])
                for item in observation.technologies:
                    lines.append(f"| {cell(item.category)} | {cell(item.name)} | {cell(item.version or 'not disclosed')} | {cell(item.confidence)} | {cell(item.evidence_source)} | {cell(item.evidence)} |")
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
            lines.extend(["| Category | Technology | Version | Confidence | Evidence source | Evidence |", "| --- | --- | --- | --- | --- | --- |"])
            for item in result.technologies:
                version = item.version or "not disclosed"
                lines.append(
                    f"| {cell(item.category)} | {cell(item.name)} | {cell(version)} | {cell(item.confidence)} | {cell(item.evidence_source)} | {cell(item.evidence)} |"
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
            for label, key in (("Verification", "verification"), ("Verification error", "verification_error"),
                               ("TLS version", "tls_version"), ("Cipher", "cipher"),
                               ("Certificate SHA-256", "certificate_sha256"), ("Issuer", "issuer"),
                               ("Subject", "subject"), ("Valid from", "not_before"),
                               ("Expires", "not_after"), ("Days remaining", "days_remaining"),
                               ("Certificate hostnames", "hostnames")):
                value = result.tls_info.get(key)
                if value is not None:
                    lines.append(f"- **{label}:** {cell(', '.join(value) if isinstance(value, list) else str(value))}")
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


def html_report(
    engagement: str, results: list[Result], config_hash: str | None = None,
    authorization: dict[str, str] | None = None, commit_id: str = "unavailable",
    cancelled: bool = False,
) -> str:
    def esc(value: object) -> str:
        return html_escape(str(value), quote=True)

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
            f"<tr><td>{esc(item.category)}</td><td>{esc(item.name)}</td><td>{esc(item.version or 'Not disclosed')}</td><td>{esc(item.confidence)}</td><td>{esc(item.evidence_source)}</td><td>{esc(item.evidence)}</td></tr>"
            for item in result.technologies
        ) or '<tr><td colspan="6" class="empty">No technology signatures detected.</td></tr>'
        ports = "".join(
            f"<tr><td>{esc(str(scan.get('address', 'unknown')))}</td><td>{port}/tcp</td><td>{esc(str(classify_port(int(port))['likely_service']))}</td><td>TCP connect accepted</td></tr>"
            for scan in result.port_scan_results
            for port in scan.get("open_ports", [])
        )
        if not ports:
            ports = f'<tr><td colspan="4" class="empty">{"No open ports found in the scoped list." if result.port_scan_requested else "Port scan not requested."}</td></tr>'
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
        resolved_rows = ''.join(f"<li><code>{esc(address)}</code></li>" for address in result.addresses)
        if resolved_rows:
            dns_rows = f'<tr><td>Resolved IPs</td><td><ul>{resolved_rows}</ul></td></tr>' + dns_rows
        tls_rows = ""
        if result.tls_info:
            tls_labels = (("Verification", "verification"), ("TLS version", "tls_version"),
                          ("Cipher", "cipher"), ("Certificate SHA-256", "certificate_sha256"),
                          ("Issuer", "issuer"), ("Subject", "subject"), ("Valid from", "not_before"),
                          ("Expires", "not_after"), ("Days remaining", "days_remaining"),
                          ("Certificate hostnames", "hostnames"))
            tls_rows = "".join(
                f"<div class=\"detail\"><span>{esc(label)}</span><strong>{esc(', '.join(value) if isinstance(value, list) else value if value is not None else 'Unavailable')}</strong></div>"
                for label, key in tls_labels
                for value in [result.tls_info.get(key)]
            )
            if result.tls_info.get("verification_error"):
                tls_rows += f'<p class="warn-text">Certificate verification failed: {esc(result.tls_info["verification_error"])}</p>'
            if result.tls_info.get("error"):
                tls_rows += f'<p class="warn-text">TLS inspection: {esc(result.tls_info["error"])}</p>'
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
                f"<tr><td>{esc(item.category)}</td><td>{esc(item.name)}</td><td>{esc(item.version or 'Not disclosed')}</td><td>{esc(item.confidence)}</td><td>{esc(item.evidence_source)}</td><td>{esc(item.evidence)}</td></tr>"
                for item in http_observation.technologies
            ) or '<tr><td colspan="6" class="empty">No technology signatures detected over HTTP.</td></tr>'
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
            http_section = f'<p><span class="badge {http_badge_class}">HTTP {esc(http_status if http_status is not None else "Unavailable")} · {http_observation.port}</span></p>{http_note}<div class="table-wrap"><table><thead><tr><th>Category</th><th>Technology</th><th>Version</th><th>Confidence</th><th>Evidence source</th><th>Evidence</th></tr></thead><tbody>{http_technologies}</tbody></table></div><h3 class="subheading">Client-side CTF hints</h3>{render_client_hints(http_observation.client_hints)}<h3 class="subheading">Deep CTF recon</h3>{render_deep(http_observation.deep_recon, http_observation.deep_recon_requested)}<h3 class="subheading">Path discovery</h3><p class="muted">{http_observation.path_discovery_checked} requests · {len(http_observation.path_findings)} likely paths · {http_observation.path_soft404_filtered} soft-404 filtered</p><div class="table-wrap"><table><thead><tr><th>Path</th><th>Status</th><th>Type</th></tr></thead><tbody>{http_path_rows}</tbody></table></div><h3 class="subheading">Security headers</h3><ul class="finding-list">{http_findings}</ul><h3 class="subheading">Response headers</h3><div class="table-wrap"><table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>{http_headers}</tbody></table></div>'
        else:
            http_section = '<p class="empty">HTTP observation unavailable.</p>'
        cards.append(f"""
        <article class="target-card">
          <header class="target-heading"><div><p class="eyebrow">SCOPED TARGET</p><h2>{esc(result.domain)}</h2></div><div><span class="badge {http_badge_class}">HTTP {esc(http_status if http_status is not None else 'Unavailable')} · {http_observation.port if http_observation else 80}</span> <span class="badge {status_class}">HTTPS {esc(status)} · {result.https_port}</span></div></header>
          {note}
          <div class="metrics"><div><span>DNS addresses</span><strong>{len(result.addresses)}</strong></div><div><span>Technologies</span><strong>{technology_total}</strong></div><div><span>Open ports</span><strong>{len(result.open_ports) if result.port_scan_requested else '—'}</strong></div><div><span>Header findings</span><strong>{security_total}</strong></div><div><span>Paths found</span><strong>{paths_total if result.path_discovery_requested else '—'}</strong></div><div><span>HTTP requests</span><strong>{result.request_count}</strong></div></div>
          <div class="section-grid">
            <section><h3>HTTP · port {http_observation.port if http_observation else 80}</h3>{http_section}</section>
            <section><h3>Client-side CTF hints · HTTPS</h3>{render_client_hints(result.client_hints)}</section>
            <section><h3>Deep CTF recon · HTTPS</h3>{render_deep(result.deep_recon, result.deep_recon_requested)}</section>
            <section><h3>Technology profile</h3><div class="table-wrap"><table><thead><tr><th>Category</th><th>Technology</th><th>Version</th><th>Confidence</th><th>Evidence source</th><th>Evidence</th></tr></thead><tbody>{technologies}</tbody></table></div></section>
            <section><h3>Ports</h3><div class="table-wrap"><table><thead><tr><th>Address</th><th>Port</th><th>Likely service</th><th>Observation</th></tr></thead><tbody>{ports}</tbody></table></div></section>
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
<section class="hero"><div class="brand">◈ RECONKIT / WEB SURFACE REPORT · v{esc(TOOL_VERSION)}</div><h1>{esc(engagement)}</h1><p class="subtitle">Generated {esc(generated)} · Scan status {esc('cancelled; completed targets only' if cancelled else 'complete')} · {len(results)} target(s) · Commit {esc(commit_id)} · Scope SHA-256 {esc(config_hash or 'unavailable')} · Authorization metadata {esc(json.dumps(authorization or {}, sort_keys=True) or 'not supplied')}</p></section>
<section class="overview"><div class="stat"><span>Targets</span><strong>{len(results)}</strong></div><div class="stat"><span>Technology findings</span><strong>{technology_count}</strong></div><div class="stat"><span>Open TCP ports</span><strong>{open_port_count}</strong></div><div class="stat"><span>Header findings</span><strong>{security_count}</strong></div><div class="stat"><span>Paths found</span><strong>{path_count}</strong></div></section>
{''.join(cards)}
<p class="footer">Only explicitly scoped hosts were queried. Technology versions are shown when disclosed; port service names are estimates based on port numbers.</p>
</main></body></html>"""


def write_json_report(
    engagement: str, results: list[Result], path: Path, config_hash: str | None = None,
    authorization: dict[str, str] | None = None, commit_id: str = "unavailable",
    cancelled: bool = False,
) -> None:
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
        "tool_version": TOOL_VERSION,
        "commit_id": commit_id,
        "cancelled": cancelled,
        "scope_config_sha256": config_hash,
        "authorization": authorization or {},
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "results": result_payloads,
    }
    write_report_file(path, json.dumps(report, indent=2, ensure_ascii=False) + "\n")


def write_report_file(path: Path, content: str) -> None:
    """Atomically write a private report file beside its final destination."""
    path = path.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as report_file:
            report_file.write(content)
            report_file.flush()
            os.fsync(report_file.fileno())
        if os.name == "posix":
            os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, path)
    except BaseException:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise



