from __future__ import annotations

from dataclasses import dataclass, field
import time


@dataclass
class RequestBudget:
    limit: int
    delay: float = 0.1
    used: int = 0

    def consume(self) -> bool:
        if self.used >= self.limit:
            return False
        if self.used and self.delay:
            time.sleep(self.delay)
        self.used += 1
        return True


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
    port_scan_results: list[dict[str, object]] = field(default_factory=list)
    request_count: int = 0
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
    confidence: str = "medium"
    evidence_source: str = "response"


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


