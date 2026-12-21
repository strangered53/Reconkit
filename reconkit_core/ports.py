from __future__ import annotations

import socket

from .config import PORT_CONNECT_TIMEOUT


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


def scan_tcp_ports(addresses: list[str], ports: list[int]) -> list[dict[str, object]]:
    """Check only explicitly scoped TCP ports on every validated target address."""
    if not addresses or not ports:
        return []
    results: list[dict[str, object]] = []
    for address in addresses:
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
        results.append({"address": address, "open_ports": open_ports})
    return results


