"""Unified network flow feature schema and intrusion taxonomy."""

from __future__ import annotations

from typing import Dict, List

ATTACK_CLASSES: List[str] = [
    "Normal",
    "DoS_DDoS",
    "PortScan",
    "BruteForce",
    "Exfiltration",
    "WebExploit",
]

CLASS_SEVERITY: Dict[str, str] = {
    "Normal": "LOW",
    "PortScan": "MEDIUM",
    "BruteForce": "HIGH",
    "WebExploit": "HIGH",
    "DoS_DDoS": "CRITICAL",
    "Exfiltration": "CRITICAL",
}

CLASS_DESCRIPTIONS: Dict[str, str] = {
    "Normal": "Legitimate baseline network activity matching expected session patterns.",
    "DoS_DDoS": "High-rate packet/SYN flood or volumetric denial-of-service attempting to exhaust host resources.",
    "PortScan": "Systematic probing across multiple destination ports or services to map attack surface.",
    "BruteForce": "Repeated rapid authentication/handshake attempts against SSH, RDP, FTP, or HTTP login services.",
    "Exfiltration": "Abnormal outbound byte ratio, sustained C2-like session duration, or high-entropy bulk data transfer.",
    "WebExploit": "Suspicious HTTP/HTTPS payload size variance, elevated RST/error ratios, or anomalous web request bursts.",
}

CLASS_MITIGATIONS: Dict[str, List[str]] = {
    "Normal": ["No action required; continue baseline telemetry monitoring."],
    "DoS_DDoS": [
        "Enable SYN cookies and rate-limit incoming connection bursts on target port.",
        "Temporarily block or throttle the offending source IP at the host firewall.",
        "Inspect process/socket queue saturation for the targeted local service.",
    ],
    "PortScan": [
        "Block the scanning source IP via Windows Defender Firewall / perimeter ACL.",
        "Close or bind unused listening ports to loopback (127.0.0.1).",
        "Audit exposed services for unnecessary public reachability.",
    ],
    "BruteForce": [
        "Enforce account lockout / fail2ban-style exponential backoff on authentication endpoints.",
        "Block offending source IP and verify no successful unauthorized logins occurred.",
        "Switch remote administration (SSH/RDP) to key-based auth or VPN-only access.",
    ],
    "Exfiltration": [
        "Isolate the originating local process/host immediately and inspect outbound destination IP/ASN.",
        "Revoke potentially compromised credentials or API tokens associated with the process.",
        "Capture full packet payload for forensic DLP review.",
    ],
    "WebExploit": [
        "Inspect web application logs for SQLi, XSS, path traversal, or RCE payloads.",
        "Apply WAF rule or rate-limit requests from the offending client IP.",
        "Verify service patching and input validation on the targeted web port.",
    ],
}

CATEGORICAL_FEATURES: List[str] = ["protocol", "service_group", "tcp_flag_pattern"]

NUMERIC_FEATURES: List[str] = [
    "duration_sec",
    "src_bytes",
    "dst_bytes",
    "packet_count",
    "bytes_per_sec",
    "packets_per_sec",
    "avg_packet_size",
    "packet_size_std",
    "src_to_dst_ratio",
    "syn_ratio",
    "rst_ratio",
    "ack_ratio",
    "dst_port",
    "is_privileged_port",
    "unique_dst_ports_window",
    "conn_count_src_window",
    "srv_count_window",
    "failed_conn_ratio",
    "inter_arrival_ms",
]

ALL_FEATURES: List[str] = CATEGORICAL_FEATURES + NUMERIC_FEATURES

FEATURE_HUMAN_NAMES: Dict[str, str] = {
    "protocol": "Transport Protocol",
    "service_group": "Target Service Category",
    "tcp_flag_pattern": "TCP Flag Signature",
    "duration_sec": "Flow Duration (s)",
    "src_bytes": "Outbound / Source Bytes",
    "dst_bytes": "Inbound / Dest Bytes",
    "packet_count": "Total Packets",
    "bytes_per_sec": "Throughput (Bytes/s)",
    "packets_per_sec": "Packet Rate (pps)",
    "avg_packet_size": "Mean Packet Size (B)",
    "packet_size_std": "Packet Size StdDev (B)",
    "src_to_dst_ratio": "Src/Dst Byte Ratio",
    "syn_ratio": "SYN Flag Ratio",
    "rst_ratio": "RST / Reject Ratio",
    "ack_ratio": "ACK Flag Ratio",
    "dst_port": "Destination Port",
    "is_privileged_port": "Privileged Port (<1024)",
    "unique_dst_ports_window": "Unique Dest Ports (Window)",
    "conn_count_src_window": "Source Flow Count (Window)",
    "srv_count_window": "Same-Service Flows (Window)",
    "failed_conn_ratio": "Failed Handshake Ratio",
    "inter_arrival_ms": "Mean Inter-Arrival (ms)",
}

PORT_SERVICE_MAP: Dict[int, str] = {
    20: "ftp",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "mail",
    143: "mail",
    443: "https",
    445: "smb",
    1433: "db",
    3306: "db",
    3389: "rdp",
    5432: "db",
    5900: "rdp",
    6379: "db",
    8000: "http",
    8080: "http",
    8443: "https",
    27017: "db",
}


def map_port_to_service(port: int, protocol: str = "TCP") -> str:
    """Map a destination port and protocol into a canonical service_group."""
    if port in PORT_SERVICE_MAP:
        return PORT_SERVICE_MAP[port]
    proto = protocol.upper()
    if proto == "ICMP":
        return "icmp"
    if port >= 49152:
        return "ephemeral"
    if port < 1024:
        return "system_other"
    return "app_custom"
