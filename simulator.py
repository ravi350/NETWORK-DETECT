"""Realistic network flow attack & benign traffic simulator for testing and demos."""

from __future__ import annotations

import time
from typing import Any, Dict, List

import numpy as np

from nids.schema import map_port_to_service


def simulate_attack_flows(scenario: str, count: int = 8) -> List[Dict[str, Any]]:
    """Generate realistic live-like flow records for a requested attack or normal scenario."""
    rng = np.random.default_rng()
    now = time.time()
    flows: List[Dict[str, Any]] = []

    attacker_ips = ["185.220.101.42", "45.155.205.91", "103.145.13.78", "192.168.1.214"]
    target_ip = "192.168.1.10"

    for i in range(count):
        ts = now + i * 0.05
        src_ip = str(rng.choice(attacker_ips))

        if scenario == "PortScan":
            dst_port = int(rng.choice([21, 22, 23, 25, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5900, 8080]) + i)
            pkts = int(rng.integers(1, 4))
            dur = float(round(rng.uniform(0.01, 0.4), 4))
            flows.append({
                "timestamp": ts,
                "src_ip": attacker_ips[0],
                "src_port": int(rng.integers(40000, 62000)),
                "dst_ip": target_ip,
                "dst_port": dst_port,
                "protocol": "TCP",
                "service_group": map_port_to_service(dst_port, "TCP"),
                "tcp_flag_pattern": "REJ" if i % 2 == 0 else "SYN_SCAN",
                "duration_sec": dur,
                "src_bytes": pkts * 60,
                "dst_bytes": 40 if i % 2 == 0 else 0,
                "packet_count": pkts,
                "packet_size_std": 4.5,
                "syn_ratio": 0.92,
                "rst_ratio": 0.65,
                "ack_ratio": 0.05,
                "unique_dst_ports_window": int(rng.integers(35, 140)),
                "conn_count_src_window": int(rng.integers(40, 150)),
                "srv_count_window": 2,
                "failed_conn_ratio": 0.91,
                "process_name": "external-probe",
            })
        elif scenario == "DoS_DDoS":
            dst_port = int(rng.choice([80, 443]))
            pkts = int(rng.integers(350, 2800))
            dur = float(round(rng.uniform(0.12, 1.2), 4))
            flows.append({
                "timestamp": ts,
                "src_ip": src_ip,
                "src_port": int(rng.integers(1024, 65000)),
                "dst_ip": target_ip,
                "dst_port": dst_port,
                "protocol": "TCP",
                "service_group": map_port_to_service(dst_port, "TCP"),
                "tcp_flag_pattern": "SYN_FLOOD",
                "duration_sec": dur,
                "src_bytes": pkts * 64,
                "dst_bytes": pkts * 12,
                "packet_count": pkts,
                "packet_size_std": 6.2,
                "syn_ratio": 0.96,
                "rst_ratio": 0.18,
                "ack_ratio": 0.04,
                "unique_dst_ports_window": 1,
                "conn_count_src_window": int(rng.integers(140, 420)),
                "srv_count_window": int(rng.integers(130, 400)),
                "failed_conn_ratio": 0.88,
                "process_name": "flood-bot",
            })
        elif scenario == "BruteForce":
            dst_port = int(rng.choice([22, 3389, 21]))
            pkts = int(rng.integers(12, 28))
            dur = float(round(rng.uniform(0.4, 2.2), 4))
            flows.append({
                "timestamp": ts,
                "src_ip": attacker_ips[1],
                "src_port": int(rng.integers(32000, 60000)),
                "dst_ip": target_ip,
                "dst_port": dst_port,
                "protocol": "TCP",
                "service_group": map_port_to_service(dst_port, "TCP"),
                "tcp_flag_pattern": "REJ",
                "duration_sec": dur,
                "src_bytes": pkts * 150,
                "dst_bytes": pkts * 110,
                "packet_count": pkts,
                "packet_size_std": 48.0,
                "syn_ratio": 0.28,
                "rst_ratio": 0.54,
                "ack_ratio": 0.68,
                "unique_dst_ports_window": 1,
                "conn_count_src_window": int(rng.integers(28, 85)),
                "srv_count_window": int(rng.integers(26, 82)),
                "failed_conn_ratio": 0.78,
                "process_name": "sshd / rdp-auth",
            })
        elif scenario == "Exfiltration":
            dst_port = int(rng.choice([443, 8443, 9001]))
            pkts = int(rng.integers(260, 1400))
            dur = float(round(rng.uniform(12.0, 65.0), 3))
            flows.append({
                "timestamp": ts,
                "src_ip": target_ip,
                "src_port": int(rng.integers(49152, 65000)),
                "dst_ip": "91.214.124.88",
                "dst_port": dst_port,
                "protocol": "TCP",
                "service_group": map_port_to_service(dst_port, "TCP"),
                "tcp_flag_pattern": "ACK_PSH",
                "duration_sec": dur,
                "src_bytes": pkts * 1180,
                "dst_bytes": pkts * 65,
                "packet_count": pkts,
                "packet_size_std": 245.0,
                "syn_ratio": 0.03,
                "rst_ratio": 0.01,
                "ack_ratio": 0.92,
                "unique_dst_ports_window": 1,
                "conn_count_src_window": 4,
                "srv_count_window": 4,
                "failed_conn_ratio": 0.0,
                "process_name": "suspicious_agent.exe",
            })
        elif scenario == "WebExploit":
            dst_port = int(rng.choice([80, 443, 8080]))
            pkts = int(rng.integers(18, 55))
            dur = float(round(rng.uniform(0.3, 3.5), 3))
            flows.append({
                "timestamp": ts,
                "src_ip": attacker_ips[2],
                "src_port": int(rng.integers(38000, 61000)),
                "dst_ip": target_ip,
                "dst_port": dst_port,
                "protocol": "TCP",
                "service_group": map_port_to_service(dst_port, "TCP"),
                "tcp_flag_pattern": "ACK_PSH",
                "duration_sec": dur,
                "src_bytes": pkts * 680,
                "dst_bytes": pkts * 320,
                "packet_count": pkts,
                "packet_size_std": 395.0,
                "syn_ratio": 0.16,
                "rst_ratio": 0.34,
                "ack_ratio": 0.78,
                "unique_dst_ports_window": 1,
                "conn_count_src_window": int(rng.integers(18, 45)),
                "srv_count_window": int(rng.integers(16, 42)),
                "failed_conn_ratio": 0.42,
                "process_name": "nginx / api-gw",
            })
        else:
            # Normal baseline traffic
            dst_port = int(rng.choice([443, 80, 53]))
            proto = "UDP" if dst_port == 53 else "TCP"
            pkts = int(rng.integers(4, 24))
            dur = float(round(rng.uniform(0.15, 4.5), 3))
            flows.append({
                "timestamp": ts,
                "src_ip": target_ip,
                "src_port": int(rng.integers(49152, 65000)),
                "dst_ip": "142.250.190.78" if dst_port != 53 else "8.8.8.8",
                "dst_port": dst_port,
                "protocol": proto,
                "service_group": map_port_to_service(dst_port, proto),
                "tcp_flag_pattern": "UDP_STATELESS" if proto == "UDP" else "SF",
                "duration_sec": dur,
                "src_bytes": pkts * 180,
                "dst_bytes": pkts * 540,
                "packet_count": pkts,
                "packet_size_std": 145.0,
                "syn_ratio": 0.08 if proto == "TCP" else 0.0,
                "rst_ratio": 0.01,
                "ack_ratio": 0.86 if proto == "TCP" else 0.0,
                "unique_dst_ports_window": 2,
                "conn_count_src_window": 4,
                "srv_count_window": 3,
                "failed_conn_ratio": 0.02,
                "process_name": "chrome.exe",
            })

    return flows
