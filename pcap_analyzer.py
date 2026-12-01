"""Offline PCAP/PCAPNG packet parser, CSV flow analyzer, and sample capture generator."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd
from scapy.all import ICMP, IP, TCP, UDP, Ether, rdpcap, wrpcap  # type: ignore

from nids.schema import map_port_to_service


def _infer_tcp_flag_pattern(syn_c: int, ack_c: int, rst_c: int, fin_c: int, psh_c: int, total: int) -> str:
    if total <= 0:
        return "SF"
    if syn_c / total > 0.7 and ack_c == 0 and rst_c == 0:
        return "SYN_FLOOD" if total > 25 else "S0"
    if rst_c / total > 0.4:
        return "REJ" if syn_c > 0 else "RSTO"
    if psh_c > 0 and ack_c > 0:
        return "ACK_PSH"
    if syn_c > 0 and (fin_c > 0 or ack_c > 0):
        return "SF"
    return "S1"


def extract_flows_from_pcap(pcap_path: Path, max_packets: int = 50000) -> List[Dict[str, Any]]:
    """Parse a .pcap/.pcapng file and aggregate packets into NIDS flow dictionaries."""
    packets = rdpcap(str(pcap_path), count=max_packets)
    if not packets:
        return []

    buckets: Dict[Tuple[str, str, int, str], Dict[str, Any]] = {}

    for pkt in packets:
        if IP not in pkt:
            continue
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        ts = float(pkt.time)
        pkt_len = int(len(pkt))

        proto = "OTHER"
        src_port = 0
        dst_port = 0
        flags_val = 0

        if TCP in pkt:
            proto = "TCP"
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
            flags_val = int(pkt[TCP].flags)
        elif UDP in pkt:
            proto = "UDP"
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)
        elif ICMP in pkt:
            proto = "ICMP"
        else:
            continue

        # Normalize flow key by initiator->responder heuristic (smaller/well-known port as dst)
        if dst_port < src_port or dst_port < 1024:
            key = (src_ip, dst_ip, dst_port, proto)
            is_outbound = True
        else:
            key = (dst_ip, src_ip, src_port, proto)
            is_outbound = False

        b = buckets.get(key)
        if b is None:
            b = {
                "src_ip": key[0],
                "dst_ip": key[1],
                "src_port": src_port if is_outbound else dst_port,
                "dst_port": key[2],
                "protocol": proto,
                "timestamps": [],
                "sizes": [],
                "src_bytes": 0,
                "dst_bytes": 0,
                "syn": 0,
                "ack": 0,
                "rst": 0,
                "fin": 0,
                "psh": 0,
            }
            buckets[key] = b

        b["timestamps"].append(ts)
        b["sizes"].append(pkt_len)
        if is_outbound:
            b["src_bytes"] += pkt_len
        else:
            b["dst_bytes"] += pkt_len

        if proto == "TCP":
            if flags_val & 0x02:
                b["syn"] += 1
            if flags_val & 0x10:
                b["ack"] += 1
            if flags_val & 0x04:
                b["rst"] += 1
            if flags_val & 0x01:
                b["fin"] += 1
            if flags_val & 0x08:
                b["psh"] += 1

    # Compute window context per src_ip
    src_ports_map: Dict[str, set] = defaultdict(set)
    src_conn_count: Dict[str, int] = defaultdict(int)
    src_srv_count: Dict[Tuple[str, str], int] = defaultdict(int)

    for key, b in buckets.items():
        srv = map_port_to_service(b["dst_port"], b["protocol"])
        src_ports_map[b["src_ip"]].add(b["dst_port"])
        src_conn_count[b["src_ip"]] += 1
        src_srv_count[(b["src_ip"], srv)] += 1

    flows: List[Dict[str, Any]] = []
    for b in buckets.values():
        ts_arr = sorted(b["timestamps"])
        dur = max(ts_arr[-1] - ts_arr[0], 0.01) if len(ts_arr) > 1 else 0.02
        pkts = len(b["sizes"])
        sizes_arr = np.array(b["sizes"], dtype=float)
        proto = b["protocol"]
        srv = map_port_to_service(b["dst_port"], proto)

        if proto == "TCP":
            syn_r = b["syn"] / pkts
            rst_r = b["rst"] / pkts
            ack_r = b["ack"] / pkts
            flag_pat = _infer_tcp_flag_pattern(b["syn"], b["ack"], b["rst"], b["fin"], b["psh"], pkts)
            failed_r = min(1.0, (b["rst"] + (b["syn"] if b["ack"] == 0 else 0)) / max(pkts, 1))
        elif proto == "UDP":
            syn_r = rst_r = ack_r = 0.0
            flag_pat = "UDP_STATELESS"
            failed_r = 0.0
        else:
            syn_r = rst_r = ack_r = 0.0
            flag_pat = "ICMP_ECHO"
            failed_r = 0.0

        flows.append({
            "timestamp": ts_arr[0],
            "src_ip": b["src_ip"],
            "src_port": b["src_port"],
            "dst_ip": b["dst_ip"],
            "dst_port": b["dst_port"],
            "protocol": proto,
            "service_group": srv,
            "tcp_flag_pattern": flag_pat,
            "duration_sec": round(float(dur), 4),
            "src_bytes": int(b["src_bytes"]),
            "dst_bytes": int(b["dst_bytes"]),
            "packet_count": pkts,
            "packet_size_std": round(float(np.std(sizes_arr)) if pkts > 1 else 0.0, 2),
            "syn_ratio": round(float(syn_r), 4),
            "rst_ratio": round(float(rst_r), 4),
            "ack_ratio": round(float(ack_r), 4),
            "unique_dst_ports_window": len(src_ports_map[b["src_ip"]]),
            "conn_count_src_window": src_conn_count[b["src_ip"]],
            "srv_count_window": src_srv_count[(b["src_ip"], srv)],
            "failed_conn_ratio": round(float(failed_r), 4),
            "process_name": "pcap-capture",
        })

    flows.sort(key=lambda f: f["timestamp"])
    return flows


def load_flows_from_csv(csv_path: Path, max_rows: int = 5000) -> List[Dict[str, Any]]:
    """Load network flow records from an uploaded CSV file."""
    df = pd.read_csv(csv_path).head(max_rows)
    records: List[Dict[str, Any]] = []
    for idx, row in df.iterrows():
        rec = row.dropna().to_dict()
        rec.setdefault("src_ip", f"10.0.0.{(idx % 250) + 1}")
        rec.setdefault("dst_ip", "192.168.1.10")
        rec.setdefault("src_port", 50000 + (idx % 1000))
        rec.setdefault("process_name", "csv-import")
        records.append(rec)
    return records


def create_sample_pcap(output_path: Path) -> Path:
    """Create a realistic sample .pcap containing Normal web/DNS + PortScan + SYN Flood packets."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pkts = []
    t = 1733000000.0

    # 1. Normal HTTPS session (192.168.1.15 -> 142.250.190.78:443)
    for flags, payload_len in [
        ("S", 0), ("SA", 0), ("A", 0), ("PA", 320), ("PA", 980), ("A", 0), ("PA", 210), ("FA", 0), ("A", 0)
    ]:
        is_srv = flags == "SA" or payload_len == 980
        src = "142.250.190.78" if is_srv else "192.168.1.15"
        dst = "192.168.1.15" if is_srv else "142.250.190.78"
        sp = 443 if is_srv else 54321
        dp = 54321 if is_srv else 443
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=flags) / (b"X" * payload_len)
        p.time = t
        pkts.append(p)
        t += 0.04

    # 2. Normal DNS lookup
    p_dns_q = Ether() / IP(src="192.168.1.15", dst="8.8.8.8") / UDP(sport=51234, dport=53) / (b"D" * 48)
    p_dns_q.time = t
    pkts.append(p_dns_q)
    t += 0.02
    p_dns_r = Ether() / IP(src="8.8.8.8", dst="192.168.1.15") / UDP(sport=53, dport=51234) / (b"R" * 112)
    p_dns_r.time = t
    pkts.append(p_dns_r)
    t += 0.1

    # 3. PortScan from 185.220.101.42 across 28 ports
    for port in range(20, 48):
        p_syn = Ether() / IP(src="185.220.101.42", dst="192.168.1.15") / TCP(sport=44400 + port, dport=port, flags="S")
        p_syn.time = t
        pkts.append(p_syn)
        t += 0.004
        p_rst = Ether() / IP(src="192.168.1.15", dst="185.220.101.42") / TCP(sport=port, dport=44400 + port, flags="RA")
        p_rst.time = t
        pkts.append(p_rst)
        t += 0.004

    # 4. SYN Flood from 45.155.205.91 targeting port 80
    for i in range(90):
        p_flood = Ether() / IP(src="45.155.205.91", dst="192.168.1.15") / TCP(sport=30000 + i, dport=80, flags="S") / (b"F" * 16)
        p_flood.time = t
        pkts.append(p_flood)
        t += 0.002

    wrpcap(str(output_path), pkts)
    return output_path
