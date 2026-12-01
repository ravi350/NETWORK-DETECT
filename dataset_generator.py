"""Realistic network flow dataset generator for training and benchmarking AI-NIDS."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd

from nids.schema import ALL_FEATURES, map_port_to_service


def _clip_positive(arr: np.ndarray, low: float = 0.0) -> np.ndarray:
    return np.maximum(arr, low)


def _derive_rates(df: pd.DataFrame) -> pd.DataFrame:
    dur = np.maximum(df["duration_sec"].to_numpy(dtype=float), 0.005)
    total_bytes = df["src_bytes"].to_numpy(dtype=float) + df["dst_bytes"].to_numpy(dtype=float)
    pkts = np.maximum(df["packet_count"].to_numpy(dtype=float), 1.0)
    df["bytes_per_sec"] = np.round(total_bytes / dur, 3)
    df["packets_per_sec"] = np.round(pkts / dur, 3)
    df["avg_packet_size"] = np.round(np.clip(total_bytes / pkts, 40.0, 1500.0), 2)
    df["src_to_dst_ratio"] = np.round(
        (df["src_bytes"].to_numpy(dtype=float) + 1.0)
        / (df["dst_bytes"].to_numpy(dtype=float) + 1.0),
        4,
    )
    df["is_privileged_port"] = (df["dst_port"] < 1024).astype(int)
    df["inter_arrival_ms"] = np.round(np.clip((dur * 1000.0) / pkts, 0.05, 15000.0), 3)
    return df


def _generate_normal(n: int, rng: np.random.Generator) -> pd.DataFrame:
    protocols = rng.choice(["TCP", "UDP", "ICMP"], size=n, p=[0.74, 0.23, 0.03])
    ports = []
    flags = []
    for proto in protocols:
        if proto == "ICMP":
            ports.append(0)
            flags.append("ICMP_ECHO")
        elif proto == "UDP":
            ports.append(int(rng.choice([53, 123, 443, 5353, int(rng.integers(49152, 65000))], p=[0.45, 0.1, 0.2, 0.1, 0.15])))
            flags.append("UDP_STATELESS")
        else:
            p = int(rng.choice([80, 443, 22, 53, 8080, 3306, 5432, int(rng.integers(49152, 65000))], p=[0.18, 0.48, 0.05, 0.03, 0.08, 0.04, 0.04, 0.10]))
            ports.append(p)
            flags.append(str(rng.choice(["SF", "S1", "ACK_PSH"], p=[0.72, 0.12, 0.16])))

    duration = np.round(rng.lognormal(mean=-0.3, sigma=1.3, size=n).clip(0.01, 180.0), 4)
    pkt_count = np.round(rng.lognormal(mean=2.3, sigma=1.1, size=n).clip(2, 450)).astype(int)
    src_bytes = np.round(pkt_count * rng.uniform(70, 420, size=n)).astype(int)
    dst_bytes = np.round(pkt_count * rng.uniform(120, 950, size=n)).astype(int)

    df = pd.DataFrame({
        "protocol": protocols,
        "dst_port": ports,
        "service_group": [map_port_to_service(p, pr) for p, pr in zip(ports, protocols)],
        "tcp_flag_pattern": flags,
        "duration_sec": duration,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "packet_count": pkt_count,
        "packet_size_std": np.round(rng.uniform(18.0, 360.0, size=n), 2),
        "syn_ratio": np.round(np.where(protocols == "TCP", rng.beta(1.5, 8.0, size=n), 0.0), 4),
        "rst_ratio": np.round(np.where(protocols == "TCP", rng.beta(0.8, 18.0, size=n), 0.0), 4),
        "ack_ratio": np.round(np.where(protocols == "TCP", rng.beta(7.0, 2.0, size=n), 0.0), 4),
        "unique_dst_ports_window": rng.integers(1, 5, size=n),
        "conn_count_src_window": rng.integers(1, 18, size=n),
        "srv_count_window": rng.integers(1, 14, size=n),
        "failed_conn_ratio": np.round(rng.beta(0.7, 14.0, size=n), 4),
        "label": "Normal",
    })
    return _derive_rates(df)


def _generate_dos_ddos(n: int, rng: np.random.Generator) -> pd.DataFrame:
    protocols = rng.choice(["TCP", "UDP", "ICMP"], size=n, p=[0.66, 0.24, 0.10])
    ports = [
        0 if pr == "ICMP" else int(rng.choice([80, 443, 53, 8080, 3389], p=[0.35, 0.35, 0.12, 0.12, 0.06]))
        for pr in protocols
    ]
    flags = [
        "ICMP_FLOOD" if pr == "ICMP" else ("UDP_FLOOD" if pr == "UDP" else str(rng.choice(["S0", "SYN_FLOOD", "RST_FLOOD"], p=[0.42, 0.45, 0.13])))
        for pr in protocols
    ]
    duration = np.round(rng.lognormal(mean=-1.2, sigma=0.9, size=n).clip(0.01, 25.0), 4)
    pkt_count = np.round(rng.lognormal(mean=5.4, sigma=0.9, size=n).clip(45, 18000)).astype(int)
    src_bytes = np.round(pkt_count * rng.uniform(44, 180, size=n)).astype(int)
    # Victims mostly send small SYN-ACK or zero bytes back during floods
    dst_bytes = np.round(pkt_count * rng.uniform(0, 48, size=n) * rng.choice([0.0, 0.3, 1.0], size=n, p=[0.45, 0.35, 0.2])).astype(int)

    df = pd.DataFrame({
        "protocol": protocols,
        "dst_port": ports,
        "service_group": [map_port_to_service(p, pr) for p, pr in zip(ports, protocols)],
        "tcp_flag_pattern": flags,
        "duration_sec": duration,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "packet_count": pkt_count,
        "packet_size_std": np.round(rng.uniform(0.5, 38.0, size=n), 2),
        "syn_ratio": np.round(np.where(protocols == "TCP", rng.beta(8.5, 1.5, size=n), 0.0), 4),
        "rst_ratio": np.round(np.where(protocols == "TCP", rng.beta(2.2, 6.0, size=n), 0.0), 4),
        "ack_ratio": np.round(np.where(protocols == "TCP", rng.beta(1.2, 7.5, size=n), 0.0), 4),
        "unique_dst_ports_window": rng.integers(1, 4, size=n),
        "conn_count_src_window": rng.integers(40, 480, size=n),
        "srv_count_window": rng.integers(35, 450, size=n),
        "failed_conn_ratio": np.round(rng.beta(6.5, 2.0, size=n), 4),
        "label": "DoS_DDoS",
    })
    return _derive_rates(df)


def _generate_portscan(n: int, rng: np.random.Generator) -> pd.DataFrame:
    protocols = rng.choice(["TCP", "UDP"], size=n, p=[0.88, 0.12])
    ports = rng.integers(1, 10000, size=n)
    flags = [
        "UDP_STATELESS" if pr == "UDP" else str(rng.choice(["S0", "REJ", "RSTR", "SYN_SCAN"], p=[0.32, 0.34, 0.18, 0.16]))
        for pr in protocols
    ]
    duration = np.round(rng.uniform(0.005, 1.6, size=n), 4)
    pkt_count = rng.integers(1, 7, size=n)
    src_bytes = np.round(pkt_count * rng.uniform(40, 78, size=n)).astype(int)
    dst_bytes = np.round(rng.choice([0, 40, 60], size=n, p=[0.55, 0.30, 0.15])).astype(int)

    df = pd.DataFrame({
        "protocol": protocols,
        "dst_port": ports,
        "service_group": [map_port_to_service(int(p), pr) for p, pr in zip(ports, protocols)],
        "tcp_flag_pattern": flags,
        "duration_sec": duration,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "packet_count": pkt_count,
        "packet_size_std": np.round(rng.uniform(0.0, 14.0, size=n), 2),
        "syn_ratio": np.round(np.where(protocols == "TCP", rng.beta(7.0, 2.0, size=n), 0.0), 4),
        "rst_ratio": np.round(np.where(protocols == "TCP", rng.beta(5.0, 2.5, size=n), 0.0), 4),
        "ack_ratio": np.round(np.where(protocols == "TCP", rng.beta(1.0, 8.0, size=n), 0.0), 4),
        "unique_dst_ports_window": rng.integers(12, 220, size=n),
        "conn_count_src_window": rng.integers(18, 240, size=n),
        "srv_count_window": rng.integers(1, 6, size=n),
        "failed_conn_ratio": np.round(rng.beta(8.0, 1.5, size=n), 4),
        "label": "PortScan",
    })
    return _derive_rates(df)


def _generate_bruteforce(n: int, rng: np.random.Generator) -> pd.DataFrame:
    protocols = np.array(["TCP"] * n)
    ports = rng.choice([22, 3389, 21, 445, 80, 443, 3306], size=n, p=[0.34, 0.25, 0.12, 0.08, 0.09, 0.07, 0.05])
    flags = rng.choice(["SF", "REJ", "RSTO", "S1"], size=n, p=[0.35, 0.28, 0.22, 0.15])
    duration = np.round(rng.uniform(0.25, 8.5, size=n), 4)
    pkt_count = rng.integers(8, 38, size=n)
    src_bytes = np.round(pkt_count * rng.uniform(95, 230, size=n)).astype(int)
    dst_bytes = np.round(pkt_count * rng.uniform(70, 185, size=n)).astype(int)

    df = pd.DataFrame({
        "protocol": protocols,
        "dst_port": ports,
        "service_group": [map_port_to_service(int(p), "TCP") for p in ports],
        "tcp_flag_pattern": flags,
        "duration_sec": duration,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "packet_count": pkt_count,
        "packet_size_std": np.round(rng.uniform(22.0, 95.0, size=n), 2),
        "syn_ratio": np.round(rng.beta(2.5, 6.0, size=n), 4),
        "rst_ratio": np.round(rng.beta(3.8, 3.5, size=n), 4),
        "ack_ratio": np.round(rng.beta(5.0, 2.5, size=n), 4),
        "unique_dst_ports_window": rng.integers(1, 3, size=n),
        "conn_count_src_window": rng.integers(16, 110, size=n),
        "srv_count_window": rng.integers(14, 105, size=n),
        "failed_conn_ratio": np.round(rng.beta(5.5, 2.5, size=n), 4),
        "label": "BruteForce",
    })
    return _derive_rates(df)


def _generate_exfiltration(n: int, rng: np.random.Generator) -> pd.DataFrame:
    protocols = rng.choice(["TCP", "UDP"], size=n, p=[0.85, 0.15])
    ports = rng.choice([443, 8443, 53, 22, 8080, 9001, 4444], size=n, p=[0.32, 0.15, 0.18, 0.10, 0.10, 0.08, 0.07])
    flags = [
        "UDP_STATELESS" if pr == "UDP" else str(rng.choice(["SF", "ACK_PSH"], p=[0.55, 0.45]))
        for pr in protocols
    ]
    duration = np.round(rng.lognormal(mean=2.6, sigma=0.9, size=n).clip(4.0, 600.0), 4)
    pkt_count = np.round(rng.lognormal(mean=5.0, sigma=0.85, size=n).clip(40, 12000)).astype(int)
    # Heavily outbound-skewed traffic (src_bytes >> dst_bytes)
    src_bytes = np.round(pkt_count * rng.uniform(750, 1420, size=n)).astype(int)
    dst_bytes = np.round(pkt_count * rng.uniform(35, 130, size=n)).astype(int)

    df = pd.DataFrame({
        "protocol": protocols,
        "dst_port": ports,
        "service_group": [map_port_to_service(int(p), pr) for p, pr in zip(ports, protocols)],
        "tcp_flag_pattern": flags,
        "duration_sec": duration,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "packet_count": pkt_count,
        "packet_size_std": np.round(rng.uniform(80.0, 420.0, size=n), 2),
        "syn_ratio": np.round(np.where(protocols == "TCP", rng.beta(1.2, 12.0, size=n), 0.0), 4),
        "rst_ratio": np.round(np.where(protocols == "TCP", rng.beta(0.8, 15.0, size=n), 0.0), 4),
        "ack_ratio": np.round(np.where(protocols == "TCP", rng.beta(8.0, 1.5, size=n), 0.0), 4),
        "unique_dst_ports_window": rng.integers(1, 3, size=n),
        "conn_count_src_window": rng.integers(1, 14, size=n),
        "srv_count_window": rng.integers(1, 12, size=n),
        "failed_conn_ratio": np.round(rng.beta(0.7, 16.0, size=n), 4),
        "label": "Exfiltration",
    })
    return _derive_rates(df)


def _generate_web_exploit(n: int, rng: np.random.Generator) -> pd.DataFrame:
    protocols = np.array(["TCP"] * n)
    ports = rng.choice([80, 443, 8080, 8000, 8443], size=n, p=[0.35, 0.30, 0.18, 0.09, 0.08])
    flags = rng.choice(["SF", "ACK_PSH", "RSTO", "REJ"], size=n, p=[0.42, 0.30, 0.18, 0.10])
    duration = np.round(rng.uniform(0.15, 14.0, size=n), 4)
    pkt_count = rng.integers(10, 85, size=n)
    # Larger HTTP request payloads (SQLi/XSS/command injection) and mixed responses
    src_bytes = np.round(pkt_count * rng.uniform(380, 960, size=n)).astype(int)
    dst_bytes = np.round(pkt_count * rng.uniform(180, 620, size=n)).astype(int)

    df = pd.DataFrame({
        "protocol": protocols,
        "dst_port": ports,
        "service_group": [map_port_to_service(int(p), "TCP") for p in ports],
        "tcp_flag_pattern": flags,
        "duration_sec": duration,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "packet_count": pkt_count,
        "packet_size_std": np.round(rng.uniform(210.0, 560.0, size=n), 2),
        "syn_ratio": np.round(rng.beta(2.0, 6.5, size=n), 4),
        "rst_ratio": np.round(rng.beta(3.0, 4.5, size=n), 4),
        "ack_ratio": np.round(rng.beta(6.0, 2.2, size=n), 4),
        "unique_dst_ports_window": rng.integers(1, 4, size=n),
        "conn_count_src_window": rng.integers(10, 65, size=n),
        "srv_count_window": rng.integers(9, 60, size=n),
        "failed_conn_ratio": np.round(rng.beta(3.2, 4.5, size=n), 4),
        "label": "WebExploit",
    })
    return _derive_rates(df)


def generate_dataset(
    total_samples: int = 18000,
    seed: int = 42,
    inject_dirty_rows: bool = True,
    output_path: Optional[Path] = None,
) -> pd.DataFrame:
    """Generate a realistic multi-class network intrusion dataset.

    Class proportions reflect realistic SOC baselines (~45% Normal, 55% split across 5 attack families)
    and optionally inject a small fraction of missing/malformed rows to exercise data cleaning.
    """
    rng = np.random.default_rng(seed)

    counts = {
        "Normal": int(total_samples * 0.45),
        "DoS_DDoS": int(total_samples * 0.16),
        "PortScan": int(total_samples * 0.13),
        "BruteForce": int(total_samples * 0.10),
        "Exfiltration": int(total_samples * 0.08),
        "WebExploit": total_samples
        - (
            int(total_samples * 0.45)
            + int(total_samples * 0.16)
            + int(total_samples * 0.13)
            + int(total_samples * 0.10)
            + int(total_samples * 0.08)
        ),
    }

    frames = [
        _generate_normal(counts["Normal"], rng),
        _generate_dos_ddos(counts["DoS_DDoS"], rng),
        _generate_portscan(counts["PortScan"], rng),
        _generate_bruteforce(counts["BruteForce"], rng),
        _generate_exfiltration(counts["Exfiltration"], rng),
        _generate_web_exploit(counts["WebExploit"], rng),
    ]
    df = pd.concat(frames, ignore_index=True)

    # Shuffle deterministically
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)

    # Inject realistic boundary/stealth variance across ~8% of traffic (e.g., slow-and-low scans,
    # heavy legitimate uploads resembling exfiltration, noisy legitimate web retries)
    n_noisy = int(len(df) * 0.08)
    noisy_idx = rng.choice(df.index, size=n_noisy, replace=False)
    for col, scale in [
        ("syn_ratio", 0.16),
        ("rst_ratio", 0.14),
        ("ack_ratio", 0.15),
        ("failed_conn_ratio", 0.16),
    ]:
        df.loc[noisy_idx, col] = np.clip(
            df.loc[noisy_idx, col] + rng.normal(0.0, scale, size=n_noisy), 0.0, 1.0
        ).round(4)

    df.loc[noisy_idx, "packet_size_std"] = np.clip(
        df.loc[noisy_idx, "packet_size_std"] * rng.uniform(0.5, 2.2, size=n_noisy), 1.0, 600.0
    ).round(2)
    df.loc[noisy_idx, "conn_count_src_window"] = np.maximum(
        1,
        (df.loc[noisy_idx, "conn_count_src_window"] * rng.uniform(0.35, 2.4, size=n_noisy)).astype(int),
    )
    df.loc[noisy_idx, "unique_dst_ports_window"] = np.maximum(
        1,
        (df.loc[noisy_idx, "unique_dst_ports_window"] * rng.uniform(0.25, 2.2, size=n_noisy)).astype(int),
    )
    df = _derive_rates(df)

    if inject_dirty_rows:
        # Inject ~0.8% realistic missing numeric values (to be imputed after train/test split)
        n_missing = max(10, int(len(df) * 0.008))
        miss_idx = rng.choice(df.index, size=n_missing, replace=False)
        for idx in miss_idx[: n_missing // 2]:
            df.loc[idx, "packet_size_std"] = np.nan
        for idx in miss_idx[n_missing // 2 :]:
            df.loc[idx, "inter_arrival_ms"] = np.nan

        # Inject a handful of invalid / unlabeled rows to exercise schema validation
        invalid_rows = pd.DataFrame([
            {**df.iloc[0].to_dict(), "duration_sec": -5.0, "label": "Normal"},
            {**df.iloc[1].to_dict(), "packet_count": 0, "label": "PortScan"},
            {**df.iloc[2].to_dict(), "label": np.nan},
            {**df.iloc[3].to_dict(), "dst_port": 99999, "label": "DoS_DDoS"},
        ])
        df = pd.concat([df, invalid_rows], ignore_index=True)

    ordered_cols = ALL_FEATURES + ["label"]
    df = df[ordered_cols]

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(output_path, index=False)

    return df
