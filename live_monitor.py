"""Live Windows host network telemetry and connection flow monitor."""

from __future__ import annotations

import socket
import threading
import time
from collections import defaultdict, deque
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

import psutil

from nids.schema import map_port_to_service


def check_raw_sniffer_capability() -> Dict[str, Any]:
    """Check whether Npcap / raw packet sniffing is available on this Windows host."""
    import os

    npcap_exists = os.path.exists(r"C:\Windows\System32\Npcap") or os.path.exists(
        r"C:\Program Files\Npcap"
    )
    return {
        "os_telemetry_available": True,
        "npcap_installed": npcap_exists,
        "mode": "Live OS Connection & Interface Telemetry"
        + (" + Npcap Ready" if npcap_exists else " (Npcap not detected; using socket/flow telemetry)"),
    }


class LiveNetworkMonitor:
    """Polls live OS sockets and NIC counters to emit real-time AI-ready network flows."""

    def __init__(
        self,
        on_flows: Callable[[List[Dict[str, Any]]], None],
        poll_interval: float = 2.0,
    ) -> None:
        self._on_flows = on_flows
        self._poll_interval = poll_interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

        self._prev_io = psutil.net_io_counters()
        self._prev_io_ts = time.time()
        self._seen_flows: Dict[Tuple[str, int, str, int, str], float] = {}
        self._proc_cache: Dict[int, str] = {}
        self._recent_window: Deque[Tuple[float, str, int, str, str]] = deque(maxlen=400)

        self.total_bytes_recv = 0
        self.total_bytes_sent = 0
        self.current_bps_in = 0.0
        self.current_bps_out = 0.0
        self.current_pps = 0.0
        self.active_connections_count = 0

    def _get_process_name(self, pid: Optional[int]) -> str:
        if not pid:
            return "system"
        if pid in self._proc_cache:
            return self._proc_cache[pid]
        try:
            name = psutil.Process(pid).name()
            self._proc_cache[pid] = name
            return name
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return f"pid:{pid}"

    def snapshot_telemetry(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "active_connections": self.active_connections_count,
                "bps_in": round(self.current_bps_in, 1),
                "bps_out": round(self.current_bps_out, 1),
                "pps": round(self.current_pps, 1),
                "total_bytes_recv": self.total_bytes_recv,
                "total_bytes_sent": self.total_bytes_sent,
                "capability": check_raw_sniffer_capability(),
            }

    def start(self) -> None:
        with self._lock:
            if self._running:
                return
            self._running = True
            self._prev_io = psutil.net_io_counters()
            self._prev_io_ts = time.time()
            self._thread = threading.Thread(target=self._run_loop, daemon=True, name="LiveNIDSMonitor")
            self._thread.start()

    def stop(self) -> None:
        with self._lock:
            self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def _poll_once(self) -> List[Dict[str, Any]]:
        now = time.time()
        io_now = psutil.net_io_counters()
        dt = max(now - self._prev_io_ts, 0.2)

        d_sent = max(0, io_now.bytes_sent - self._prev_io.bytes_sent)
        d_recv = max(0, io_now.bytes_recv - self._prev_io.bytes_recv)
        d_pkts = max(0, (io_now.packets_sent + io_now.packets_recv) - (self._prev_io.packets_sent + self._prev_io.packets_recv))

        self._prev_io = io_now
        self._prev_io_ts = now

        with self._lock:
            self.total_bytes_sent = int(io_now.bytes_sent)
            self.total_bytes_recv = int(io_now.bytes_recv)
            self.current_bps_out = d_sent / dt
            self.current_bps_in = d_recv / dt
            self.current_pps = d_pkts / dt

        try:
            conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            conns = []

        remote_conns = [c for c in conns if c.raddr and c.laddr]
        with self._lock:
            self.active_connections_count = len(remote_conns)

        # Prune sliding window older than 30 seconds
        while self._recent_window and (now - self._recent_window[0][0]) > 30.0:
            self._recent_window.popleft()

        # Estimate bytes/packets slice per active connection
        n_active = max(len(remote_conns), 1)
        avg_out_slice = max(120, int(d_sent / n_active))
        avg_in_slice = max(180, int(d_recv / n_active))
        avg_pkts_slice = max(2, int(d_pkts / n_active))

        emitted: List[Dict[str, Any]] = []
        # Emit flows for newly seen or recently active remote connections (cap per tick)
        for c in remote_conns[:25]:
            l_ip, l_port = c.laddr.ip, int(c.laddr.port)
            r_ip, r_port = c.raddr.ip, int(c.raddr.port)
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            status = str(getattr(c, "status", "NONE"))

            # Determine flow orientation: remote service port vs local listening port
            if r_port <= 1024 or (l_port >= 32768 and r_port < l_port):
                src_ip, src_port, dst_ip, dst_port = l_ip, l_port, r_ip, r_port
            else:
                src_ip, src_port, dst_ip, dst_port = r_ip, r_port, l_ip, l_port

            key = (src_ip, src_port, dst_ip, dst_port, proto)
            first_seen = self._seen_flows.get(key)
            if first_seen is not None and (now - first_seen) < 10.0:
                # Avoid flooding UI with identical established socket every 2s
                continue
            self._seen_flows[key] = now

            srv = map_port_to_service(dst_port, proto)
            self._recent_window.append((now, src_ip, dst_port, srv, status))

            # Sliding-window aggregates for src_ip
            src_entries = [e for e in self._recent_window if e[1] == src_ip]
            unique_ports = len({e[2] for e in src_entries})
            conn_cnt = len(src_entries)
            srv_cnt = sum(1 for e in src_entries if e[3] == srv)
            failed_cnt = sum(1 for e in src_entries if e[4] in ("SYN_SENT", "SYN_RECV", "CLOSE_WAIT"))

            if proto == "UDP":
                syn_r, rst_r, ack_r, flag_pat = 0.0, 0.0, 0.0, "UDP_STATELESS"
            elif status in ("SYN_SENT", "SYN_RECV"):
                syn_r, rst_r, ack_r, flag_pat = 0.85, 0.1, 0.15, "S0"
            elif status in ("CLOSE_WAIT", "TIME_WAIT"):
                syn_r, rst_r, ack_r, flag_pat = 0.1, 0.25, 0.75, "SF"
            else:
                syn_r, rst_r, ack_r, flag_pat = 0.08, 0.01, 0.88, "SF"

            emitted.append({
                "timestamp": now,
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": proto,
                "service_group": srv,
                "tcp_flag_pattern": flag_pat,
                "duration_sec": round(dt, 3),
                "src_bytes": avg_out_slice,
                "dst_bytes": avg_in_slice,
                "packet_count": avg_pkts_slice,
                "packet_size_std": 95.0,
                "syn_ratio": syn_r,
                "rst_ratio": rst_r,
                "ack_ratio": ack_r,
                "unique_dst_ports_window": max(1, unique_ports),
                "conn_count_src_window": max(1, conn_cnt),
                "srv_count_window": max(1, srv_cnt),
                "failed_conn_ratio": round(failed_cnt / max(conn_cnt, 1), 4),
                "process_name": self._get_process_name(c.pid),
            })

        # Keep _seen_flows bounded
        if len(self._seen_flows) > 2000:
            cutoff = now - 60.0
            self._seen_flows = {k: v for k, v in self._seen_flows.items() if v > cutoff}

        return emitted

    def _run_loop(self) -> None:
        while self._running:
            try:
                flows = self._poll_once()
                if flows:
                    self._on_flows(flows)
            except Exception:
                pass
            time.sleep(self._poll_interval)
