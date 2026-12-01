# Copyright (c) 2026 NewtWOHRK DIHTEKSHN. Licensed under the MIT License.
"""FastAPI backend, WebSocket telemetry stream, and hardened desktop launcher for NewtWOHRK DIHTEKSHN."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import webbrowser
from collections import Counter, deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Literal, Optional, Set

import uvicorn
from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from nids import __app_name__, __copyright__, __license__, __version__
from nids.detector import IntrusionDetector
from nids.live_monitor import LiveNetworkMonitor, check_raw_sniffer_capability
from nids.paths import data_dir, exports_dir, models_dir, static_dir
from nids.pcap_analyzer import create_sample_pcap, extract_flows_from_pcap, load_flows_from_csv
from nids.security import (
    ALLOWED_CAPTURE_EXTENSIONS,
    MAX_UPLOAD_BYTES,
    SessionSecurityManager,
    SlidingWindowRateLimiter,
    html_escape,
    sanitize_csv_cell,
    sanitize_filename,
    sanitize_reason,
    validate_ip_address,
)
from nids.simulator import simulate_attack_flows

ScenarioName = Literal[
    "Normal",
    "PortScan",
    "DoS_DDoS",
    "BruteForce",
    "Exfiltration",
    "WebExploit",
    "MixedBurst",
]


class SimulationRequest(BaseModel):
    scenario: ScenarioName = "PortScan"
    count: int = Field(default=8, ge=1, le=50)


class BlockIPRequest(BaseModel):
    ip: str = Field(min_length=1, max_length=64)
    reason: str = Field(default="Flagged by NewtWOHRK DIHTEKSHN", max_length=160)


class NIDSState:
    """Thread-safe application state shared across API routes, monitor thread, and WebSockets."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.security = SessionSecurityManager()
        self.rate_limiter = SlidingWindowRateLimiter(max_requests=40, window_seconds=60.0)
        self.detector = IntrusionDetector()
        self.events: Deque[Dict[str, Any]] = deque(maxlen=500)
        self.blocked_ips: Dict[str, Dict[str, Any]] = {}
        self.class_counts: Counter = Counter()
        self.total_flows_analyzed = 0
        self.total_threats_detected = 0
        self.ws_clients: Set[WebSocket] = set()
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.monitor = LiveNetworkMonitor(on_flows=self._on_live_flows, poll_interval=2.0)

    def _on_live_flows(self, flows: List[Dict[str, Any]]) -> None:
        if not self.detector.is_ready:
            return
        scored = self.detector.predict_flows(flows, source_mode="live")
        self.ingest_events(scored)

    def ingest_events(self, events: List[Dict[str, Any]]) -> None:
        if not events:
            return
        with self.lock:
            for ev in events:
                self.events.appendleft(ev)
                self.total_flows_analyzed += 1
                self.class_counts[ev["prediction"]] += 1
                if ev["is_threat"]:
                    self.total_threats_detected += 1
        self._schedule_broadcast({"type": "events", "events": events, "summary": self.get_summary()})

    def _schedule_broadcast(self, payload: Dict[str, Any]) -> None:
        if self.loop and self.loop.is_running() and self.ws_clients:
            asyncio.run_coroutine_threadsafe(self._broadcast(payload), self.loop)

    async def _broadcast(self, payload: Dict[str, Any]) -> None:
        dead: List[WebSocket] = []
        text = json.dumps(payload)
        for ws in list(self.ws_clients):
            try:
                await ws.send_text(text)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.ws_clients.discard(ws)

    def get_summary(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "app_name": __app_name__,
                "version": __version__,
                "copyright": __copyright__,
                "license": __license__,
                "security": {
                    "csrf_protected": True,
                    "dns_rebinding_guard": True,
                    "strict_csp": True,
                    "localhost_only": True,
                },
                "model": self.detector.model_info,
                "telemetry": self.monitor.snapshot_telemetry(),
                "total_flows_analyzed": self.total_flows_analyzed,
                "total_threats_detected": self.total_threats_detected,
                "class_counts": dict(self.class_counts),
                "blocked_ips": list(self.blocked_ips.values()),
                "recent_events": list(self.events)[:120],
            }


state = NIDSState()


def require_auth(
    x_nids_token: Optional[str] = Header(default=None, alias="X-NIDS-Token"),
    token: Optional[str] = Query(default=None),
) -> None:
    """Enforce per-session token on API routes to prevent unauthorized access and CSRF."""
    candidate = x_nids_token or token
    if not state.security.verify_token(candidate):
        raise HTTPException(status_code=401, detail="Unauthorized: missing or invalid session token.")


def require_rate_limit(request: Request) -> None:
    client_host = request.client.host if request.client else "local"
    if not state.rate_limiter.allow(client_host):
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Please wait before retrying.")


def create_app() -> FastAPI:
    app = FastAPI(
        title=__app_name__,
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def security_headers_and_host_guard(request: Request, call_next: Any) -> Response:
        # Block DNS rebinding attempts via Host header validation
        if not state.security.is_allowed_host(request.headers.get("host")):
            return JSONResponse({"detail": "Forbidden host header."}, status_code=403)

        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "connect-src 'self' ws: wss:; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if request.url.path.startswith("/api/") or request.url.path == "/":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.on_event("startup")
    async def _on_startup() -> None:
        state.loop = asyncio.get_running_loop()
        sample_pcap = data_dir() / "sample_mixed_traffic.pcap"
        if not sample_pcap.exists():
            try:
                create_sample_pcap(sample_pcap)
            except Exception:
                pass
        state.monitor.start()

        async def _heartbeat() -> None:
            while True:
                await asyncio.sleep(2.0)
                if state.ws_clients:
                    await state._broadcast(
                        {"type": "telemetry", "telemetry": state.monitor.snapshot_telemetry()}
                    )

        asyncio.create_task(_heartbeat())

    @app.on_event("shutdown")
    async def _on_shutdown() -> None:
        state.monitor.stop()

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        raw_html = (static_dir() / "index.html").read_text(encoding="utf-8")
        token_meta = f'<meta name="nids-token" content="{html_escape(state.security.api_token)}" />'
        rendered = raw_html.replace("<!-- NIDS_TOKEN_META -->", token_meta)
        return HTMLResponse(content=rendered)

    @app.get("/api/status", dependencies=[Depends(require_auth)])
    async def api_status() -> JSONResponse:
        return JSONResponse(state.get_summary())

    @app.post("/api/monitor/start", dependencies=[Depends(require_auth)])
    async def api_monitor_start() -> JSONResponse:
        state.monitor.start()
        return JSONResponse({"status": "started", "telemetry": state.monitor.snapshot_telemetry()})

    @app.post("/api/monitor/stop", dependencies=[Depends(require_auth)])
    async def api_monitor_stop() -> JSONResponse:
        state.monitor.stop()
        return JSONResponse({"status": "stopped", "telemetry": state.monitor.snapshot_telemetry()})

    @app.post("/api/simulate", dependencies=[Depends(require_auth), Depends(require_rate_limit)])
    async def api_simulate(req: SimulationRequest) -> JSONResponse:
        if not state.detector.is_ready:
            raise HTTPException(status_code=503, detail="AI model is not loaded.")
        if req.scenario == "MixedBurst":
            flows: List[Dict[str, Any]] = []
            for sc in ["Normal", "PortScan", "DoS_DDoS", "BruteForce", "Exfiltration", "WebExploit"]:
                flows.extend(simulate_attack_flows(sc, count=max(2, req.count // 3)))
        else:
            flows = simulate_attack_flows(req.scenario, count=req.count)
        events = state.detector.predict_flows(flows, source_mode="simulation")
        state.ingest_events(events)
        return JSONResponse({"count": len(events), "events": events})

    @app.post("/api/analyze/sample-pcap", dependencies=[Depends(require_auth), Depends(require_rate_limit)])
    async def api_analyze_sample_pcap() -> JSONResponse:
        if not state.detector.is_ready:
            raise HTTPException(status_code=503, detail="AI model is not loaded.")
        sample_pcap = data_dir() / "sample_mixed_traffic.pcap"
        if not sample_pcap.exists():
            create_sample_pcap(sample_pcap)
        flows = extract_flows_from_pcap(sample_pcap)
        events = state.detector.predict_flows(flows, source_mode="pcap:sample_mixed_traffic.pcap")
        state.ingest_events(events)
        threats = sum(1 for e in events if e["is_threat"])
        return JSONResponse({
            "filename": "sample_mixed_traffic.pcap",
            "flows_extracted": len(events),
            "threats_detected": threats,
            "events": events,
        })

    @app.post("/api/analyze/upload", dependencies=[Depends(require_auth), Depends(require_rate_limit)])
    async def api_analyze_upload(file: UploadFile = File(...)) -> JSONResponse:
        if not state.detector.is_ready:
            raise HTTPException(status_code=503, detail="AI model is not loaded.")

        safe_name = sanitize_filename(file.filename)
        suffix = Path(safe_name).suffix.lower()
        if suffix not in ALLOWED_CAPTURE_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail="Unsupported file type. Upload a .pcap, .pcapng, .cap, or .csv network flow file.",
            )

        total_read = 0
        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                tmp_path = Path(tmp.name)
                while True:
                    chunk = await file.read(1024 * 256)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > MAX_UPLOAD_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail=f"Upload exceeds maximum allowed size ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB).",
                        )
                    tmp.write(chunk)

            if suffix == ".csv":
                flows = load_flows_from_csv(tmp_path)
            else:
                flows = extract_flows_from_pcap(tmp_path)
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Failed to parse {safe_name}: {exc}") from exc
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

        if not flows:
            return JSONResponse({
                "filename": safe_name,
                "flows_extracted": 0,
                "threats_detected": 0,
                "events": [],
            })

        events = state.detector.predict_flows(flows, source_mode=f"upload:{safe_name}")
        state.ingest_events(events)
        threats = sum(1 for e in events if e["is_threat"])
        return JSONResponse({
            "filename": safe_name,
            "flows_extracted": len(events),
            "threats_detected": threats,
            "events": events,
        })

    @app.get("/api/model/report", dependencies=[Depends(require_auth)])
    async def api_model_report() -> JSONResponse:
        report_path = models_dir() / "evaluation_report.json"
        if not report_path.exists():
            raise HTTPException(status_code=404, detail="Evaluation report not found.")
        data = json.loads(report_path.read_text(encoding="utf-8"))
        return JSONResponse(data)

    @app.get("/api/blocklist", dependencies=[Depends(require_auth)])
    async def api_get_blocklist() -> JSONResponse:
        with state.lock:
            return JSONResponse({"blocked_ips": list(state.blocked_ips.values())})

    @app.post("/api/blocklist/add", dependencies=[Depends(require_auth)])
    async def api_add_blocklist(req: BlockIPRequest) -> JSONResponse:
        try:
            normalized_ip = validate_ip_address(req.ip)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid IPv4/IPv6 address: {exc}") from exc

        safe_reason = sanitize_reason(req.reason)
        entry = {
            "ip": normalized_ip,
            "reason": safe_reason,
            "blocked_at": time.time(),
            "firewall_cmd": f'netsh advfirewall firewall add rule name="NewtWOHRK DIHTEKSHN Block {normalized_ip}" dir=in action=block remoteip={normalized_ip}',
        }
        with state.lock:
            state.blocked_ips[normalized_ip] = entry
        state._schedule_broadcast({"type": "blocklist", "blocked_ips": list(state.blocked_ips.values())})
        return JSONResponse(entry)

    @app.post("/api/blocklist/remove", dependencies=[Depends(require_auth)])
    async def api_remove_blocklist(req: BlockIPRequest) -> JSONResponse:
        try:
            normalized_ip = validate_ip_address(req.ip)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid IPv4/IPv6 address: {exc}") from exc

        with state.lock:
            state.blocked_ips.pop(normalized_ip, None)
        state._schedule_broadcast({"type": "blocklist", "blocked_ips": list(state.blocked_ips.values())})
        return JSONResponse({"removed": normalized_ip})

    @app.post("/api/events/clear", dependencies=[Depends(require_auth)])
    async def api_clear_events() -> JSONResponse:
        with state.lock:
            state.events.clear()
            state.class_counts.clear()
            state.total_flows_analyzed = 0
            state.total_threats_detected = 0
        return JSONResponse({"cleared": True})

    @app.get("/api/export/report", dependencies=[Depends(require_auth)])
    async def api_export_report(fmt: str = Query("html", pattern="^(html|json|csv)$")) -> Response:
        summary = state.get_summary()
        events = list(state.events)
        stamp = time.strftime("%Y%m%d_%H%M%S")

        if fmt == "json":
            payload = json.dumps({"generated_at": stamp, **summary}, indent=2)
            out_file = exports_dir() / f"newtwohrk_dihtekshn_report_{stamp}.json"
            out_file.write_text(payload, encoding="utf-8")
            return Response(
                content=payload,
                media_type="application/json",
                headers={"Content-Disposition": f'attachment; filename="newtwohrk_dihtekshn_report_{stamp}.json"'},
            )

        if fmt == "csv":
            import csv
            import io

            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow([
                "id", "timestamp", "source_mode", "src_ip", "src_port", "dst_ip", "dst_port",
                "protocol", "process_name", "prediction", "severity", "confidence", "anomaly_score",
                "packet_count", "bytes_per_sec",
            ])
            for ev in events:
                writer.writerow([
                    sanitize_csv_cell(ev["id"]),
                    ev["timestamp"],
                    sanitize_csv_cell(ev["source_mode"]),
                    sanitize_csv_cell(ev["src_ip"]),
                    ev["src_port"],
                    sanitize_csv_cell(ev["dst_ip"]),
                    ev["dst_port"],
                    sanitize_csv_cell(ev["protocol"]),
                    sanitize_csv_cell(ev["process_name"]),
                    sanitize_csv_cell(ev["prediction"]),
                    sanitize_csv_cell(ev["severity"]),
                    ev["confidence"],
                    ev["anomaly_score"],
                    ev["metrics"]["packet_count"],
                    ev["metrics"]["bytes_per_sec"],
                ])
            csv_text = buf.getvalue()
            return Response(
                content=csv_text,
                media_type="text/csv",
                headers={"Content-Disposition": f'attachment; filename="newtwohrk_dihtekshn_events_{stamp}.csv"'},
            )

        # Self-contained HTML SOC Incident Report (all dynamic fields HTML-escaped)
        threats = [e for e in events if e["is_threat"]]
        rows_html = "".join(
            f"<tr><td>{time.strftime('%H:%M:%S', time.localtime(e['timestamp']))}</td>"
            f"<td><b>{html_escape(e['prediction'])}</b></td><td>{html_escape(e['severity'])}</td>"
            f"<td>{html_escape(e['src_ip'])}:{int(e['src_port'])} &rarr; {html_escape(e['dst_ip'])}:{int(e['dst_port'])}</td>"
            f"<td>{html_escape(e['protocol'])}</td><td>{e['confidence']*100:.1f}%</td>"
            f"<td>{e['anomaly_score']:.2f}</td></tr>"
            for e in threats[:100]
        ) or "<tr><td colspan='7'>No intrusions recorded in current session.</td></tr>"

        model_name = html_escape(summary["model"].get("best_model_name", "Unknown"))
        mode_name = html_escape(summary["telemetry"]["capability"]["mode"])
        copyright_text = html_escape(__copyright__)
        html_doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>NewtWOHRK DIHTEKSHN Report ({stamp})</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#030605;color:#ecfdf5;margin:32px;}}
h1{{color:#4ade80;}} .grid{{display:flex;gap:16px;margin:20px 0;}}
.card{{background:rgba(10,20,15,0.8);border:1px solid rgba(34,197,94,0.28);border-radius:12px;padding:16px;min-width:160px;}}
table{{width:100%;border-collapse:collapse;margin-top:16px;font-size:13px;}}
th,td{{border-bottom:1px solid rgba(34,197,94,0.16);padding:10px;text-align:left;}}
th{{background:rgba(14,28,21,0.9);color:#86efac;}}
footer{{margin-top:28px;font-size:12px;color:#86a895;border-top:1px solid rgba(34,197,94,0.18);padding-top:12px;}}
</style></head><body>
<h1>NewtWOHRK DIHTEKSHN &mdash; SOC Incident &amp; Telemetry Report</h1>
<p>Generated: {time.strftime('%Y-%m-%d %H:%M:%S')} | Model: {model_name} | Mode: {mode_name}</p>
<div class="grid">
  <div class="card"><div>Total Flows Scored</div><h2>{int(summary['total_flows_analyzed'])}</h2></div>
  <div class="card"><div>Intrusions Detected</div><h2>{int(summary['total_threats_detected'])}</h2></div>
  <div class="card"><div>Blocked IPs</div><h2>{len(summary['blocked_ips'])}</h2></div>
</div>
<h2>Detected Intrusions &amp; Anomalies</h2>
<table><thead><tr><th>Time</th><th>Threat Class</th><th>Severity</th><th>Flow</th><th>Proto</th><th>Confidence</th><th>Anomaly</th></tr></thead>
<tbody>{rows_html}</tbody></table>
<footer>{copyright_text} &bull; MIT License</footer>
</body></html>"""
        return Response(
            content=html_doc,
            media_type="text/html",
            headers={"Content-Disposition": f'attachment; filename="newtwohrk_dihtekshn_report_{stamp}.html"'},
        )

    @app.websocket("/ws/telemetry")
    async def ws_telemetry(websocket: WebSocket, token: Optional[str] = Query(default=None)) -> None:
        if not state.security.is_allowed_host(websocket.headers.get("host")) or not state.security.verify_token(token):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        state.ws_clients.add(websocket)
        try:
            await websocket.send_text(json.dumps({"type": "init", "summary": state.get_summary()}))
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            state.ws_clients.discard(websocket)
        except Exception:
            state.ws_clients.discard(websocket)

    app.mount("/models-assets", StaticFiles(directory=str(models_dir()), html=False), name="models_assets")
    app.mount("/static", StaticFiles(directory=str(static_dir()), html=False), name="static")
    return app


def _find_free_port(preferred: int = 8765) -> int:
    for port in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    return preferred


def _open_desktop_window(url: str) -> None:
    """Open the SOC dashboard as an app-style window (Edge/Chrome --app) or fallback browser."""
    time.sleep(1.1)
    edge_paths = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    for browser in edge_paths:
        if os.path.exists(browser):
            try:
                subprocess.Popen([browser, f"--app={url}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return
            except Exception:
                pass
    webbrowser.open(url)


def main() -> None:
    parser = argparse.ArgumentParser(description="NewtWOHRK DIHTEKSHN Desktop & Web SOC")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    # Enforce loopback binding unless explicitly overridden intentionally
    host = args.host
    port = args.port or _find_free_port(8765)
    url = f"http://{host}:{port}"
    print("============================================================")
    print(f"  {__app_name__} v{__version__}")
    print(f"  {__copyright__} ({__license__} License)")
    print(f"  SOC Dashboard URL : {url}")
    print(f"  Security          : Session Token + Strict CSP + Localhost Guard")
    print(f"  Telemetry Mode    : {check_raw_sniffer_capability()['mode']}")
    print("============================================================")

    if not args.no_browser:
        threading.Thread(target=_open_desktop_window, args=(url,), daemon=True).start()

    app = create_app()
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
