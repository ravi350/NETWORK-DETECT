// Copyright (c) 2026 NewtWOHRK DIHTEKSHN. Licensed under the MIT License.
const appState = {
  events: [],
  selectedEventId: null,
  monitorRunning: true,
  classCounts: {},
  throughputHistory: [], // {inKbps, outKbps}
  blockedIps: [],
  modelLoaded: false,
  apiToken: document.querySelector('meta[name="nids-token"]')?.content || "",
};

const $ = (id) => document.getElementById(id);

function apiFetch(url, options = {}) {
  const headers = new Headers(options.headers || {});
  if (appState.apiToken) {
    headers.set("X-NIDS-Token", appState.apiToken);
  }
  return fetch(url, { ...options, headers });
}

// Attach session token to export download links
document.querySelectorAll("#exportMenu a[data-export]").forEach((link) => {
  const fmt = link.dataset.export;
  if (appState.apiToken) {
    link.href = `/api/export/report?fmt=${encodeURIComponent(fmt)}&token=${encodeURIComponent(appState.apiToken)}`;
  }
});

function fmtTime(ts) {
  const d = new Date(ts * 1000);
  return d.toLocaleTimeString([], { hour12: false });
}

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

// Navigation tabs
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    $(`tab-${btn.dataset.tab}`).classList.add("active");
    if (btn.dataset.tab === "model" && !appState.modelLoaded) {
      loadModelReport();
    }
  });
});

// Export dropdown
$("exportBtn").addEventListener("click", (e) => {
  e.stopPropagation();
  $("exportBtn").parentElement.classList.toggle("open");
});
document.addEventListener("click", () => {
  $("exportBtn").parentElement.classList.remove("open");
});

// Monitor start/stop
$("toggleMonitorBtn").addEventListener("click", async () => {
  const endpoint = appState.monitorRunning ? "/api/monitor/stop" : "/api/monitor/start";
  const res = await apiFetch(endpoint, { method: "POST" });
  const data = await res.json();
  updateTelemetry(data.telemetry);
});

$("clearEventsBtn").addEventListener("click", async () => {
  await apiFetch("/api/events/clear", { method: "POST" });
  appState.events = [];
  appState.classCounts = {};
  appState.selectedEventId = null;
  $("kpiTotalFlows").textContent = "0";
  $("kpiThreats").textContent = "0";
  $("kpiThreatRate").textContent = "0.0% threat ratio";
  $("inspectorBody").innerHTML = "Events cleared. Waiting for incoming traffic or simulations.";
  renderEventsTable();
  renderClassBars();
});

$("threatsOnlyToggle").addEventListener("change", renderEventsTable);
$("classFilterSelect").addEventListener("change", renderEventsTable);

function applySummary(summary) {
  if (!summary) return;
  if (summary.model && summary.model.ready) {
    $("modelBadge").textContent = `Model: ${summary.model.best_model_name} + IsolationForest (${summary.model.feature_count} flow features)`;
  }
  $("kpiTotalFlows").textContent = summary.total_flows_analyzed ?? 0;
  $("kpiThreats").textContent = summary.total_threats_detected ?? 0;
  const total = summary.total_flows_analyzed || 0;
  const threats = summary.total_threats_detected || 0;
  const rate = total > 0 ? ((threats / total) * 100).toFixed(1) : "0.0";
  $("kpiThreatRate").textContent = `${rate}% threat ratio`;

  appState.classCounts = summary.class_counts || {};
  appState.blockedIps = summary.blocked_ips || [];
  $("kpiBlocked").textContent = appState.blockedIps.length;

  if (Array.isArray(summary.recent_events) && appState.events.length === 0) {
    appState.events = summary.recent_events;
  }

  updateTelemetry(summary.telemetry);
  renderClassBars();
  renderEventsTable();
  renderBlocklist();
}

function updateTelemetry(t) {
  if (!t) return;
  appState.monitorRunning = Boolean(t.running);
  const pill = $("monitorPill");
  pill.classList.toggle("active", appState.monitorRunning);
  $("monitorPillText").textContent = appState.monitorRunning ? "Live Monitoring" : "Monitor Paused";
  $("toggleMonitorBtn").textContent = appState.monitorRunning ? "Pause Monitor" : "Resume Monitor";

  const inKbps = (t.bps_in || 0) / 1024;
  const outKbps = (t.bps_out || 0) / 1024;
  const totalKbps = inKbps + outKbps;
  $("kpiThroughput").textContent = `${totalKbps.toFixed(1)} KB/s`;
  $("kpiPps").textContent = `${(t.pps || 0).toFixed(1)} pkt/s`;
  $("kpiSockets").textContent = `${t.active_connections || 0} active OS sockets`;
  $("liveIoSplit").textContent = `In: ${inKbps.toFixed(1)} KB/s | Out: ${outKbps.toFixed(1)} KB/s`;
  if (t.capability) {
    $("kpiCapability").textContent = t.capability.npcap_installed ? "OS Telemetry + Npcap" : "OS Socket Telemetry";
  }

  appState.throughputHistory.push({ inKbps, outKbps });
  if (appState.throughputHistory.length > 40) appState.throughputHistory.shift();
  renderThroughputChart();
}

function renderThroughputChart() {
  const svg = $("throughputChart");
  const pts = appState.throughputHistory;
  if (pts.length < 2) return;
  const w = 600, h = 140, pad = 10;
  const maxVal = Math.max(10, ...pts.map((p) => Math.max(p.inKbps, p.outKbps)));

  const buildPath = (key) =>
    pts
      .map((p, idx) => {
        const x = pad + (idx / Math.max(pts.length - 1, 1)) * (w - pad * 2);
        const y = h - pad - (p[key] / maxVal) * (h - pad * 2);
        return `${idx === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");

  const inPath = buildPath("inKbps");
  const firstX = pad;
  const lastX = w - pad;
  const areaPath = `${inPath} L${lastX.toFixed(1)},${(h - pad).toFixed(1)} L${firstX.toFixed(1)},${(h - pad).toFixed(1)} Z`;

  svg.innerHTML = `
    <defs>
      <linearGradient id="inGlowGrad" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#22c55e" stop-opacity="0.34"/>
        <stop offset="100%" stop-color="#22c55e" stop-opacity="0.0"/>
      </linearGradient>
    </defs>
    <line x1="0" y1="${h - pad}" x2="${w}" y2="${h - pad}" stroke="rgba(34,197,94,0.22)" stroke-width="1"/>
    <path d="${areaPath}" fill="url(#inGlowGrad)"/>
    <path d="${inPath}" fill="none" stroke="#22c55e" stroke-width="2.3"/>
    <path d="${buildPath("outKbps")}" fill="none" stroke="#86efac" stroke-width="1.9" stroke-dasharray="4 3"/>
    <text x="10" y="16" fill="#86a895" font-size="11">Peak: ${maxVal.toFixed(1)} KB/s (Emerald: In, Mint Dashed: Out)</text>
  `;
}

function renderClassBars() {
  const container = $("classDistBars");
  const classes = ["Normal", "DoS_DDoS", "PortScan", "BruteForce", "Exfiltration", "WebExploit", "ZeroDay_Anomaly"];
  const maxC = Math.max(1, ...classes.map((c) => appState.classCounts[c] || 0));
  container.innerHTML = classes
    .map((c) => {
      const val = appState.classCounts[c] || 0;
      const pct = (val / maxC) * 100;
      const isThreat = c !== "Normal";
      return `
        <div class="bar-row">
          <span>${c}</span>
          <div class="bar-track"><div class="bar-fill ${isThreat ? "threat" : ""}" style="width:${pct}%"></div></div>
          <span style="text-align:right;color:#94a3b8">${val}</span>
        </div>
      `;
    })
    .join("");
}

function renderEventsTable() {
  const threatsOnly = $("threatsOnlyToggle").checked;
  const clsFilter = $("classFilterSelect").value;
  const filtered = appState.events.filter((ev) => {
    if (threatsOnly && !ev.is_threat) return false;
    if (clsFilter !== "ALL" && ev.prediction !== clsFilter) return false;
    return true;
  });

  const tbody = $("eventsTableBody");
  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" style="color:#94a3b8;text-align:center;padding:24px;">No matching events yet. Live monitor is running or try the Attack Simulation Lab.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .slice(0, 120)
    .map((ev) => {
      const sel = ev.id === appState.selectedEventId ? "selected" : "";
      const clsBadge = ev.is_threat ? `badge-${ev.severity}` : "badge-LOW";
      return `
        <tr class="${sel}" data-id="${escapeHtml(ev.id)}">
          <td>${fmtTime(ev.timestamp)}</td>
          <td><span class="badge ${clsBadge}">${escapeHtml(ev.prediction)}</span></td>
          <td><span class="badge badge-${ev.severity}">${escapeHtml(ev.severity)}</span></td>
          <td><code>${escapeHtml(ev.src_ip)}:${ev.src_port}</code> &rarr; <code>${escapeHtml(ev.dst_ip)}:${ev.dst_port}</code></td>
          <td>${escapeHtml(ev.protocol)} / ${escapeHtml(ev.service_group)}</td>
          <td>${(ev.confidence * 100).toFixed(1)}%</td>
          <td>${ev.anomaly_score.toFixed(2)}</td>
          <td>${escapeHtml(ev.process_name)}</td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-id]").forEach((row) => {
    row.addEventListener("click", () => {
      const ev = appState.events.find((e) => e.id === row.dataset.id);
      if (ev) showInspector(ev);
    });
  });
}

function showInspector(ev) {
  appState.selectedEventId = ev.id;
  renderEventsTable();
  $("inspectorId").textContent = ev.id;

  const driversHtml = (ev.top_drivers || [])
    .map(
      (d) => `
      <div class="driver-item">
        <div>
          <strong>${escapeHtml(d.label)}</strong><br/>
          <span class="muted">Observed: ${d.value} (Normal mean: ${d.normal_mean})</span>
        </div>
        <span class="badge ${Math.abs(d.z_score) > 2 ? "badge-HIGH" : "badge-neutral"}">
          z = ${d.z_score >= 0 ? "+" : ""}${d.z_score}
        </span>
      </div>`
    )
    .join("");

  const mitigationsHtml = (ev.mitigations || [])
    .map((m) => `<li>${escapeHtml(m)}</li>`)
    .join("");

  $("inspectorBody").innerHTML = `
    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
      <span class="badge badge-${ev.severity}" style="font-size:13px;">${escapeHtml(ev.prediction)} (${(ev.confidence * 100).toFixed(1)}%)</span>
      <button class="btn btn-danger btn-sm" id="blockInspectedBtn">Block ${escapeHtml(ev.src_ip)}</button>
    </div>
    <p style="font-size:12.5px;color:#cbd5e1;margin:10px 0;">${escapeHtml(ev.description)}</p>
    <div style="font-size:12px;color:#94a3b8;">
      Flow: <code>${escapeHtml(ev.src_ip)}:${ev.src_port} &rarr; ${escapeHtml(ev.dst_ip)}:${ev.dst_port}</code><br/>
      Packets: <b>${ev.metrics.packet_count}</b> | Rate: <b>${ev.metrics.packets_per_sec} pps</b> | Anomaly Score: <b>${ev.anomaly_score}</b>
    </div>
    <div class="inspector-section">
      <h4>Top AI Decision Drivers</h4>
      ${driversHtml}
    </div>
    <div class="inspector-section">
      <h4>Recommended Mitigations</h4>
      <ul class="mitigation-list">${mitigationsHtml}</ul>
    </div>
  `;

  $("blockInspectedBtn").addEventListener("click", async () => {
    await blockIp(ev.src_ip, `${ev.prediction} (${(ev.confidence * 100).toFixed(0)}% conf)`);
  });
}

async function blockIp(ip, reason) {
  const addRes = await apiFetch("/api/blocklist/add", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip, reason }),
  });
  if (!addRes.ok) {
    const err = await addRes.json().catch(() => ({}));
    alert(err.detail || "Invalid IP address.");
    return;
  }
  const res = await apiFetch("/api/blocklist");
  const data = await res.json();
  appState.blockedIps = data.blocked_ips || [];
  $("kpiBlocked").textContent = appState.blockedIps.length;
  renderBlocklist();
}

function renderBlocklist() {
  const tbody = $("blocklistBody");
  if (!appState.blockedIps.length) {
    tbody.innerHTML = `<tr><td colspan="4" class="muted" style="text-align:center;padding:20px;">No IPs quarantined yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = appState.blockedIps
    .map(
      (b) => `
      <tr>
        <td><code>${escapeHtml(b.ip)}</code></td>
        <td>${escapeHtml(b.reason)}</td>
        <td><code>${escapeHtml(b.firewall_cmd)}</code></td>
        <td><button class="btn btn-ghost btn-sm remove-block-btn" data-ip="${escapeHtml(b.ip)}">Unblock</button></td>
      </tr>`
    )
    .join("");

  tbody.querySelectorAll(".remove-block-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await apiFetch("/api/blocklist/remove", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: btn.dataset.ip }),
      });
      appState.blockedIps = appState.blockedIps.filter((x) => x.ip !== btn.dataset.ip);
      $("kpiBlocked").textContent = appState.blockedIps.length;
      renderBlocklist();
    });
  });
}

$("manualBlockBtn").addEventListener("click", async () => {
  const ip = $("manualBlockIp").value.trim();
  const reason = $("manualBlockReason").value.trim() || "Manual SOC block";
  if (!ip) return;
  await blockIp(ip, reason);
  $("manualBlockIp").value = "";
  $("manualBlockReason").value = "";
});

// PCAP & CSV Analyzer
$("browseFileBtn").addEventListener("click", () => $("captureFileInput").click());
$("captureFileInput").addEventListener("change", (e) => {
  if (e.target.files[0]) uploadCaptureFile(e.target.files[0]);
});
const dropZone = $("uploadZone");
dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("dragover");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("dragover");
  if (e.dataTransfer.files[0]) uploadCaptureFile(e.dataTransfer.files[0]);
});

async function uploadCaptureFile(file) {
  const form = new FormData();
  form.append("file", file);
  const banner = $("uploadResultBanner");
  banner.classList.remove("hidden");
  banner.textContent = `Analyzing ${file.name}...`;
  const res = await apiFetch("/api/analyze/upload", { method: "POST", body: form });
  const data = await res.json();
  if (!res.ok) {
    banner.textContent = `Error: ${data.detail || "Upload failed"}`;
    return;
  }
  renderPcapResults(data);
}

$("analyzeSampleBtn").addEventListener("click", async () => {
  const banner = $("uploadResultBanner");
  banner.classList.remove("hidden");
  banner.textContent = "Running AI analysis on bundled sample_mixed_traffic.pcap...";
  const res = await apiFetch("/api/analyze/sample-pcap", { method: "POST" });
  const data = await res.json();
  renderPcapResults(data);
});

function renderPcapResults(data) {
  const banner = $("uploadResultBanner");
  banner.classList.remove("hidden");
  banner.innerHTML = `Analyzed <b>${escapeHtml(data.filename)}</b> &mdash; Extracted <b>${data.flows_extracted}</b> flows, detected <b>${data.threats_detected}</b> threats.`;

  const tbody = $("pcapResultsBody");
  tbody.innerHTML = (data.events || [])
    .slice(0, 150)
    .map((ev) => {
      const topDrv = ev.top_drivers && ev.top_drivers[0] ? `${ev.top_drivers[0].label} (z=${ev.top_drivers[0].z_score})` : "-";
      return `
        <tr>
          <td><span class="badge badge-${ev.severity}">${escapeHtml(ev.prediction)}</span></td>
          <td><span class="badge badge-${ev.severity}">${escapeHtml(ev.severity)}</span></td>
          <td><code>${escapeHtml(ev.src_ip)}:${ev.src_port} &rarr; ${escapeHtml(ev.dst_ip)}:${ev.dst_port}</code></td>
          <td>${escapeHtml(ev.protocol)}</td>
          <td>${ev.metrics.packet_count}</td>
          <td>${ev.metrics.src_bytes} / ${ev.metrics.dst_bytes}</td>
          <td>${(ev.confidence * 100).toFixed(1)}%</td>
          <td>${escapeHtml(topDrv)}</td>
        </tr>`;
    })
    .join("");
}

// Attack Simulation Lab
document.querySelectorAll(".sim-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const scenario = btn.dataset.scenario;
    const count = Number(btn.dataset.count || 8);
    const res = await apiFetch("/api/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario, count }),
    });
    const data = await res.json();
    const banner = $("simStatusBanner");
    banner.classList.remove("hidden");
    const threats = (data.events || []).filter((e) => e.is_threat).length;
    banner.innerHTML = `Injected <b>${data.count}</b> simulated <b>${escapeHtml(scenario)}</b> flows &rarr; AI flagged <b>${threats}</b> threats. Switch to <b>Live SOC Monitor</b> to inspect XAI details.`;
  });
});

// Model Report
async function loadModelReport() {
  const res = await apiFetch("/api/model/report");
  if (!res.ok) return;
  const r = await res.json();
  appState.modelLoaded = true;
  $("bestModelBadge").textContent = `Champion: ${r.best_model_name}`;

  const audit = r.dataset_audit || {};
  const zd = r.zero_day_anomaly_detector || {};
  $("modelAuditSummary").innerHTML = `
    <div class="audit-box"><div>Retained Flows</div><strong>${audit.retained_rows ?? "-"}</strong></div>
    <div class="audit-box"><div>Invalid Rows Cleaned</div><strong>${audit.dropped_invalid_rows ?? 0}</strong></div>
    <div class="audit-box"><div>Train / Test Split</div><strong>${r.split_sizes?.train_cv ?? "-"} / ${r.split_sizes?.test ?? "-"}</strong></div>
    <div class="audit-box"><div>Zero-Day IForest Recall</div><strong>${((zd.attack_detection_recall || 0) * 100).toFixed(1)}%</strong></div>
  `;

  $("modelBenchmarkBody").innerHTML = (r.model_comparison || [])
    .map(
      (m) => `
      <tr>
        <td><b>${escapeHtml(m.model_name)}</b></td>
        <td>${m.cv_f1_macro_mean.toFixed(4)} &plusmn; ${m.cv_f1_macro_std.toFixed(4)}</td>
        <td>${(m.test_accuracy * 100).toFixed(2)}%</td>
        <td>${m.test_f1_macro.toFixed(4)} <span class="muted">[${m.test_f1_ci95[0]}, ${m.test_f1_ci95[1]}]</span></td>
        <td>${m.test_roc_auc_ovr.toFixed(4)}</td>
        <td>${m.test_pr_auc_macro.toFixed(4)}</td>
        <td>${m.inference_ms_per_flow.toFixed(4)} ms</td>
      </tr>`
    )
    .join("");
}

// WebSocket Connection with auto-reconnect
function connectWebSocket() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const qs = appState.apiToken ? `?token=${encodeURIComponent(appState.apiToken)}` : "";
  const ws = new WebSocket(`${proto}://${location.host}/ws/telemetry${qs}`);
  ws.onmessage = (msg) => {
    const payload = JSON.parse(msg.data);
    if (payload.type === "init") {
      applySummary(payload.summary);
    } else if (payload.type === "events") {
      appState.events = [...payload.events, ...appState.events].slice(0, 300);
      applySummary(payload.summary);
    } else if (payload.type === "telemetry") {
      updateTelemetry(payload.telemetry);
    } else if (payload.type === "blocklist") {
      appState.blockedIps = payload.blocked_ips || [];
      $("kpiBlocked").textContent = appState.blockedIps.length;
      renderBlocklist();
    }
  };
  ws.onclose = () => {
    $("monitorPillText").textContent = "Reconnecting...";
    setTimeout(connectWebSocket, 2000);
  };
}

apiFetch("/api/status")
  .then((r) => r.json())
  .then(applySummary)
  .catch(() => {});
connectWebSocket();
