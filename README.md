# NewtWOHRK DIHTEKSHN

**AI-Based Network Intrusion Detection System** for Windows — combining supervised multi-class ML classification (`RandomForest`, `ExtraTrees`, `HistGradientBoosting`, `LogisticRegression` benchmarked with 5-fold CV) and unsupervised zero-day anomaly detection (`IsolationForest`), wrapped in a real-time SOC desktop/web dashboard and compiled into a standalone downloadable Windows `.exe`.

## Key Features
- **Real-Time Live Monitoring**: Uses `psutil` OS socket & NIC telemetry to extract 22-feature sliding-window network flows on Windows without requiring Npcap or administrator privileges.
- **Multi-Class AI Detection + Zero-Day Anomaly Engine**: Classifies `Normal`, `DoS_DDoS`, `PortScan`, `BruteForce`, `Exfiltration`, and `WebExploit`, plus `ZeroDay_Anomaly` via an Isolation Forest trained strictly on normal baseline flows.
- **Explainable AI (XAI) Inspector**: Click any flow to inspect top Z-score deviations against normal traffic, class probabilities, and actionable mitigation commands.
- **Offline PCAP / CSV Analyzer**: Upload `.pcap`, `.pcapng`, `.cap`, or `.csv` files (or test with the bundled `data/sample_mixed_traffic.pcap`).
- **Attack Simulation Lab**: Safely inject synthetic `PortScan`, `DoS_DDoS`, `BruteForce`, `Exfiltration`, `WebExploit`, or `MixedBurst` flows for live project demonstrations.
- **Exportable SOC Reports**: Download HTML, CSV, or JSON incident reports directly from the dashboard.

## Running on Your PC

### Option 1: Standalone Windows Executable (No Python Required)
Double-click `dist\NewtWOHRK-DIHTEKSHN.exe` (or extract `dist\NewtWOHRK-DIHTEKSHN-Windows-Portable.zip` anywhere on your PC). It starts the local AI engine and opens the SOC dashboard automatically.

### Option 2: From Source
```powershell
.\Launch_AI_NIDS.bat
```
Or manually:
```powershell
.\.venv\Scripts\python.exe run_nids.py
```

### Retraining & Rebuilding the Executable
```powershell
.\.venv\Scripts\python.exe -m nids.train_and_evaluate
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe build_windows_exe.py
```
