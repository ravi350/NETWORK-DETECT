"""AI inference engine with supervised multi-class scoring, zero-day anomaly detection, and XAI attribution."""

from __future__ import annotations

import threading
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd

from nids.paths import models_dir
from nids.schema import (
    ALL_FEATURES,
    CLASS_DESCRIPTIONS,
    CLASS_MITIGATIONS,
    CLASS_SEVERITY,
    FEATURE_HUMAN_NAMES,
    NUMERIC_FEATURES,
    map_port_to_service,
)


class IntrusionDetector:
    """Thread-safe AI intrusion detection engine combining supervised + anomaly models."""

    def __init__(self, bundle_path: Optional[Path] = None) -> None:
        self._lock = threading.RLock()
        self.bundle_path = bundle_path or (models_dir() / "nids_bundle.joblib")
        self._bundle: Optional[Dict[str, Any]] = None
        if self.bundle_path.exists():
            self.load(self.bundle_path)

    def load(self, path: Optional[Path] = None) -> None:
        target = path or self.bundle_path
        with self._lock:
            self._bundle = joblib.load(target)
            self.bundle_path = target

    @property
    def is_ready(self) -> bool:
        return self._bundle is not None

    @property
    def model_info(self) -> Dict[str, Any]:
        if not self._bundle:
            return {"ready": False}
        return {
            "ready": True,
            "version": self._bundle.get("version", "1.0.0"),
            "best_model_name": self._bundle.get("best_model_name", "Unknown"),
            "classes": self._bundle.get("class_names", []),
            "feature_count": len(self._bundle.get("feature_columns", ALL_FEATURES)),
            "top_features": self._bundle.get("feature_importances", [])[:10],
        }

    def _normalize_flow_records(self, flows: List[Dict[str, Any]]) -> pd.DataFrame:
        rows: List[Dict[str, Any]] = []
        for f in flows:
            proto = str(f.get("protocol", "TCP")).upper()
            dst_port = int(max(0, min(65535, int(f.get("dst_port", 0)))))
            dur = float(max(float(f.get("duration_sec", 0.05)), 0.005))
            src_b = float(max(float(f.get("src_bytes", 0.0)), 0.0))
            dst_b = float(max(float(f.get("dst_bytes", 0.0)), 0.0))
            pkts = float(max(float(f.get("packet_count", 1.0)), 1.0))
            total_b = src_b + dst_b

            row = {
                "protocol": proto,
                "service_group": str(f.get("service_group") or map_port_to_service(dst_port, proto)),
                "tcp_flag_pattern": str(f.get("tcp_flag_pattern") or ("UDP_STATELESS" if proto == "UDP" else "SF")),
                "duration_sec": dur,
                "src_bytes": src_b,
                "dst_bytes": dst_b,
                "packet_count": pkts,
                "bytes_per_sec": float(f.get("bytes_per_sec", round(total_b / dur, 3))),
                "packets_per_sec": float(f.get("packets_per_sec", round(pkts / dur, 3))),
                "avg_packet_size": float(f.get("avg_packet_size", round(min(1500.0, max(40.0, total_b / pkts)), 2))),
                "packet_size_std": float(f.get("packet_size_std", 45.0)),
                "src_to_dst_ratio": float(f.get("src_to_dst_ratio", round((src_b + 1.0) / (dst_b + 1.0), 4))),
                "syn_ratio": float(f.get("syn_ratio", 0.1 if proto == "TCP" else 0.0)),
                "rst_ratio": float(f.get("rst_ratio", 0.0)),
                "ack_ratio": float(f.get("ack_ratio", 0.7 if proto == "TCP" else 0.0)),
                "dst_port": dst_port,
                "is_privileged_port": int(f.get("is_privileged_port", 1 if dst_port < 1024 else 0)),
                "unique_dst_ports_window": int(max(1, int(f.get("unique_dst_ports_window", 1)))),
                "conn_count_src_window": int(max(1, int(f.get("conn_count_src_window", 1)))),
                "srv_count_window": int(max(1, int(f.get("srv_count_window", 1)))),
                "failed_conn_ratio": float(f.get("failed_conn_ratio", 0.0)),
                "inter_arrival_ms": float(f.get("inter_arrival_ms", round(min(15000.0, max(0.05, (dur * 1000.0) / pkts)), 3))),
            }
            rows.append(row)
        return pd.DataFrame(rows, columns=ALL_FEATURES)

    def _explain_row(self, row: pd.Series, prediction: str) -> List[Dict[str, Any]]:
        """Rank top numeric deviations relative to Normal baseline weighted by model importance."""
        assert self._bundle is not None
        stats: Dict[str, Dict[str, float]] = self._bundle["numeric_stats"]
        imp_map = {item["feature"]: item["importance"] for item in self._bundle.get("feature_importances", [])}

        drivers: List[Dict[str, Any]] = []
        for col in NUMERIC_FEATURES:
            st = stats.get(col)
            if not st:
                continue
            val = float(row[col])
            z = (val - st["normal_mean"]) / st["normal_std"]
            weight = max(imp_map.get(col, 0.01), 0.005)
            impact = abs(z) * weight
            drivers.append(
                {
                    "feature": col,
                    "label": FEATURE_HUMAN_NAMES.get(col, col),
                    "value": round(val, 3),
                    "normal_mean": round(st["normal_mean"], 2),
                    "z_score": round(z, 2),
                    "impact_score": round(impact, 4),
                    "direction": "elevated" if z >= 0 else "depressed",
                }
            )
        drivers.sort(key=lambda d: d["impact_score"], reverse=True)
        return drivers[:5]

    def predict_flows(
        self,
        flows: List[Dict[str, Any]],
        source_mode: str = "live",
    ) -> List[Dict[str, Any]]:
        """Score a batch of flow dictionaries and return structured detection events."""
        if not flows:
            return []
        with self._lock:
            if not self._bundle:
                raise RuntimeError("AI model bundle not loaded. Run training first.")

            clf = self._bundle["classifier"]
            iforest = self._bundle["anomaly_detector"]
            le = self._bundle["label_encoder"]
            class_names: List[str] = self._bundle["class_names"]

            df = self._normalize_flow_records(flows)
            proba = clf.predict_proba(df)
            pred_idx = np.argmax(proba, axis=1)
            pred_labels = le.inverse_transform(pred_idx)

            # IsolationForest score_samples: lower = more anomalous
            anom_preds = iforest.predict(df)  # -1 anomaly, 1 normal
            raw_scores = iforest.decision_function(df)
            # Map decision function roughly into [0, 1] anomaly score
            anom_scores = np.clip(0.5 - raw_scores * 1.8, 0.0, 1.0)

            now_ts = time.time()
            events: List[Dict[str, Any]] = []
            for i, orig in enumerate(flows):
                label = str(pred_labels[i])
                conf = float(proba[i, pred_idx[i]])
                is_anom = bool(anom_preds[i] == -1)
                anom_score = round(float(anom_scores[i]), 4)

                # Upgrade Normal->ZeroDay_Anomaly only when strongly anomalous & lower normal confidence
                effective_label = label
                if label == "Normal" and is_anom and anom_score >= 0.72 and conf < 0.78:
                    effective_label = "ZeroDay_Anomaly"

                is_threat = effective_label != "Normal"
                severity = (
                    "HIGH"
                    if effective_label == "ZeroDay_Anomaly"
                    else CLASS_SEVERITY.get(effective_label, "MEDIUM")
                )

                probs_dict = {
                    class_names[c]: round(float(proba[i, c]), 4)
                    for c in range(len(class_names))
                }

                events.append(
                    {
                        "id": str(uuid.uuid4())[:12],
                        "timestamp": float(orig.get("timestamp", now_ts)),
                        "source_mode": source_mode,
                        "src_ip": str(orig.get("src_ip", "0.0.0.0")),
                        "src_port": int(orig.get("src_port", 0)),
                        "dst_ip": str(orig.get("dst_ip", "0.0.0.0")),
                        "dst_port": int(df.iloc[i]["dst_port"]),
                        "protocol": str(df.iloc[i]["protocol"]),
                        "service_group": str(df.iloc[i]["service_group"]),
                        "process_name": str(orig.get("process_name", "-")),
                        "prediction": effective_label,
                        "supervised_label": label,
                        "is_threat": is_threat,
                        "severity": severity,
                        "confidence": round(conf, 4),
                        "anomaly_score": anom_score,
                        "is_zero_day_anomaly": is_anom,
                        "class_probabilities": probs_dict,
                        "description": CLASS_DESCRIPTIONS.get(
                            effective_label,
                            "Unseen traffic behavior deviating significantly from baseline normal flows.",
                        ),
                        "mitigations": CLASS_MITIGATIONS.get(
                            effective_label,
                            [
                                "Inspect source/destination endpoints and packet payload.",
                                "Temporarily isolate or rate-limit suspicious host.",
                            ],
                        ),
                        "top_drivers": self._explain_row(df.iloc[i], effective_label),
                        "metrics": {
                            "duration_sec": round(float(df.iloc[i]["duration_sec"]), 3),
                            "src_bytes": int(df.iloc[i]["src_bytes"]),
                            "dst_bytes": int(df.iloc[i]["dst_bytes"]),
                            "packet_count": int(df.iloc[i]["packet_count"]),
                            "packets_per_sec": round(float(df.iloc[i]["packets_per_sec"]), 2),
                            "bytes_per_sec": round(float(df.iloc[i]["bytes_per_sec"]), 2),
                            "syn_ratio": round(float(df.iloc[i]["syn_ratio"]), 3),
                            "unique_dst_ports_window": int(df.iloc[i]["unique_dst_ports_window"]),
                            "conn_count_src_window": int(df.iloc[i]["conn_count_src_window"]),
                        },
                    }
                )
            return events
