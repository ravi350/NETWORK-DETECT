"""Tests for PCAP extraction, simulator, and AI inference explainability."""

from pathlib import Path

from nids.detector import IntrusionDetector
from nids.pcap_analyzer import create_sample_pcap, extract_flows_from_pcap
from nids.simulator import simulate_attack_flows
from nids.train_and_evaluate import train_and_evaluate


def _ensure_bundle(tmp_path: Path) -> Path:
    m_dir = tmp_path / "models"
    csv_path = tmp_path / "flows.csv"
    from nids.dataset_generator import generate_dataset

    generate_dataset(total_samples=2000, seed=5, output_path=csv_path)
    train_and_evaluate(dataset_csv=csv_path, out_models_dir=m_dir, seed=5)
    return m_dir / "nids_bundle.joblib"


def test_pcap_extraction_and_detection(tmp_path: Path) -> None:
    bundle = _ensure_bundle(tmp_path)
    detector = IntrusionDetector(bundle_path=bundle)

    pcap_path = tmp_path / "sample.pcap"
    create_sample_pcap(pcap_path)
    flows = extract_flows_from_pcap(pcap_path)
    assert len(flows) >= 10

    events = detector.predict_flows(flows, source_mode="test-pcap")
    assert len(events) == len(flows)
    preds = {e["prediction"] for e in events}
    assert any(p != "Normal" for p in preds)
    assert all(len(e["top_drivers"]) == 5 for e in events)


def test_simulated_attack_scenarios(tmp_path: Path) -> None:
    bundle = _ensure_bundle(tmp_path)
    detector = IntrusionDetector(bundle_path=bundle)

    for scenario in ["PortScan", "DoS_DDoS", "BruteForce", "Exfiltration", "WebExploit"]:
        flows = simulate_attack_flows(scenario, count=5)
        events = detector.predict_flows(flows, source_mode="sim")
        threat_hits = sum(1 for e in events if e["is_threat"])
        assert threat_hits >= 4, f"Expected threats detected for {scenario}, got {events}"
