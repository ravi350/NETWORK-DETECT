"""Tests for dataset auditing, ML training, and strict split/imputation invariants."""

from pathlib import Path

from nids.dataset_generator import generate_dataset
from nids.train_and_evaluate import audit_and_clean_dataset, train_and_evaluate


def test_audit_drops_invalid_and_missing_targets(tmp_path: Path) -> None:
    raw = generate_dataset(total_samples=600, seed=7, inject_dirty_rows=True)
    cleaned, audit = audit_and_clean_dataset(raw)
    assert audit["dropped_invalid_rows"] >= 4
    assert audit["missing_target_rows"] >= 1
    assert cleaned["label"].isna().sum() == 0
    assert (cleaned["duration_sec"] >= 0).all()
    assert (cleaned["packet_count"] > 0).all()


def test_train_and_evaluate_achieves_strong_f1(tmp_path: Path) -> None:
    csv_path = tmp_path / "train_sample.csv"
    generate_dataset(total_samples=2400, seed=11, inject_dirty_rows=True, output_path=csv_path)
    out_models = tmp_path / "models"

    report = train_and_evaluate(dataset_csv=csv_path, out_models_dir=out_models, seed=11)
    assert (out_models / "nids_bundle.joblib").exists()
    assert (out_models / "evaluation_report.json").exists()
    assert (out_models / "confusion_matrix.png").exists()

    best = report["model_comparison"][0]
    assert best["test_f1_macro"] >= 0.90
    assert best["test_roc_auc_ovr"] >= 0.96
    assert report["zero_day_anomaly_detector"]["attack_detection_recall"] >= 0.30
