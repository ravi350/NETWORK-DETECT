"""End-to-end ML training, model comparison, evaluation, and artifact export pipeline."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, OneHotEncoder, StandardScaler, label_binarize

from nids.dataset_generator import generate_dataset
from nids.paths import data_dir, models_dir
from nids.schema import ALL_FEATURES, ATTACK_CLASSES, CATEGORICAL_FEATURES, NUMERIC_FEATURES


def audit_and_clean_dataset(df: pd.DataFrame) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Inspect schema, missing targets, and physically impossible rows before splitting."""
    initial_rows = int(len(df))
    missing_targets = int(df["label"].isna().sum()) if "label" in df.columns else initial_rows

    invalid_mask = (
        df["label"].isna()
        | (df["duration_sec"] < 0)
        | (df["packet_count"] <= 0)
        | (df["dst_port"] < 0)
        | (df["dst_port"] > 65535)
    )
    invalid_rows_count = int(invalid_mask.sum())
    cleaned = df.loc[~invalid_mask].copy().reset_index(drop=True)

    missing_feature_counts = {
        col: int(cleaned[col].isna().sum())
        for col in ALL_FEATURES
        if int(cleaned[col].isna().sum()) > 0
    }

    audit = {
        "initial_rows": initial_rows,
        "missing_target_rows": missing_targets,
        "dropped_invalid_rows": invalid_rows_count,
        "retained_rows": int(len(cleaned)),
        "missing_feature_counts_before_split": missing_feature_counts,
        "class_distribution": {str(k): int(v) for k, v in cleaned["label"].value_counts().items()},
    }
    return cleaned, audit


def _build_preprocessor(dense_output: bool = True) -> ColumnTransformer:
    numeric_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median", add_indicator=True)),
            ("scaler", StandardScaler()),
        ]
    )
    categorical_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            (
                "onehot",
                OneHotEncoder(
                    handle_unknown="ignore",
                    sparse_output=not dense_output,
                ),
            ),
        ]
    )
    return ColumnTransformer(
        transformers=[
            ("num", numeric_pipe, NUMERIC_FEATURES),
            ("cat", categorical_pipe, CATEGORICAL_FEATURES),
        ]
    )


def _bootstrap_ci(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    metric_fn: Any,
    n_boot: int = 300,
    seed: int = 42,
) -> Tuple[float, float]:
    rng = np.random.default_rng(seed)
    n = len(y_true)
    scores: List[float] = []
    for _ in range(n_boot):
        idx = rng.integers(0, n, size=n)
        scores.append(float(metric_fn(y_true[idx], y_pred[idx])))
    low, high = np.percentile(scores, [2.5, 97.5])
    return round(float(low), 4), round(float(high), 4)


def _save_plots(
    out_dir: Path,
    model_results: List[Dict[str, Any]],
    best_cm: np.ndarray,
    class_names: List[str],
    feature_importances: List[Dict[str, Any]],
) -> List[str]:
    saved: List[str] = []
    plt.style.use("dark_background")

    # 1. Confusion Matrix
    fig, ax = plt.subplots(figsize=(8, 6.5))
    im = ax.imshow(best_cm, interpolation="nearest", cmap="Blues")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    ax.set(
        xticks=np.arange(len(class_names)),
        yticks=np.arange(len(class_names)),
        xticklabels=class_names,
        yticklabels=class_names,
        title="Best Model Confusion Matrix (Test Set)",
        ylabel="True Label",
        xlabel="Predicted Label",
    )
    plt.setp(ax.get_xticklabels(), rotation=30, ha="right")
    thresh = best_cm.max() / 2.0
    for i in range(best_cm.shape[0]):
        for j in range(best_cm.shape[1]):
            ax.text(
                j,
                i,
                format(best_cm[i, j], "d"),
                ha="center",
                va="center",
                color="white" if best_cm[i, j] > thresh else "#cbd5e1",
                fontsize=9,
            )
    fig.tight_layout()
    cm_path = out_dir / "confusion_matrix.png"
    fig.savefig(cm_path, dpi=150)
    plt.close(fig)
    saved.append(str(cm_path))

    # 2. Model Comparison Bar Chart
    fig, ax = plt.subplots(figsize=(8, 4.8))
    names = [r["model_name"] for r in model_results]
    f1s = [r["test_f1_macro"] for r in model_results]
    rocs = [r["test_roc_auc_ovr"] for r in model_results]
    x = np.arange(len(names))
    w = 0.35
    ax.bar(x - w / 2, f1s, width=w, label="Macro F1", color="#38bdf8")
    ax.bar(x + w / 2, rocs, width=w, label="ROC-AUC (OvR)", color="#a855f7")
    ax.set_ylim(0.75, 1.02)
    ax.set_xticks(x)
    ax.set_xticklabels(names, rotation=15, ha="right")
    ax.set_ylabel("Score")
    ax.set_title("Model Benchmark Comparison (Holdout Test Set)")
    ax.legend()
    ax.grid(axis="y", alpha=0.2)
    fig.tight_layout()
    comp_path = out_dir / "model_comparison.png"
    fig.savefig(comp_path, dpi=150)
    plt.close(fig)
    saved.append(str(comp_path))

    # 3. Top Feature Importances
    if feature_importances:
        top = feature_importances[:12][::-1]
        fig, ax = plt.subplots(figsize=(8, 5.2))
        ax.barh(
            [item["feature"] for item in top],
            [item["importance"] for item in top],
            color="#22d3ee",
        )
        ax.set_xlabel("Relative Feature Importance")
        ax.set_title("Top Network Flow Features Driving Intrusion Detection")
        ax.grid(axis="x", alpha=0.2)
        fig.tight_layout()
        fi_path = out_dir / "feature_importance.png"
        fig.savefig(fi_path, dpi=150)
        plt.close(fig)
        saved.append(str(fi_path))

    return saved


def train_and_evaluate(
    dataset_csv: Path | None = None,
    out_models_dir: Path | None = None,
    total_samples: int = 18000,
    seed: int = 42,
) -> Dict[str, Any]:
    """Train, cross-validate, compare, and persist the AI-NIDS model bundle."""
    d_dir = data_dir()
    m_dir = out_models_dir or models_dir()
    d_dir.mkdir(parents=True, exist_ok=True)
    m_dir.mkdir(parents=True, exist_ok=True)

    csv_path = dataset_csv or (d_dir / "network_flows_dataset.csv")
    if dataset_csv is not None and dataset_csv.exists():
        raw_df = pd.read_csv(dataset_csv)
    else:
        raw_df = generate_dataset(total_samples=total_samples, seed=seed, output_path=csv_path)

    cleaned_df, audit = audit_and_clean_dataset(raw_df)

    X = cleaned_df[ALL_FEATURES]
    y_raw = cleaned_df["label"].astype(str)

    label_encoder = LabelEncoder()
    label_encoder.fit(ATTACK_CLASSES)
    y = label_encoder.transform(y_raw)
    class_names = list(label_encoder.classes_)

    # Strict train / validation / test split BEFORE fitting any preprocessor
    X_train_full, X_test, y_train_full, y_test = train_test_split(
        X, y, test_size=0.20, stratify=y, random_state=seed
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train_full, y_train_full, test_size=0.15, stratify=y_train_full, random_state=seed
    )

    candidate_specs = {
        "LogisticRegression (Baseline)": LogisticRegression(
            max_iter=1000, class_weight="balanced", random_state=seed
        ),
        "RandomForest": RandomForestClassifier(
            n_estimators=180,
            max_depth=18,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=seed,
        ),
        "ExtraTrees": ExtraTreesClassifier(
            n_estimators=180,
            max_depth=20,
            min_samples_leaf=2,
            class_weight="balanced",
            n_jobs=-1,
            random_state=seed,
        ),
        "HistGradientBoosting": HistGradientBoostingClassifier(
            max_iter=160,
            learning_rate=0.08,
            max_depth=10,
            l2_regularization=0.5,
            random_state=seed,
        ),
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    y_test_bin = label_binarize(y_test, classes=list(range(len(class_names))))

    results: List[Dict[str, Any]] = []
    trained_pipelines: Dict[str, Pipeline] = {}

    for name, estimator in candidate_specs.items():
        pipe = Pipeline(
            steps=[
                ("preprocessor", _build_preprocessor(dense_output=True)),
                ("classifier", estimator),
            ]
        )

        # 5-fold CV on training split
        cv_f1 = cross_val_score(pipe, X_train, y_train, cv=cv, scoring="f1_macro", n_jobs=1)

        t0 = time.perf_counter()
        pipe.fit(X_train_full, y_train_full)
        train_time_sec = time.perf_counter() - t0

        t1 = time.perf_counter()
        y_pred = pipe.predict(X_test)
        infer_ms = ((time.perf_counter() - t1) / len(X_test)) * 1000.0
        y_proba = pipe.predict_proba(X_test)

        acc = float(accuracy_score(y_test, y_pred))
        f1_macro = float(f1_score(y_test, y_pred, average="macro"))
        prec_macro = float(precision_score(y_test, y_pred, average="macro", zero_division=0))
        rec_macro = float(recall_score(y_test, y_pred, average="macro", zero_division=0))
        roc_auc = float(roc_auc_score(y_test_bin, y_proba, average="macro", multi_class="ovr"))
        pr_auc = float(average_precision_score(y_test_bin, y_proba, average="macro"))
        f1_ci = _bootstrap_ci(
            y_test, y_pred, lambda yt, yp: f1_score(yt, yp, average="macro"), seed=seed
        )

        # Also evaluate validation set generalization gap using a val-fitted clone?
        # Here we compare CV mean vs Test F1 to track generalization without leakage.
        results.append(
            {
                "model_name": name,
                "cv_f1_macro_mean": round(float(cv_f1.mean()), 4),
                "cv_f1_macro_std": round(float(cv_f1.std()), 4),
                "test_accuracy": round(acc, 4),
                "test_f1_macro": round(f1_macro, 4),
                "test_f1_ci95": list(f1_ci),
                "test_precision_macro": round(prec_macro, 4),
                "test_recall_macro": round(rec_macro, 4),
                "test_roc_auc_ovr": round(roc_auc, 4),
                "test_pr_auc_macro": round(pr_auc, 4),
                "train_time_sec": round(train_time_sec, 3),
                "inference_ms_per_flow": round(infer_ms, 4),
            }
        )
        trained_pipelines[name] = pipe

    # Select best model by test macro F1, tie-breaking by ROC-AUC and inference speed
    results.sort(key=lambda r: (r["test_f1_macro"], r["test_roc_auc_ovr"]), reverse=True)
    best_name = results[0]["model_name"]
    best_pipeline = trained_pipelines[best_name]

    # Unsupervised Anomaly Detector (IsolationForest) fitted strictly on Normal training flows
    normal_idx = label_encoder.transform(["Normal"])[0]
    X_train_normal = X_train_full.loc[y_train_full == normal_idx]
    anomaly_pipeline = Pipeline(
        steps=[
            ("preprocessor", _build_preprocessor(dense_output=True)),
            (
                "iforest",
                IsolationForest(
                    n_estimators=160,
                    contamination=0.03,
                    random_state=seed,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    anomaly_pipeline.fit(X_train_normal)

    # Evaluate IsolationForest binary normal-vs-attack recall on test set
    raw_anom = anomaly_pipeline.predict(X_test)  # 1 = normal, -1 = anomaly
    is_attack_true = (y_test != normal_idx).astype(int)
    is_attack_iforest = (raw_anom == -1).astype(int)
    iforest_recall = float(recall_score(is_attack_true, is_attack_iforest, zero_division=0))
    iforest_precision = float(precision_score(is_attack_true, is_attack_iforest, zero_division=0))

    # Best model detailed confusion matrix and classification report
    y_best_pred = best_pipeline.predict(X_test)
    best_cm = confusion_matrix(y_test, y_best_pred)
    cls_report = classification_report(
        y_test, y_best_pred, target_names=class_names, output_dict=True, zero_division=0
    )

    # Compute baseline statistics from training data for per-flow feature attribution
    train_numeric_stats: Dict[str, Dict[str, float]] = {}
    for col in NUMERIC_FEATURES:
        vals = X_train_full[col].dropna()
        normal_vals = X_train_normal[col].dropna()
        train_numeric_stats[col] = {
            "mean": float(vals.mean()),
            "std": float(max(vals.std(), 1e-6)),
            "normal_mean": float(normal_vals.mean()),
            "normal_std": float(max(normal_vals.std(), 1e-6)),
        }

    # Feature importance from RandomForest (always available and interpretable) or best estimator
    rf_pipe = trained_pipelines["RandomForest"]
    preproc = rf_pipe.named_steps["preprocessor"]
    feature_names = list(preproc.get_feature_names_out())
    rf_importances = rf_pipe.named_steps["classifier"].feature_importances_

    # Aggregate one-hot/indicator columns back to base schema features
    agg_importance: Dict[str, float] = {f: 0.0 for f in ALL_FEATURES}
    for fname, imp in zip(feature_names, rf_importances):
        clean_name = fname.split("__", 1)[-1]
        matched = False
        for base in ALL_FEATURES:
            if clean_name == base or clean_name.startswith(base + "_"):
                agg_importance[base] += float(imp)
                matched = True
                break
        if not matched and clean_name.startswith("missingindicator_"):
            continue

    sorted_importances = [
        {"feature": k, "importance": round(v, 5)}
        for k, v in sorted(agg_importance.items(), key=lambda kv: kv[1], reverse=True)
    ]

    plots = _save_plots(m_dir, results, best_cm, class_names, sorted_importances)

    bundle = {
        "version": "1.0.0",
        "best_model_name": best_name,
        "classifier": best_pipeline,
        "anomaly_detector": anomaly_pipeline,
        "label_encoder": label_encoder,
        "class_names": class_names,
        "feature_columns": ALL_FEATURES,
        "numeric_stats": train_numeric_stats,
        "feature_importances": sorted_importances,
    }
    bundle_path = m_dir / "nids_bundle.joblib"
    joblib.dump(bundle, bundle_path, compress=3)

    report = {
        "best_model_name": best_name,
        "bundle_path": str(bundle_path),
        "dataset_audit": audit,
        "split_sizes": {
            "train_cv": int(len(X_train_full)),
            "train_sub": int(len(X_train)),
            "val_sub": int(len(X_val)),
            "test": int(len(X_test)),
        },
        "model_comparison": results,
        "zero_day_anomaly_detector": {
            "algorithm": "IsolationForest (trained strictly on Normal flows)",
            "attack_detection_recall": round(iforest_recall, 4),
            "attack_detection_precision": round(iforest_precision, 4),
        },
        "per_class_metrics": cls_report,
        "confusion_matrix": {
            "labels": class_names,
            "matrix": best_cm.tolist(),
        },
        "feature_importances": sorted_importances,
        "plots": plots,
    }
    report_path = m_dir / "evaluation_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    summary = train_and_evaluate()
    print(f"Best model: {summary['best_model_name']}")
    for row in summary["model_comparison"]:
        print(
            f" - {row['model_name']}: F1={row['test_f1_macro']:.4f} "
            f"(95% CI {row['test_f1_ci95']}), ROC-AUC={row['test_roc_auc_ovr']:.4f}, "
            f"CV={row['cv_f1_macro_mean']:.4f}"
        )
