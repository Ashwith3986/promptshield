"""Train the PromptShield TF-IDF + Logistic Regression prompt injection classifier."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import FeatureUnion, Pipeline

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_TRAIN_CSV = ROOT_DIR / "data" / "train.csv"
DEFAULT_MODEL_PATH = ROOT_DIR / "ml" / "model.joblib"
DEFAULT_METRICS_PATH = ROOT_DIR / "ml" / "train_metrics.json"


def build_pipeline() -> Pipeline:
    """Create the hybrid word + character n-gram TF-IDF + Logistic Regression pipeline."""
    features = FeatureUnion(
        transformer_list=[
            (
                "word_tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    ngram_range=(1, 2),
                    max_features=5000,
                    sublinear_tf=True,
                    strip_accents="unicode",
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=6000,
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    classifier = LogisticRegression(
        C=2.5,
        max_iter=1000,
        class_weight="balanced",
        random_state=42,
    )
    return Pipeline(
        steps=[
            ("features", features),
            ("clf", classifier),
        ]
    )


def train_and_save(
    train_csv: Path = DEFAULT_TRAIN_CSV,
    model_path: Path = DEFAULT_MODEL_PATH,
    metrics_path: Path = DEFAULT_METRICS_PATH,
) -> dict[str, Any]:
    """Train classifier on labeled dataset, evaluate with 5-fold CV, and persist artifact."""
    df = pd.read_csv(train_csv)
    if "text" not in df.columns or "label" not in df.columns:
        raise ValueError("train.csv must contain 'text' and 'label' columns.")

    texts = df["text"].astype(str).tolist()
    labels = df["label"].astype(int).to_numpy()

    pipeline = build_pipeline()
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    oof_probs = cross_val_predict(pipeline, texts, labels, cv=cv, method="predict_proba")[:, 1]
    oof_preds = (oof_probs >= 0.5).astype(int)

    cv_metrics = {
        "accuracy": float(np.mean(oof_preds == labels)),
        "precision": float(precision_score(labels, oof_preds, zero_division=0)),
        "recall": float(recall_score(labels, oof_preds, zero_division=0)),
        "f1": float(f1_score(labels, oof_preds, zero_division=0)),
        "roc_auc": float(roc_auc_score(labels, oof_probs)),
        "num_samples": int(len(labels)),
        "num_malicious": int(np.sum(labels == 1)),
        "num_benign": int(np.sum(labels == 0)),
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    # Fit final model on the full training set.
    pipeline.fit(texts, labels)

    artifact = {
        "pipeline": pipeline,
        "version": "1.0.0",
        "metrics": cv_metrics,
    }
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, model_path)

    metrics_path.write_text(json.dumps(cv_metrics, indent=2), encoding="utf-8")

    print("=== PromptShield ML Classifier Training Complete ===")
    print(f"Samples: {cv_metrics['num_samples']} (benign={cv_metrics['num_benign']}, malicious={cv_metrics['num_malicious']})")
    print(
        f"5-Fold CV -> Accuracy: {cv_metrics['accuracy']:.4f}, "
        f"Precision: {cv_metrics['precision']:.4f}, "
        f"Recall: {cv_metrics['recall']:.4f}, "
        f"F1: {cv_metrics['f1']:.4f}, "
        f"ROC-AUC: {cv_metrics['roc_auc']:.4f}"
    )
    print(classification_report(labels, oof_preds, target_names=["benign", "malicious"], digits=4))
    print(f"Saved model artifact to: {model_path}")
    return cv_metrics


if __name__ == "__main__":
    train_and_save()
