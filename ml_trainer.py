#!/usr/bin/env python3
"""Train an unsupervised anomaly detector on QUIC feature CSV.

Reads `quic_research_data.csv`, extracts numeric features and trains
an Isolation Forest. Saves the trained model and diagnostic plots.
"""
import argparse
import os
import warnings
from pathlib import Path

import pickle
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (accuracy_score, f1_score, precision_score,
                             recall_score, roc_auc_score)


def load_csv(path: str) -> pd.DataFrame:
    # Try robust CSV load; skip malformed lines
    df = pd.read_csv(path, engine="python", on_bad_lines="skip")
    return df


def prepare_features(df: pd.DataFrame) -> pd.DataFrame:
    # We expect columns like delta_t, packet_count, avg_iat
    required = ["delta_t", "packet_count", "avg_iat"]
    missing = [c for c in required if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns in CSV: {missing}")

    # Coerce numeric, drop rows that can't be parsed
    X = df[required].apply(pd.to_numeric, errors="coerce")
    X = X.dropna()
    return X


def train_and_evaluate(X: pd.DataFrame, df_raw: pd.DataFrame, args):
    model = IsolationForest(
        n_estimators=args.n_estimators,
        contamination=args.contamination,
        random_state=args.seed,
        verbose=0,
    )
    model.fit(X)

    # Lower is more anomalous for decision_function sign; predict: -1 anomaly, 1 normal
    scores = model.decision_function(X)
    preds = model.predict(X)

    outlier_mask = preds == -1

    results = pd.DataFrame({
        "score": scores,
        "anomaly": outlier_mask.astype(int),
    }, index=X.index)

    # If label column exists, compute metrics
    metrics = {}
    if "label" in df_raw.columns:
        # Map known labels to binary: CRITICAL_ATTACK -> 1 (anomaly), LEGIT_MIGRATION -> 0
        label_map = {"CRITICAL_ATTACK": 1, "LEGIT_MIGRATION": 0}
        truth = df_raw.loc[results.index, "label"].map(label_map)
        if truth.isnull().all():
            warnings.warn("Label column found but no mappable values present; skipping metrics")
        else:
            # Drop rows where truth is NA
            valid = truth.dropna().index
            y_true = truth.loc[valid].astype(int)
            y_pred = results.loc[valid, "anomaly"].astype(int)
            metrics = {
                "precision": precision_score(y_true, y_pred, zero_division=0),
                "recall": recall_score(y_true, y_pred, zero_division=0),
                "f1": f1_score(y_true, y_pred, zero_division=0),
            }
            # ROC AUC needs score direction where higher -> positive (we invert)
            try:
                auc = roc_auc_score(y_true, -results.loc[valid, "score"])
                metrics["roc_auc"] = auc
            except Exception:
                pass

    # Save the model
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    model_path = out_dir / "isolation_forest.pkl"
    with open(model_path, "wb") as f:
        pickle.dump(model, f)

    # Save a histogram of scores and a scatter colored by anomaly
    plt.figure(figsize=(6, 4))
    plt.hist(scores, bins=60, color="#3b7dd8")
    plt.title("IsolationForest Decision Scores")
    plt.xlabel("score")
    plt.tight_layout()
    plt.savefig(out_dir / "score_histogram.png")
    plt.close()

    # Scatter plot: delta_t vs avg_iat
    plt.figure(figsize=(6, 5))
    cmap = {0: "#2ca02c", 1: "#d62728"}
    anomaly_flag = results["anomaly"].astype(int)
    plt.scatter(
        X["delta_t"],
        X["avg_iat"],
        c=anomaly_flag.map(cmap),
        s=12,
        alpha=0.7,
    )
    plt.xlabel("delta_t")
    plt.ylabel("avg_iat")
    plt.title("delta_t vs avg_iat (red = detected anomaly)")
    plt.tight_layout()
    plt.savefig(out_dir / "delta_vs_iat.png")
    plt.close()

    return model_path, metrics, results


def main():
    p = argparse.ArgumentParser(description="Train QUIC anomaly detector")
    p.add_argument("csv", help="Path to quic_research_data.csv")
    p.add_argument("--output-dir", default="ml_outputs", help="Directory to save model and plots")
    p.add_argument("--n-estimators", type=int, default=200)
    p.add_argument("--contamination", type=float, default=0.01, help="Estimated fraction of anomalies")
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args()

    df = load_csv(args.csv)
    try:
        X = prepare_features(df)
    except ValueError as e:
        print("Error preparing features:", e)
        return

    model_path, metrics, results = train_and_evaluate(X, df, args)

    print(f"Saved model to: {model_path}")
    if metrics:
        print("Evaluation metrics:")
        for k, v in metrics.items():
            print(f"  {k}: {v:.4f}")
    else:
        print("No labeled metrics computed (no usable label column).")


if __name__ == "__main__":
    main()
