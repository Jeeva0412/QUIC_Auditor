#!/usr/bin/env python3
"""
Real-time QUIC anomaly scorer using trained IsolationForest model.

Usage:
    python ml_inference.py --model ml_outputs/isolation_forest.pkl
    
Then feed features (delta_t, packet_count, avg_iat) to score_features() to get anomaly predictions.
"""
import argparse
import pickle
import warnings
from pathlib import Path

import numpy as np


class QuicAnomalyDetector:
    """Wrapper for trained IsolationForest model."""

    def __init__(self, model_path):
        self.model = None
        self.load_model(model_path)

    def load_model(self, path):
        """Load pickled IsolationForest model."""
        with open(path, "rb") as f:
            self.model = pickle.load(f)
        print(f"[+] Loaded model from {path}")

    def score_features(self, delta_t, packet_count, avg_iat):
        """
        Score a single observation.
        
        Args:
            delta_t (float): Time elapsed since session start
            packet_count (int): Number of packets in session
            avg_iat (float): Average inter-arrival time (seconds)
        
        Returns:
            dict with keys:
                - 'score': decision_function (lower = more anomalous)
                - 'is_anomaly': boolean (True if pred == -1)
                - 'pred': model prediction (-1 for anomaly, 1 for normal)
        """
        if self.model is None:
            raise RuntimeError("Model not loaded")
        
        X = np.array([[delta_t, packet_count, avg_iat]])
        score = self.model.decision_function(X)[0]
        pred = self.model.predict(X)[0]
        is_anomaly = (pred == -1)
        
        return {
            "score": float(score),
            "is_anomaly": bool(is_anomaly),
            "pred": int(pred)
        }

    def batch_score(self, features_list):
        """
        Score multiple observations.
        
        Args:
            features_list: list of (delta_t, packet_count, avg_iat) tuples
        
        Returns:
            list of dicts with scores and predictions
        """
        if not features_list:
            return []
        
        X = np.array(features_list)
        scores = self.model.decision_function(X)
        preds = self.model.predict(X)
        
        results = []
        for score, pred in zip(scores, preds):
            results.append({
                "score": float(score),
                "is_anomaly": bool(pred == -1),
                "pred": int(pred)
            })
        return results


def main():
    p = argparse.ArgumentParser(description="Real-time QUIC anomaly detector")
    p.add_argument("--model", default="ml_outputs/isolation_forest.pkl", help="Path to trained model")
    args = p.parse_args()
    
    detector = QuicAnomalyDetector(args.model)
    
    # Example: score a few observations
    print("\n[*] Example scoring:")
    test_features = [
        (10.5, 20, 0.52),  # Normal: moderate session with ~500ms avg IAT
        (5.0, 5, 0.1),     # Potential anomaly: very short IAT
        (15.2, 50, 1.5),   # Normal: long-running session
    ]
    
    for i, (dt, pc, ai) in enumerate(test_features, 1):
        result = detector.score_features(dt, pc, ai)
        status = "[!] ANOMALY" if result["is_anomaly"] else "[+] NORMAL"
        print(f"  {i}. delta_t={dt:.1f}s, pkt_count={pc}, avg_iat={ai:.3f}s → {status} (score={result['score']:.4f})")


if __name__ == "__main__":
    main()
