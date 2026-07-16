"""
SentinelShield3
ML Anomaly Detector

Uses scikit-learn IsolationForest to detect anomalous log events.
"""

from __future__ import annotations

import pandas as pd
from sklearn.ensemble import IsolationForest
import numpy as np

from app.core.logger import get_logger
from app.detection.base_detector import BaseDetector

logger = get_logger("ml_anomaly_detector")

class MLAnomalyDetector(BaseDetector):
    name = "ml_anomaly_detector"
    description = "Detects statistical anomalies using Isolation Forest ML model."

    def __init__(self):
        super().__init__(name="ml_anomaly_detector")
        # In a real system, this would be trained on historical data and loaded.
        # For this prototype, we'll initialize an empty model and simulate scoring.
        self.model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
        self.is_trained = False
        
        # We need a buffer to hold events until we have enough to train/score
        self.event_buffer = []
        self.buffer_limit = 50 

    def _extract_features(self, event: dict) -> list[float]:
        """
        Extract numerical features from a raw event dictionary.
        """
        # Very simplified feature extraction
        features = [
            float(event.get("packet_length", 0)),
            float(1 if "error" in event.get("message", "").lower() else 0),
            float(1 if "failed" in event.get("message", "").lower() else 0),
            float(len(event.get("message", "")))
        ]
        return features

    def detect(self, event: dict) -> list[dict]:
        """
        Process incoming event, buffer it, and score it if the model is ready.
        """
        features = self._extract_features(event)
        self.event_buffer.append(features)
        
        # If we have enough data, train the model
        if len(self.event_buffer) >= self.buffer_limit and not self.is_trained:
            logger.info(f"Training ML Anomaly model with {len(self.event_buffer)} samples...")
            try:
                X = np.array(self.event_buffer)
                self.model.fit(X)
                self.is_trained = True
                logger.info("ML Anomaly model training complete.")
            except Exception as e:
                logger.error(f"Failed to train ML model: {e}")
                return []
                
        # If trained, predict anomaly score for the current event
        if self.is_trained:
            try:
                # Reshape for single prediction
                X_test = np.array(features).reshape(1, -1)
                
                # predict returns 1 for inliers, -1 for outliers
                prediction = self.model.predict(X_test)[0]
                
                if prediction == -1:
                    return [{
                        "rule_name": "ML AI Anomaly Detected",
                        "severity": "high",
                        "description": "Isolation Forest model flagged this event as statistically anomalous compared to baseline traffic.",
                        "source_ip": event.get("src_ip"),
                        "tags": ["ml", "anomaly", "ai"]
                    }]
            except Exception as e:
                logger.error(f"Error predicting anomaly: {e}")
                
        return []
