import json
import os
import pickle
import numpy as np
from datetime import datetime, timedelta
from collections import deque, defaultdict
from sklearn.ensemble import IsolationForest
import logging

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# ML ANOMALY DETECTOR - Isolation Forest + Request Frequency Analysis
# ──────────────────────────────────────────────────────────────────────────────

class MLAnomalyDetector:
    """
    Detects anomalous request patterns using:
    1. Isolation Forest (multivariate anomaly detection)
    2. Request frequency analysis (burst detection)
    3. Behavioral baseline learning
    """
    
    def __init__(
        self,
        model_file="ml_models/anomaly_model.pkl",
        scaler_file="ml_models/scaler.pkl",
        training_threshold=100,
        contamination=0.1,
        freq_threshold=50
    ):
        self.model_file = model_file
        self.scaler_file = scaler_file
        self.training_threshold = training_threshold
        self.contamination = contamination
        self.freq_threshold = freq_threshold  # Requests per minute threshold
        
        self.model = None
        self.scaler = None
        self.request_history = deque(maxlen=10000)  # Store last 10k requests
        self.ip_frequency = defaultdict(lambda: deque(maxlen=600))  # 10 min window
        self.baseline_patterns = {}
        
        self.is_trained = False
        self.training_data = deque(maxlen=training_threshold)
        
        # Create model directory
        os.makedirs(os.path.dirname(model_file) if os.path.dirname(model_file) else ".", exist_ok=True)
        
        # Load existing model
        self._load_model()
    
    def extract_features(self, request_data: dict) -> np.ndarray:
        """
        Extract numerical features from request for ML analysis.
        
        Features:
        1. Request body length
        2. Header count
        3. Query parameter count
        4. Special character density
        5. URL path depth
        6. Pattern entropy (randomness)
        """
        features = []
        
        try:
            # 1. Body length
            body = request_data.get("body", "")
            features.append(min(len(body), 1000))  # Cap at 1000
            
            # 2. Header count
            headers = request_data.get("headers", {})
            features.append(len(headers))
            
            # 3. Query parameter count
            query_params = request_data.get("query_params", {})
            features.append(len(query_params))
            
            # 4. Special character density (0-1)
            special_chars = sum(1 for c in body if not c.isalnum() and c != ' ')
            special_density = special_chars / max(len(body), 1)
            features.append(special_density)
            
            # 5. URL path depth (number of slashes)
            path = request_data.get("path", "")
            path_depth = path.count("/")
            features.append(path_depth)
            
            # 6. Pattern entropy (measure of randomness)
            entropy = self._calculate_entropy(body)
            features.append(entropy)
            
            # 7. HTTP method encoding
            method_map = {"GET": 1, "POST": 2, "PUT": 3, "DELETE": 4, "PATCH": 5, "HEAD": 6}
            method = request_data.get("method", "GET")
            features.append(method_map.get(method, 0))
            
            return np.array(features, dtype=float).reshape(1, -1)
        
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            return np.zeros((1, 7))
    
    def _calculate_entropy(self, data: str) -> float:
        """Calculate Shannon entropy (randomness measure)."""
        if not data:
            return 0.0
        
        freq = defaultdict(int)
        for char in data:
            freq[char] += 1
        
        entropy = 0.0
        data_len = len(data)
        for count in freq.values():
            p = count / data_len
            entropy -= p * np.log2(p) if p > 0 else 0
        
        return entropy / 8  # Normalize to 0-1 (max entropy for 8-bit)
    
    def record_request(self, ip: str, request_data: dict):
        """Record request for training and frequency analysis."""
        timestamp = datetime.now()
        
        # Store for frequency analysis
        self.ip_frequency[ip].append(timestamp)
        
        # Store for model training
        features = self.extract_features(request_data)
        self.request_history.append({
            "timestamp": timestamp,
            "ip": ip,
            "features": features,
            "data": request_data
        })
        
        # Add to training data if not trained
        if not self.is_trained:
            self.training_data.append(features)
            
            if len(self.training_data) >= self.training_threshold:
                self.train_model()
    
    def train_model(self):
        """Train Isolation Forest on collected normal traffic."""
        if len(self.training_data) < 10:
            logger.warning("Not enough training data yet")
            return
        
        try:
            training_features = np.vstack([f for f in self.training_data])
            
            # Normalize features
            from sklearn.preprocessing import StandardScaler
            self.scaler = StandardScaler()
            scaled_features = self.scaler.fit_transform(training_features)
            
            # Train Isolation Forest
            self.model = IsolationForest(
                contamination=self.contamination,
                random_state=42,
                n_estimators=100,
                max_samples="auto"
            )
            self.model.fit(scaled_features)
            
            self.is_trained = True
            
            # Save model
            self._save_model()
            
            logger.info(f"✅ ML Model trained on {len(training_features)} samples")
        
        except Exception as e:
            logger.error(f"Error training model: {e}")
    
    def detect_anomaly(self, ip: str, request_data: dict) -> dict:
        """
        Detect if request is anomalous.
        
        Returns: {
            "is_anomaly": bool,
            "anomaly_score": float (0-1),
            "reason": str,
            "confidence": float
        }
        """
        results = {
            "is_anomaly": False,
            "anomaly_score": 0.0,
            "reason": "",
            "confidence": 0.0
        }
        
        # Check frequency anomaly first (fast)
        freq_anomaly = self._check_frequency_anomaly(ip)
        if freq_anomaly["is_anomaly"]:
            results.update(freq_anomaly)
            return results
        
        # Check ML anomaly (if model trained)
        if self.is_trained and self.model:
            ml_anomaly = self._check_ml_anomaly(request_data)
            results.update(ml_anomaly)
        
        return results
    
    def _check_frequency_anomaly(self, ip: str) -> dict:
        """Detect burst attacks (many requests in short time)."""
        now = datetime.now()
        
        # Remove old timestamps (older than 1 minute)
        while self.ip_frequency[ip] and (now - self.ip_frequency[ip][0]).total_seconds() > 60:
            self.ip_frequency[ip].popleft()
        
        req_count = len(self.ip_frequency[ip])
        
        if req_count > self.freq_threshold:
            return {
                "is_anomaly": True,
                "anomaly_score": min(1.0, req_count / (self.freq_threshold * 2)),
                "reason": f"Frequency anomaly: {req_count} requests/min (threshold: {self.freq_threshold})",
                "confidence": 0.95
            }
        
        return {"is_anomaly": False}
    
    def _check_ml_anomaly(self, request_data: dict) -> dict:
        """Detect anomalous request patterns using Isolation Forest."""
        try:
            features = self.extract_features(request_data)
            scaled_features = self.scaler.transform(features)
            
            # Get anomaly score (-1 = anomaly, 1 = normal)
            prediction = self.model.predict(scaled_features)[0]
            anomaly_score = self.model.score_samples(scaled_features)[0]
            
            # Normalize score to 0-1 range
            normalized_score = 1 / (1 + np.exp(anomaly_score))  # Sigmoid normalization
            
            if prediction == -1:  # Anomaly detected
                return {
                    "is_anomaly": True,
                    "anomaly_score": normalized_score,
                    "reason": f"ML anomaly detected (isolation forest score: {anomaly_score:.2f})",
                    "confidence": 0.85
                }
            
            return {"is_anomaly": False}
        
        except Exception as e:
            logger.error(f"Error in ML anomaly check: {e}")
            return {"is_anomaly": False}
    
    def _save_model(self):
        """Save trained model to disk."""
        try:
            with open(self.model_file, "wb") as f:
                pickle.dump(self.model, f)
            with open(self.scaler_file, "wb") as f:
                pickle.dump(self.scaler, f)
            logger.info(f"Model saved to {self.model_file}")
        except Exception as e:
            logger.error(f"Error saving model: {e}")
    
    def _load_model(self):
        """Load trained model from disk."""
        try:
            if os.path.exists(self.model_file) and os.path.exists(self.scaler_file):
                with open(self.model_file, "rb") as f:
                    self.model = pickle.load(f)
                with open(self.scaler_file, "rb") as f:
                    self.scaler = pickle.load(f)
                self.is_trained = True
                logger.info(f"Model loaded from {self.model_file}")
        except Exception as e:
            logger.error(f"Error loading model: {e}")
    
    def get_baseline_stats(self, ip: str) -> dict:
        """Get baseline statistics for an IP."""
        if ip not in self.baseline_patterns:
            return None
        
        return self.baseline_patterns[ip]
    
    def update_baseline(self, ip: str, request_data: dict):
        """Update baseline pattern for IP."""
        if ip not in self.baseline_patterns:
            self.baseline_patterns[ip] = {
                "first_seen": datetime.now().isoformat(),
                "request_count": 0,
                "avg_body_length": 0,
                "avg_entropy": 0
            }
        
        baseline = self.baseline_patterns[ip]
        baseline["request_count"] += 1
        baseline["last_seen"] = datetime.now().isoformat()