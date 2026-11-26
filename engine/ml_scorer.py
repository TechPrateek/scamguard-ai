import time
import numpy as np
from typing import Dict, Any, List
from .models import Transaction, MLScoreResult

class VectorizedMLRiskScorer:
    """
    Pillar 2: Sub-millisecond Vectorized ML Inference Runtime.
    
    Transforms raw transaction and user behavioral signals into a normalized
    feature vector and executes optimized matrix operations (W * x + b) with
    sigmoid activation, delivering sub-millisecond scoring (< 1ms) without
    heavy model server overhead.
    """
    def __init__(self):
        # Feature weights calibrated for payment risk detection
        self.feature_names = [
            "log_amount",
            "velocity_1h",
            "is_new_device",
            "is_cross_border",
            "off_hours_activity",
            "cluster_degree"
        ]
        # Pre-trained logistic model weights
        self.weights = np.array([0.45, 0.75, 0.60, 0.50, 0.30, 0.85], dtype=np.float32)
        self.bias = -2.10

    def extract_features(self, tx: Transaction, user_history_count: int, cluster_degree: int) -> np.ndarray:
        """Extracts normalized numerical feature vector."""
        log_amount = float(np.log1p(tx.amount) / 10.0) # Scaled log amount
        velocity_norm = min(1.0, user_history_count / 10.0) # Tx velocity
        is_new_device = 1.0 if user_history_count == 0 else 0.0
        is_cross_border = 1.0 if tx.metadata.get("cross_border", False) else 0.0
        off_hours = 1.0 if tx.metadata.get("off_hours", False) else 0.0
        degree_norm = min(1.0, cluster_degree / 8.0)

        return np.array([
            log_amount,
            velocity_norm,
            is_new_device,
            is_cross_border,
            off_hours,
            degree_norm
        ], dtype=np.float32)

    def score(self, tx: Transaction, user_history_count: int = 1, cluster_degree: int = 1) -> MLScoreResult:
        start_t = time.perf_counter()

        features = self.extract_features(tx, user_history_count, cluster_degree)
        
        # Vectorized linear combination: z = w^T * x + b
        raw_logit = float(np.dot(self.weights, features) + self.bias)
        
        # Vectorized Sigmoid activation: 1 / (1 + e^-z)
        risk_score = 1.0 / (1.0 + np.exp(-raw_logit))
        risk_score = float(np.clip(risk_score, 0.0, 1.0))

        # Compute feature attributions (percentage contribution to total risk logit)
        attributions: Dict[str, float] = {}
        contributions = self.weights * features
        total_pos = float(np.sum(np.maximum(0, contributions))) + 1e-6
        for name, c in zip(self.feature_names, contributions):
            if c > 0:
                attributions[name] = round(float(c / total_pos), 3)

        elapsed_ms = (time.perf_counter() - start_t) * 1000.0

        return MLScoreResult(
            risk_score=round(risk_score, 4),
            feature_attributions=attributions,
            inference_time_ms=round(elapsed_ms, 3)
        )
