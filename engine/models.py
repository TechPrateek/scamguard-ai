from pydantic import BaseModel, Field
from typing import List, Dict, Optional, Any

class Transaction(BaseModel):
    id: str = Field(..., example="tx_1001")
    sender_id: str = Field(..., example="usr_alice")
    receiver_id: str = Field(..., example="usr_bob")
    amount: float = Field(..., ge=0.01, example=4500.0)
    timestamp: float = Field(..., example=1700000000.0)
    device_fingerprint: str = Field(..., example="dev_a1b2c3")
    ip_address: str = Field(..., example="192.168.1.100")
    currency: str = Field("USD", example="USD")
    metadata: Dict[str, Any] = Field(default_factory=dict)

class GuardrailResult(BaseModel):
    is_blocked: bool
    violations: List[str]
    applied_rules: List[str]

class MLScoreResult(BaseModel):
    risk_score: float = Field(..., ge=0.0, le=1.0)
    feature_attributions: Dict[str, float]
    inference_time_ms: float

class GraphAnomalyResult(BaseModel):
    ring_detected: bool
    cycle_detected: bool
    cluster_size: int
    shared_device_count: int
    shared_ip_count: int
    suspicious_paths: List[List[str]]
    anomaly_score: float

class StructuredLLMIncident(BaseModel):
    summary: str = Field(..., description="Concise root-cause summary for fraud investigators")
    confidence: float = Field(..., ge=0.0, le=1.0)
    attack_vector: str = Field(..., description="E.g., Mule Account Ring, Velocity Surge, Device Spoofing")
    recommended_action: str = Field(..., description="Actionable response e.g. Freeze receiver wallet & flag device")

class ScamGuardScanResult(BaseModel):
    transaction_id: str
    action: str = Field(..., description="APPROVE, REVIEW, or BLOCK")
    overall_risk_score: int = Field(..., ge=0, le=100)
    ml_metrics: MLScoreResult
    graph_metrics: GraphAnomalyResult
    guardrail_metrics: GuardrailResult
    llm_analysis: Optional[StructuredLLMIncident] = None
    latency_ms: float

class GraphVisualizationData(BaseModel):
    nodes: List[Dict[str, Any]]
    edges: List[Dict[str, Any]]
