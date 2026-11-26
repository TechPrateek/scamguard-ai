from typing import Optional, Dict, Any
from .models import Transaction, MLScoreResult, GraphAnomalyResult, GuardrailResult, StructuredLLMIncident

class LLMIncidentAgent:
    """
    Pillar 4: LLM Agent & Structured Incident Explainer.
    
    Synthesizes signals from Graph Traversal, Vectorized ML, and Policy Guardrails
    into actionable, structured incident analyses using strict Pydantic schemas.
    """
    def __init__(self):
        pass

    def analyze_incident(
        self,
        tx: Transaction,
        ml: MLScoreResult,
        graph: GraphAnomalyResult,
        guardrail: GuardrailResult
    ) -> StructuredLLMIncident:
        """
        Generates structured incident reasoning explaining the exact attack vector
        and operational response for risk operations teams.
        """
        # Determine primary attack vector
        if guardrail.is_blocked:
            attack_vector = "Policy & Regulatory Guardrail Breach"
            summary = (
                f"Immediate security block triggered for transaction {tx.id} (${tx.amount:,.2f}). "
                f"Violated rules: {'; '.join(guardrail.violations)}."
            )
            confidence = 0.99
            rec_action = "Reject transaction, flag sender entity, and initiate automated compliance review."

        elif graph.ring_detected or graph.cycle_detected:
            attack_vector = "Coordinated Mule Account Ring"
            summary = (
                f"Entity graph traversal identified coordinated cluster activity around {tx.sender_id}. "
                f"Detected {graph.cluster_size} connected entities sharing {graph.shared_device_count} devices. "
                f"{'Wash trading cycle discovered: ' + ' -> '.join(graph.suspicious_paths[0]) if graph.suspicious_paths else 'High graph centrality anomaly.'}"
            )
            confidence = 0.92
            rec_action = "Temporarily suspend sender & receiver wallets; require multi-factor identity re-verification."

        elif ml.risk_score >= 0.70:
            top_factors = sorted(ml.feature_attributions.items(), key=lambda x: x[1], reverse=True)
            factor_str = ", ".join([f"{k} ({v*100:.0f}%)" for k, v in top_factors[:2]])
            attack_vector = "High-Velocity Behavioral Anomaly"
            summary = (
                f"Statistical risk score is high ({ml.risk_score*100:.1f}/100). "
                f"Primary risk drivers: {factor_str} for amount ${tx.amount:,.2f}."
            )
            confidence = round(ml.risk_score, 2)
            rec_action = "Trigger step-up 2FA and pause payout settlement for 2 hours."

        else:
            attack_vector = "Benign Organic Activity"
            summary = (
                f"Transaction {tx.id} shows clean graph connectivity, normal velocity, "
                f"and low ML risk score ({ml.risk_score*100:.1f}/100)."
            )
            confidence = 0.95
            rec_action = "Approve and settle transaction immediately."

        return StructuredLLMIncident(
            summary=summary,
            confidence=confidence,
            attack_vector=attack_vector,
            recommended_action=rec_action
        )
