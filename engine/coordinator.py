import time
from typing import List, Dict, Any
from .models import Transaction, ScamGuardScanResult
from .graph_engine import InvertedHashGraphEngine
from .ml_scorer import VectorizedMLRiskScorer
from .guardrails import DeterministicPolicyGuardrails
from .llm_agent import LLMIncidentAgent

class ScamGuardPlatform:
    """
    Main 4-Pillar Coordination Engine:
    Pillar 1: Multi-Hop BFS Graph Engine (O(N) with Inverted Hash Indexing)
    Pillar 2: Sub-millisecond Vectorized ML Inference Runtime
    Pillar 3: Deterministic Policy Guardrails
    Pillar 4: LLM Agent & Structured Incident Explainer
    """
    def __init__(self):
        self.graph = InvertedHashGraphEngine()
        self.ml_scorer = VectorizedMLRiskScorer()
        self.guardrails = DeterministicPolicyGuardrails()
        self.llm_agent = LLMIncidentAgent()
        
        # User velocity tracker
        self.user_tx_counts: Dict[str, int] = {}
        self.scan_history: List[ScamGuardScanResult] = []

    def scan_transaction(self, tx: Transaction) -> ScamGuardScanResult:
        t0 = time.perf_counter()

        # Update user activity counters
        self.user_tx_counts[tx.sender_id] = self.user_tx_counts.get(tx.sender_id, 0) + 1
        curr_user_count = self.user_tx_counts[tx.sender_id]

        # 1. Ingest & multi-hop graph BFS
        self.graph.ingest_transaction(tx)
        graph_metrics = self.graph.multi_hop_bfs_scan(tx.sender_id, max_depth=3)

        # 2. Vectorized ML scoring (< 1ms)
        ml_metrics = self.ml_scorer.score(
            tx,
            user_history_count=curr_user_count,
            cluster_degree=graph_metrics.cluster_size
        )

        # 3. Deterministic Policy Guardrails
        guardrail_metrics = self.guardrails.evaluate(
            tx,
            user_tx_count_last_minute=curr_user_count
        )

        # 4. Synthesize overall risk score (0 to 100)
        if guardrail_metrics.is_blocked:
            overall_score = 99
            action = "BLOCK"
        else:
            # Weighted ensemble: 50% ML + 50% Graph
            combined = (ml_metrics.risk_score * 0.50) + (graph_metrics.anomaly_score * 0.50)
            overall_score = int(round(combined * 100))
            if overall_score >= 70:
                action = "BLOCK"
            elif overall_score >= 40:
                action = "REVIEW"
            else:
                action = "APPROVE"

        # 5. LLM Structured Incident Synthesis
        llm_analysis = self.llm_agent.analyze_incident(
            tx,
            ml_metrics,
            graph_metrics,
            guardrail_metrics
        )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        result = ScamGuardScanResult(
            transaction_id=tx.id,
            action=action,
            overall_risk_score=overall_score,
            ml_metrics=ml_metrics,
            graph_metrics=graph_metrics,
            guardrail_metrics=guardrail_metrics,
            llm_analysis=llm_analysis,
            latency_ms=latency_ms
        )

        self.scan_history.append(result)
        return result
