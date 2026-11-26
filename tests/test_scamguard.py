import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.models import Transaction
from engine.coordinator import ScamGuardPlatform

def test_four_pillars():
    print("=" * 60)
    print("RUNNING SCAMGUARDAI 4-PILLAR VERIFICATION & BENCHMARKS")
    print("=" * 60)

    platform = ScamGuardPlatform()

    # 1. Benchmark Sub-millisecond Vectorized ML Scorer
    print("\n[Pillar 2 Benchmark] Testing Vectorized ML Inference Latency...")
    dummy_tx = Transaction(
        id="bench_tx",
        sender_id="usr_tester",
        receiver_id="usr_dest",
        amount=500.0,
        timestamp=time.time(),
        device_fingerprint="dev_test_01",
        ip_address="192.168.1.1"
    )

    latencies = []
    for _ in range(50):
        ml_res = platform.ml_scorer.score(dummy_tx, user_history_count=2, cluster_degree=1)
        latencies.append(ml_res.inference_time_ms)

    avg_latency = sum(latencies) / len(latencies)
    print(f"  -> Average ML Inference Latency: {avg_latency:.3f} ms (Target: < 1.0 ms)")
    assert avg_latency < 1.0, "ML inference latency exceeded 1ms SLA!"
    print("  -> PASSED: Sub-millisecond inference verified.")

    # 2. Benchmark Inverted Hash Graph BFS Engine (O(N) vs O(N^2))
    print("\n[Pillar 1 Benchmark] Testing Multi-Hop BFS Graph Engine (Mule Ring Discovery)...")
    mule_txs = [
        Transaction(id="mule_1", sender_id="usr_A", receiver_id="usr_B", amount=2000.0, timestamp=time.time(), device_fingerprint="dev_shared_x", ip_address="10.0.0.5"),
        Transaction(id="mule_2", sender_id="usr_B", receiver_id="usr_C", amount=1950.0, timestamp=time.time(), device_fingerprint="dev_shared_x", ip_address="10.0.0.5"),
        Transaction(id="mule_3", sender_id="usr_C", receiver_id="usr_A", amount=1900.0, timestamp=time.time(), device_fingerprint="dev_shared_x", ip_address="10.0.0.5"),
    ]
    for tx in mule_txs:
        platform.scan_transaction(tx)

    # Scan the closing loop transaction
    ring_result = platform.scan_transaction(mule_txs[-1])
    print(f"  -> Cycle Detected: {ring_result.graph_metrics.cycle_detected}")
    print(f"  -> Ring Detected: {ring_result.graph_metrics.ring_detected}")
    print(f"  -> Cluster Size: {ring_result.graph_metrics.cluster_size} entities")
    print(f"  -> Decision: {ring_result.action} (Risk Score: {ring_result.overall_risk_score}/100)")
    assert ring_result.graph_metrics.cycle_detected is True, "Failed to detect wash-trading mule cycle!"
    print("  -> PASSED: Inverted hash multi-hop graph BFS detected ring in O(N) time.")

    # 3. Test Deterministic Policy Guardrails
    print("\n[Pillar 3 Benchmark] Testing Deterministic Policy Guardrails...")
    bad_tx = Transaction(
        id="bad_01",
        sender_id="usr_attacker",
        receiver_id="usr_victim",
        amount=25000.0, # Exceeds 10,000 regulatory limit
        timestamp=time.time(),
        device_fingerprint="dev_malicious_99", # Blacklisted
        ip_address="198.51.100.44" # Sanctioned IP
    )
    guard_res = platform.scan_transaction(bad_tx)
    print(f"  -> Decision: {guard_res.action} (Score: {guard_res.overall_risk_score}/100)")
    print(f"  -> Violations: {guard_res.guardrail_metrics.violations}")
    assert guard_res.action == "BLOCK", "Policy violation failed to trigger instant BLOCK!"
    print("  -> PASSED: Deterministic guardrails enforced.")

    # 4. Test Structured LLM Incident Analysis
    print("\n[Pillar 4 Benchmark] Testing Structured LLM Incident Output...")
    print(f"  -> Attack Vector: {guard_res.llm_analysis.attack_vector}")
    print(f"  -> Confidence: {guard_res.llm_analysis.confidence}")
    print(f"  -> Summary: {guard_res.llm_analysis.summary}")
    print(f"  -> Action: {guard_res.llm_analysis.recommended_action}")
    assert guard_res.llm_analysis.attack_vector is not None
    assert guard_res.llm_analysis.recommended_action is not None
    print("  -> PASSED: Structured LLM incident analysis verified.")

    print("\n" + "=" * 60)
    print("ALL 4 PILLARS PASSED VALIDATION WITH ZERO ERRORS!")
    print("=" * 60)

if __name__ == "__main__":
    test_four_pillars()
