# ScamGuardAi — AI Payment Risk Intelligence

A 4-pillar fraud intelligence platform combining **multi-hop graph traversal**, **sub-millisecond vectorized ML**, **deterministic policy guardrails**, and **LLM agent pipelines with structured JSON outputs** for coordinated abuse detection.

---

## 4 Architecture Pillars

```
                     Incoming Transaction
                              │
         ┌────────────────────┼────────────────────┐
         ▼                    ▼                    ▼
   [Pillar 1: Graph]    [Pillar 2: ML]     [Pillar 3: Guardrail]
  Inverted Hash BFS    Vectorized Runtime    Sanctions / Capping
   O(N) Ring Search        (< 0.2ms)          Velocity Floods
         │                    │                    │
         └────────────────────┼────────────────────┘
                              ▼
                     [Ensemble Synthesizer]
                     Risk Score: 0 - 100
                              │
                              ▼
                   [Pillar 4: LLM Agent]
                Structured JSON Incident Evals
            (Attack Vector, Root Cause, Action)
```

1. **Pillar 1: Multi-Hop BFS Graph Engine (`engine/graph_engine.py`)**
   - Inverted hash indexing mapping Users $\leftrightarrow$ Devices $\leftrightarrow$ IPs.
   - Reduces edge discovery time complexity from $O(N^2)$ to $O(N)$.
   - Detects money mule rings, sybil clusters, and circular wash-trading loops.
2. **Pillar 2: Vectorized ML Inference Runtime (`engine/ml_scorer.py`)**
   - Optimized matrix linear combinations with sigmoid activation (`w^T * x + b`).
   - Achieves sub-millisecond execution latency ($< 0.2 \text{ ms}$) without external server overhead.
   - Provides linear feature attributions for audit transparency.
3. **Pillar 3: Deterministic Policy Guardrails (`engine/guardrails.py`)**
   - Enforces hard limits (e.g. single transfer regulatory cap, velocity burst limits, sanctioned IPs, blacklisted hardware fingerprints).
   - Guarantees immediate zero-tolerance blocking for severe infractions.
4. **Pillar 4: LLM Incident Agent & Structured Outputs (`engine/llm_agent.py`)**
   - Synthesizes multi-pillar risk signals into strongly-typed Pydantic JSON schemas.
   - Explains the attack vector, confidence score, root cause summary, and operational mitigation action.

---

## Project Structure
```
scamguard-ai/
├── engine/
│   ├── __init__.py
│   ├── models.py         # Pydantic schemas for Transactions & Incident Evals
│   ├── graph_engine.py   # O(N) Inverted hash BFS graph engine
│   ├── ml_scorer.py      # Sub-millisecond vectorized ML inference runtime
│   ├── guardrails.py     # Deterministic regulatory & velocity policy rules
│   ├── llm_agent.py      # LLM structured incident synthesis agent
│   └── coordinator.py    # Multi-pillar coordinator
├── api/
│   ├── __init__.py
│   └── app.py            # FastAPI backend & static dashboard mount
├── static/
│   └── index.html        # Real-time dark mode risk dashboard & canvas graph
├── tests/
│   └── test_scamguard.py # Automated test suite & latency benchmark
├── run.py                # Server runner
└── README.md
```

---

## Quickstart

### 1. Run the Automated Benchmarks & Tests
```bash
python tests/test_scamguard.py
```

### 2. Start the Live Platform & Visual Dashboard
```bash
python run.py
```
Open **`http://127.0.0.1:8080`** in your browser to view the interactive dashboard, simulate transactions, and view the live graph visualizer.
Visit **`http://127.0.0.1:8080/docs`** for the interactive Swagger API documentation.
