import os
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from typing import List, Dict, Any

from engine.models import Transaction, ScamGuardScanResult
from engine.coordinator import ScamGuardPlatform

app = FastAPI(
    title="ScamGuardAi - AI Payment Risk Intelligence",
    description="4-Pillar AI Risk Platform with Graph BFS, Vectorized ML, Policy Guardrails, and LLMs",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

platform = ScamGuardPlatform()

# Pre-populate sample transactions to demonstrate coordinated mule rings
SAMPLE_TXS = [
    Transaction(id="tx_01", sender_id="usr_alice", receiver_id="usr_mule_1", amount=1200.0, timestamp=1700000001.0, device_fingerprint="dev_shared_99", ip_address="10.0.0.1"),
    Transaction(id="tx_02", sender_id="usr_mule_1", receiver_id="usr_mule_2", amount=1150.0, timestamp=1700000002.0, device_fingerprint="dev_shared_99", ip_address="10.0.0.1"),
    Transaction(id="tx_03", sender_id="usr_mule_2", receiver_id="usr_alice", amount=1100.0, timestamp=1700000003.0, device_fingerprint="dev_shared_99", ip_address="10.0.0.1"),
]

for stx in SAMPLE_TXS:
    platform.scan_transaction(stx)

@app.post("/api/scan", response_model=ScamGuardScanResult)
def scan_transaction_endpoint(tx: Transaction):
    try:
        return platform.scan_transaction(tx)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/graph")
def get_graph_data():
    return platform.graph.get_visualization_payload()

@app.get("/api/history", response_model=List[ScamGuardScanResult])
def get_scan_history():
    return platform.scan_history

static_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")
if os.path.exists(static_dir):
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

@app.get("/")
def get_index():
    index_path = os.path.join(static_dir, "index.html")
    if os.path.exists(index_path):
        return FileResponse(index_path)
    return {"message": "ScamGuardAi API is online. Visit /docs for Swagger UI"}
