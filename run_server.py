"""
Server Runner for FraudSentinel AI.
Starts the FastAPI application and serves the SOC Studio UI on http://localhost:8000.
"""

import os
import sys

# Ensure UTF-8 output on Windows console
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import uvicorn

if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.abspath(__file__))
    api_dir = os.path.join(base_dir, "backend", "api")
    ml_dir = os.path.join(base_dir, "backend", "ml")
    
    sys.path.insert(0, api_dir)
    sys.path.insert(0, ml_dir)
    
    print("==================================================================")
    print("  [FraudSentinel AI] Unified Fraud Defense Platform")
    print("==================================================================")
    print("  - SMS Smishing & Phishing NLP Engine: ACTIVE")
    print("  - Bank Transaction Anomaly Engine: ACTIVE")
    print("  - Cross-Channel Threat Fusion Engine: ACTIVE")
    print("  - Real-Time SOC Telemetry Stream: READY")
    print("  ")
    print("  * Access the Web Studio at: http://localhost:8000")
    print("  * Swagger API Docs at:      http://localhost:8000/docs")
    print("==================================================================")
    
    uvicorn.run("backend.api.main:app", host="127.0.0.1", port=8000, reload=False)
