"""
Unit tests for Cross-Channel Threat Correlation Engine.
"""

import os
import sys
import pytest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ml")))

from correlation_engine import CorrelationEngine
from sms_engine import SMSEngine
from transaction_engine import TransactionEngine

@pytest.fixture
def correlation_setup():
    models_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ml", "models"))
    sms_engine = SMSEngine(model_path=os.path.join(models_dir, "sms_model.joblib"))
    txn_engine = TransactionEngine(model_path=os.path.join(models_dir, "txn_model.joblib"))
    corr_engine = CorrelationEngine(threat_window_minutes=60)
    return sms_engine, txn_engine, corr_engine

def test_cross_channel_threat_escalation(correlation_setup):
    sms_engine, txn_engine, corr_engine = correlation_setup
    account_id = "ACC-884912"
    
    # 1. Clean Baseline Transaction (Borderline amount: $280 vs $100 mean on a new device)
    # Without SMS threat, this might score moderately (~50 pts, Step-up 2FA)
    txn_payload = {
        "account_id": account_id,
        "amount": 280.0,
        "user_baseline_mean": 100.0,
        "user_baseline_std": 30.0,
        "category": "online_retail",
        "loc_prev": {"lat": 40.7128, "lon": -74.0060},
        "loc_curr": {"lat": 40.7128, "lon": -74.0060},
        "time_elapsed_mins": 30.0,
        "hour_of_day": 15,
        "is_new_device": 1,
        "is_foreign_ip": 0,
        "is_proxy_or_vpn": 0,
        "txn_count_5m": 1,
        "txn_count_1h": 1,
        "txn_count_24h": 2,
        "failed_pin_attempts": 0
    }
    
    clean_score = txn_engine.score_transaction(txn_payload)
    clean_corr = corr_engine.correlate_transaction(clean_score)
    assert clean_corr["cross_channel_boost"] == 0.0
    
    # 2. Ingest High-Risk Smishing SMS Event for Alice
    sms_text = "URGENT: Your Chase account ending 4912 is suspended due to KYC. Update pan card immediately at http://bit.ly/chase-kyc-verify"
    sms_res = sms_engine.analyze(sms_text)
    corr_engine.record_sms_event(account_id, sms_res)
    
    threat_status = corr_engine.get_account_threat_level(account_id)
    assert threat_status["active_threat"] is True
    assert threat_status["current_threat_score"] >= 70.0
    
    # 3. Now re-evaluate the transaction under the active smishing window!
    boosted_corr = corr_engine.correlate_transaction(clean_score)
    assert boosted_corr["cross_channel_boost"] > 20.0
    assert boosted_corr["unified_score"] > clean_corr["unified_score"]
    assert boosted_corr["final_decision"] in ["STEP_UP_2FA", "DECLINE_AND_FREEZE"]
    assert len(boosted_corr["correlation_reasons"]) > 0

def test_account_reset(correlation_setup):
    sms_engine, txn_engine, corr_engine = correlation_setup
    account_id = "ACC-RESET-TEST"
    
    sms_res = {"smishing_score": 90.0, "risk_level": "CRITICAL_FRAUD", "threat_indicators": ["Phishing domain"]}
    corr_engine.record_sms_event(account_id, sms_res)
    
    threat_before = corr_engine.get_account_threat_level(account_id)
    assert threat_before["active_threat"] is True
    
    corr_engine.reset_account_state(account_id)
    threat_after = corr_engine.get_account_threat_level(account_id)
    assert threat_after["active_threat"] is False
