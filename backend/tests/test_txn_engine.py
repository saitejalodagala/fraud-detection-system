"""
Unit tests for Bank Transaction Fraud & Anomaly Detection Engine.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ml")))

from transaction_engine import TransactionEngine

@pytest.fixture
def txn_engine():
    model_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ml", "models", "txn_model.joblib"))
    engine = TransactionEngine(model_path=model_path)
    return engine

def test_legitimate_normal_transaction(txn_engine):
    # Customer baseline $80, normal lunch spend of $65 in same city
    payload = {
        "amount": 65.0,
        "user_baseline_mean": 80.0,
        "user_baseline_std": 25.0,
        "category": "restaurant",
        "loc_prev": {"lat": 40.7128, "lon": -74.0060}, # NYC
        "loc_curr": {"lat": 40.7150, "lon": -74.0020}, # NYC
        "time_elapsed_mins": 120.0,
        "hour_of_day": 13,
        "is_new_device": 0,
        "is_foreign_ip": 0,
        "is_proxy_or_vpn": 0,
        "txn_count_5m": 1,
        "txn_count_1h": 1,
        "txn_count_24h": 2,
        "failed_pin_attempts": 0
    }
    res = txn_engine.score_transaction(payload)
    assert res["fraud_score"] < 40.0
    assert res["decision"] == "APPROVE"

def test_impossible_geo_velocity_fraud(txn_engine):
    # NYC to London (5,567 km) in 25 minutes -> Speed > 13,000 km/h!
    payload = {
        "amount": 450.0,
        "user_baseline_mean": 80.0,
        "user_baseline_std": 25.0,
        "category": "online_retail",
        "loc_prev": {"lat": 40.7128, "lon": -74.0060}, # NYC
        "loc_curr": {"lat": 51.5074, "lon": -0.1278},  # London
        "time_elapsed_mins": 25.0,
        "hour_of_day": 14,
        "is_new_device": 1,
        "is_foreign_ip": 1,
        "is_proxy_or_vpn": 1,
        "txn_count_5m": 1,
        "txn_count_1h": 2,
        "txn_count_24h": 3,
        "failed_pin_attempts": 0
    }
    res = txn_engine.score_transaction(payload)
    assert res["fraud_score"] >= 65.0
    assert res["geo_speed_kmh"] > 1000.0
    assert any(rf["factor"] == "Impossible Geo-Velocity" for rf in res["risk_factors"])

def test_extreme_amount_deviation_spike(txn_engine):
    # Customer mean is $50, sudden $4,800 wire/crypto transfer on new device
    payload = {
        "amount": 4800.0,
        "user_baseline_mean": 50.0,
        "user_baseline_std": 15.0,
        "category": "wire_transfer_remittance",
        "loc_prev": {"lat": 40.7128, "lon": -74.0060},
        "loc_curr": {"lat": 40.7128, "lon": -74.0060},
        "time_elapsed_mins": 60.0,
        "hour_of_day": 3, # 3 AM
        "is_new_device": 1,
        "is_foreign_ip": 0,
        "is_proxy_or_vpn": 1,
        "txn_count_5m": 1,
        "txn_count_1h": 2,
        "txn_count_24h": 3,
        "failed_pin_attempts": 1
    }
    res = txn_engine.score_transaction(payload)
    assert res["fraud_score"] >= 80.0
    assert res["decision"] == "DECLINE_AND_FREEZE"
    assert any("Extreme Amount Deviation" in rf["factor"] for rf in res["risk_factors"])

def test_rapid_velocity_card_draining(txn_engine):
    # 6 transactions within 5 minutes
    payload = {
        "amount": 250.0,
        "user_baseline_mean": 80.0,
        "user_baseline_std": 20.0,
        "category": "electronics",
        "loc_prev": {"lat": 40.7128, "lon": -74.0060},
        "loc_curr": {"lat": 40.7128, "lon": -74.0060},
        "time_elapsed_mins": 2.0,
        "hour_of_day": 16,
        "is_new_device": 0,
        "is_foreign_ip": 0,
        "is_proxy_or_vpn": 0,
        "txn_count_5m": 6,
        "txn_count_1h": 12,
        "txn_count_24h": 15,
        "failed_pin_attempts": 2
    }
    res = txn_engine.score_transaction(payload)
    assert res["fraud_score"] >= 65.0
    assert any("Burst" in rf["factor"] for rf in res["risk_factors"])
