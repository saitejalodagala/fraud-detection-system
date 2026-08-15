"""
Unit tests for SMS Smishing & Phishing Detection Engine.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ml")))

from sms_engine import SMSEngine

@pytest.fixture
def sms_engine():
    model_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "ml", "models", "sms_model.joblib"))
    engine = SMSEngine(model_path=model_path)
    return engine

def test_smishing_kyc_url(sms_engine):
    msg = "DEAR CUSTOMER, YOUR HDFC ACCOUNT IS BLOCKED DUE TO PENDING KYC. CLICK HTTP://BIT.LY/HDFC-KYC-UPDATE IMMEDIATELY TO UNLOCK."
    res = sms_engine.analyze(msg, sender="INFO-ALERT")
    assert res["smishing_score"] >= 70.0
    assert res["risk_level"] in ["CRITICAL_FRAUD", "SUSPICIOUS"]
    assert len(res["threat_indicators"]) > 0
    assert len(res["urls_detected"]) > 0

def test_smishing_lottery_prize(sms_engine):
    msg = "CONGRATULATIONS! You have won $50,000 lottery from Amazon Promo. Claim cash reward immediately at http://promo-claim-reward.xyz/win"
    res = sms_engine.analyze(msg, sender="+19876543210")
    assert res["smishing_score"] >= 70.0
    assert "CRITICAL_FRAUD" == res["risk_level"]

def test_smishing_apk_download(sms_engine):
    msg = "Your mobile banking app is expired. Install mandatory bank security patch APK: http://192.168.1.50/bank-patch.apk"
    res = sms_engine.analyze(msg)
    assert res["smishing_score"] >= 75.0
    assert any("APK" in ind or "Raw IP" in ind for ind in res["threat_indicators"])

def test_legitimate_bank_otp(sms_engine):
    msg = "Your one-time password for NetBanking login is 849201. Valid for 5 mins. Never share OTP with anyone - Chase Bank."
    res = sms_engine.analyze(msg, sender="CHASE")
    assert res["smishing_score"] < 40.0
    assert res["risk_level"] == "SAFE"

def test_legitimate_debit_alert(sms_engine):
    msg = "USD 45.20 debited from card ending 1049 on 15-Aug-2024 at Starbucks. Avl Bal: USD 3,420.00."
    res = sms_engine.analyze(msg, sender="CHASE")
    assert res["smishing_score"] < 35.0
    assert res["risk_level"] == "SAFE"
