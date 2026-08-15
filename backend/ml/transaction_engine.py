"""
Bank Account Transaction Fraud & Anomaly Detection Engine.
Combines Statistical Baseline Deviation (Z-score), Geo-Velocity Impossibility Checks,
Rolling Transaction Velocity, Isolation Forest Anomaly Scoring, and Random Forest Classifier.
"""

import math
import os
import joblib
import numpy as np
from typing import Dict, List, Any, Optional, Tuple
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler

FEATURE_COLUMNS = [
    "amount",
    "user_baseline_mean",
    "user_baseline_std",
    "amount_to_mean_ratio",
    "amount_zscore",
    "time_elapsed_mins",
    "distance_km",
    "speed_kmh",
    "mcc_risk_weight",
    "hour_of_day",
    "is_new_device",
    "is_foreign_ip",
    "is_proxy_or_vpn",
    "txn_count_5m",
    "txn_count_1h",
    "txn_count_24h",
    "failed_pin_attempts"
]

MCC_RISK_MAP = {
    "grocery": 0.05,
    "restaurant": 0.08,
    "rideshare_transit": 0.05,
    "online_retail": 0.20,
    "electronics": 0.45,
    "crypto_exchange": 0.85,
    "wire_transfer_remittance": 0.80,
    "gambling_casino": 0.75,
    "jewelry_luxury": 0.60
}


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Calculates great-circle distance between two geographic coordinates in kilometers."""
    R = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = math.sin(dlat / 2.0)**2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2.0)**2
    c = 2 * math.asin(math.sqrt(min(1.0, max(0.0, a))))
    return R * c


class TransactionEngine:
    def __init__(self, model_path: Optional[str] = None):
        self.scaler: Optional[StandardScaler] = None
        self.iso_forest: Optional[IsolationForest] = None
        self.rf_classifier: Optional[RandomForestClassifier] = None
        self.is_trained: bool = False
        
        if model_path and os.path.exists(model_path):
            self.load_model(model_path)

    def extract_features(self, txn: Dict[str, Any]) -> Tuple[np.ndarray, Dict[str, Any]]:
        """
        Extracts and normalizes numerical features and calculates derived metrics like geo-velocity.
        """
        amount = float(txn.get("amount", 100.0))
        mean = float(txn.get("user_baseline_mean", 100.0))
        std = max(float(txn.get("user_baseline_std", 30.0)), 1.0)
        
        ratio = amount / max(mean, 1.0)
        zscore = (amount - mean) / std
        
        # Geo-velocity calculation
        loc1 = txn.get("loc_prev", {"lat": 40.7128, "lon": -74.0060})
        loc2 = txn.get("loc_curr", {"lat": 40.7128, "lon": -74.0060})
        time_elapsed_mins = max(float(txn.get("time_elapsed_mins", 60.0)), 0.1)
        
        dist_km = haversine_km(loc1["lat"], loc1["lon"], loc2["lat"], loc2["lon"])
        speed_kmh = dist_km / (time_elapsed_mins / 60.0)
        
        category = txn.get("category", "online_retail").lower()
        mcc_weight = MCC_RISK_MAP.get(category, 0.20)
        
        hour = int(txn.get("hour_of_day", 14))
        is_new_device = int(txn.get("is_new_device", 0))
        is_foreign_ip = int(txn.get("is_foreign_ip", 0))
        is_proxy_or_vpn = int(txn.get("is_proxy_or_vpn", 0))
        
        txn_5m = int(txn.get("txn_count_5m", 1))
        txn_1h = int(txn.get("txn_count_1h", 1))
        txn_24h = int(txn.get("txn_count_24h", 2))
        failed_pins = int(txn.get("failed_pin_attempts", 0))
        
        raw_values = [
            amount, mean, std, ratio, zscore,
            time_elapsed_mins, dist_km, speed_kmh,
            mcc_weight, hour, is_new_device, is_foreign_ip,
            is_proxy_or_vpn, txn_5m, txn_1h, txn_24h, failed_pins
        ]
        
        derived_metadata = {
            "amount": amount,
            "mean": mean,
            "std": std,
            "ratio": ratio,
            "zscore": zscore,
            "dist_km": dist_km,
            "speed_kmh": speed_kmh,
            "category": category,
            "mcc_weight": mcc_weight,
            "time_elapsed_mins": time_elapsed_mins,
            "hour": hour,
            "is_new_device": bool(is_new_device),
            "is_foreign_ip": bool(is_foreign_ip),
            "is_proxy_or_vpn": bool(is_proxy_or_vpn),
            "txn_5m": txn_5m,
            "txn_1h": txn_1h,
            "txn_24h": txn_24h,
            "failed_pins": failed_pins
        }
        
        return np.array(raw_values, dtype=np.float32).reshape(1, -1), derived_metadata

    def train(self, dataset: List[Dict[str, Any]]):
        """Trains Isolation Forest and Random Forest on multi-variate transactions."""
        X_list = []
        y_list = []
        
        for item in dataset:
            row = [item[col] for col in FEATURE_COLUMNS]
            X_list.append(row)
            y_list.append(item["label"])
            
        X = np.array(X_list, dtype=np.float32)
        y = np.array(y_list, dtype=np.int32)
        
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)
        
        # 1. Isolation Forest for unsupervised behavioral anomaly detection
        self.iso_forest = IsolationForest(
            n_estimators=120,
            contamination=0.20,
            random_state=42
        )
        self.iso_forest.fit(X_scaled)
        
        # 2. Supervised Random Forest Classifier
        self.rf_classifier = RandomForestClassifier(
            n_estimators=150,
            max_depth=12,
            class_weight="balanced",
            random_state=42
        )
        self.rf_classifier.fit(X, y)
        self.is_trained = True

    def save_model(self, filepath: str):
        """Saves model components to disk."""
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump({
            "scaler": self.scaler,
            "iso_forest": self.iso_forest,
            "rf_classifier": self.rf_classifier
        }, filepath)

    def load_model(self, filepath: str):
        """Loads models from disk."""
        data = joblib.load(filepath)
        self.scaler = data["scaler"]
        self.iso_forest = data["iso_forest"]
        self.rf_classifier = data["rf_classifier"]
        self.is_trained = True

    def score_transaction(self, txn: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluates a single transaction, returning comprehensive fraud score (0-100),
        decision status, anomaly flags, and SHAP-style explainable risk factors.
        """
        X_raw, meta = self.extract_features(txn)
        
        risk_factors: List[Dict[str, Any]] = []
        rule_score = 0.0
        
        # ---------------------------------------------------------
        # 1. Expert Banking Rule Engine & Heuristics
        # ---------------------------------------------------------
        
        # A. Impossible Travel (Geo-Velocity > 800 km/h)
        if meta["speed_kmh"] > 800.0:
            impact = 45.0 if meta["speed_kmh"] < 2500 else 60.0
            risk_factors.append({
                "factor": "Impossible Geo-Velocity",
                "severity": "CRITICAL",
                "impact": f"+{int(impact)} pts",
                "description": f"Calculated speed is {meta['speed_kmh']:,.1f} km/h ({meta['dist_km']:,.1f} km in {meta['time_elapsed_mins']} mins). Exceeds physical human travel limit."
            })
            rule_score += impact
        elif meta["speed_kmh"] > 250.0:
            risk_factors.append({
                "factor": "High Geo-Velocity Travel",
                "severity": "MEDIUM",
                "impact": "+15 pts",
                "description": f"Speed is {meta['speed_kmh']:.1f} km/h between consecutive transactions."
            })
            rule_score += 15.0
            
        # B. High Spending Baseline Deviation
        if meta["zscore"] >= 4.0 or meta["ratio"] >= 6.0:
            impact = 35.0 if meta["ratio"] < 12.0 else 45.0
            risk_factors.append({
                "factor": "Extreme Amount Deviation",
                "severity": "HIGH",
                "impact": f"+{int(impact)} pts",
                "description": f"Amount (${meta['amount']:,.2f}) is {meta['ratio']:.1f}x customer historical mean (${meta['mean']:,.2f}, Z-score: {meta['zscore']:.1f})."
            })
            rule_score += impact
        elif meta["zscore"] >= 2.5:
            risk_factors.append({
                "factor": "Elevated Transaction Amount",
                "severity": "MEDIUM",
                "impact": "+15 pts",
                "description": f"Amount (${meta['amount']:,.2f}) is {meta['ratio']:.1f}x higher than baseline (${meta['mean']:,.2f})."
            })
            rule_score += 15.0

        # C. Transaction Frequency & Rapid Velocity Bursts
        if meta["txn_5m"] >= 4 or meta["txn_1h"] >= 8:
            risk_factors.append({
                "factor": "Rapid Transaction Burst (Card Draining)",
                "severity": "CRITICAL",
                "impact": "+35 pts",
                "description": f"High frequency burst: {meta['txn_5m']} transactions in last 5 minutes ({meta['txn_1h']} in 1h)."
            })
            rule_score += 35.0
        elif meta["txn_5m"] >= 2:
            risk_factors.append({
                "factor": "Elevated Velocity",
                "severity": "LOW",
                "impact": "+10 pts",
                "description": f"{meta['txn_5m']} transactions within 5-minute window."
            })
            rule_score += 10.0

        # D. High-Risk Merchant Category Code (MCC)
        if meta["mcc_weight"] >= 0.75:
            impact = 20.0
            risk_factors.append({
                "factor": "High-Risk Merchant Category",
                "severity": "MEDIUM",
                "impact": "+20 pts",
                "description": f"Category '{meta['category'].replace('_', ' ').title()}' is a frequent vector for non-reversible fraud cashouts."
            })
            rule_score += impact

        # E. Digital Footprint & Environmental Anomaly
        if meta["is_new_device"]:
            rule_score += 12.0
            risk_factors.append({
                "factor": "Unrecognized Device Fingerprint",
                "severity": "LOW",
                "impact": "+12 pts",
                "description": "Transaction initiated from a previously unseen device/browser signature."
            })
            
        if meta["is_foreign_ip"] or meta["is_proxy_or_vpn"]:
            rule_score += 15.0
            risk_factors.append({
                "factor": "Anonymized Proxy / Foreign IP",
                "severity": "MEDIUM",
                "impact": "+15 pts",
                "description": "Connection originated from an international IP or commercial VPN/Tor exit node."
            })

        if meta["failed_pins"] >= 2:
            rule_score += 20.0
            risk_factors.append({
                "factor": "Multiple Prior PIN/CVV Failures",
                "severity": "HIGH",
                "impact": "+20 pts",
                "description": f"{meta['failed_pins']} failed authentication attempts within the past 24 hours."
            })

        # F. Time-of-Day Anomaly (Midnight ATO attacks)
        if meta["hour"] in [1, 2, 3, 4] and meta["ratio"] > 2.5:
            rule_score += 15.0
            risk_factors.append({
                "factor": "Off-Hours High-Value Activity",
                "severity": "MEDIUM",
                "impact": "+15 pts",
                "description": f"Unusual high-value transaction executed during pre-dawn hours ({meta['hour']:02d}:00)."
            })

        # ---------------------------------------------------------
        # 2. Machine Learning Model Scoring
        # ---------------------------------------------------------
        rf_prob = 0.0
        iso_anomaly_score = 0.0
        
        if self.is_trained and self.rf_classifier and self.scaler and self.iso_forest:
            # Supervised Random Forest probability
            probs = self.rf_classifier.predict_proba(X_raw)[0]
            rf_prob = float(probs[1])
            
            # Isolation Forest anomaly score: lower means more anomalous
            X_scaled = self.scaler.transform(X_raw)
            raw_iso_score = float(self.iso_forest.score_samples(X_scaled)[0])
            # Normalize iso_score into 0 (normal) to 1 (highly anomalous)
            iso_anomaly_score = max(0.0, min(1.0, -1.0 * raw_iso_score + 0.5))

        ml_score = (rf_prob * 0.70 + iso_anomaly_score * 0.30) * 100.0
        
        # ---------------------------------------------------------
        # 3. Hybrid Fusion & Final Score Calibration
        # ---------------------------------------------------------
        if rule_score >= 60.0:
            final_fraud_score = max(rule_score, 0.40 * ml_score + 0.60 * rule_score)
        elif self.is_trained:
            final_fraud_score = 0.55 * ml_score + 0.45 * rule_score
        else:
            final_fraud_score = rule_score
            
        final_fraud_score = round(min(max(final_fraud_score, 0.0), 100.0), 1)

        # ---------------------------------------------------------
        # 4. Bank Decision Policy
        # ---------------------------------------------------------
        if final_fraud_score >= 80.0:
            decision = "DECLINE_AND_FREEZE"
            decision_label = "Decline Transaction & Freeze Account"
            action_code = "BLOCK"
        elif final_fraud_score >= 55.0:
            decision = "STEP_UP_2FA"
            decision_label = "Step-Up Multi-Factor Authorization Required"
            action_code = "CHALLENGE"
        elif final_fraud_score >= 35.0:
            decision = "FLAG_MANUAL_REVIEW"
            decision_label = "Approve with Fraud Ops Monitoring"
            action_code = "MONITOR"
        else:
            decision = "APPROVE"
            decision_label = "Approved (Low Risk)"
            action_code = "ALLOW"

        return {
            "transaction_id": txn.get("transaction_id", f"TXN-{np.random.randint(100000, 999999)}"),
            "account_id": txn.get("account_id", "ACC-884912"),
            "amount": meta["amount"],
            "category": meta["category"],
            "fraud_score": final_fraud_score,
            "decision": decision,
            "decision_label": decision_label,
            "action_code": action_code,
            "ml_probability": round(rf_prob, 3),
            "anomaly_score": round(iso_anomaly_score, 3),
            "rule_score": round(rule_score, 1),
            "risk_factors": risk_factors,
            "geo_speed_kmh": round(meta["speed_kmh"], 1),
            "amount_zscore": round(meta["zscore"], 2),
            "amount_ratio": round(meta["ratio"], 2),
            "metadata": meta
        }
