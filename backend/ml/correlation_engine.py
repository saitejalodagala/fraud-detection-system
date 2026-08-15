"""
Cross-Channel Threat Correlation Engine (FraudSentinel Fusion).
Correlates incoming SMS threats, phishing reports, and real-time bank transactions.
Maintains customer security states and applies unified defense policies.
"""

import time
import math
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta

class CorrelationEngine:
    def __init__(self, threat_window_minutes: int = 120):
        self.threat_window_minutes = threat_window_minutes
        # In-memory account security state: {account_id: dict}
        self.account_states: Dict[str, Dict[str, Any]] = {}
        # Audit log of security events
        self.event_timeline: List[Dict[str, Any]] = []

    def record_sms_event(self, account_id: str, sms_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Registers an analyzed SMS event against a customer account.
        If the SMS is high risk / smishing, updates the account's active threat window.
        """
        now = datetime.now()
        score = float(sms_result.get("smishing_score", 0.0))
        
        if account_id not in self.account_states:
            self.account_states[account_id] = {
                "account_id": account_id,
                "active_smishing_threat": False,
                "last_sms_threat_score": 0.0,
                "last_sms_timestamp": None,
                "threat_decay_minutes": self.threat_window_minutes,
                "recent_sms_history": [],
                "account_locked": False
            }
            
        state = self.account_states[account_id]
        state["recent_sms_history"].append({
            "timestamp": now.isoformat(),
            "text": sms_result.get("text", ""),
            "smishing_score": score,
            "risk_level": sms_result.get("risk_level", "SAFE"),
            "threat_indicators": sms_result.get("threat_indicators", [])
        })
        
        # Keep history compact
        if len(state["recent_sms_history"]) > 10:
            state["recent_sms_history"] = state["recent_sms_history"][-10:]
            
        if score >= 45.0:
            state["active_smishing_threat"] = True
            state["last_sms_threat_score"] = score
            state["last_sms_timestamp"] = now
            
        timeline_entry = {
            "event_id": f"EVT-SMS-{len(self.event_timeline)+1:05d}",
            "type": "SMS_ALERT",
            "account_id": account_id,
            "timestamp": now.strftime("%H:%M:%S"),
            "score": score,
            "summary": f"SMS threat assessed: {sms_result.get('risk_level')} ({score} pts)",
            "details": sms_result.get("threat_indicators", [])
        }
        self.event_timeline.append(timeline_entry)
        
        return state

    def get_account_threat_level(self, account_id: str) -> Dict[str, Any]:
        """
        Calculates the active time-decayed smishing threat level for an account.
        Threat decays exponentially over the defined time window.
        """
        if account_id not in self.account_states:
            return {
                "active_threat": False,
                "current_threat_score": 0.0,
                "time_elapsed_mins": None,
                "decay_factor": 0.0
            }
            
        state = self.account_states[account_id]
        if not state["active_smishing_threat"] or state["last_sms_timestamp"] is None:
            return {
                "active_threat": False,
                "current_threat_score": 0.0,
                "time_elapsed_mins": None,
                "decay_factor": 0.0
            }
            
        elapsed_seconds = (datetime.now() - state["last_sms_timestamp"]).total_seconds()
        elapsed_mins = elapsed_seconds / 60.0
        
        if elapsed_mins > self.threat_window_minutes:
            state["active_smishing_threat"] = False
            return {
                "active_threat": False,
                "current_threat_score": 0.0,
                "time_elapsed_mins": round(elapsed_mins, 1),
                "decay_factor": 0.0
            }
            
        # Exponential time decay formula: decay = exp(-lambda * t)
        half_life_mins = 45.0
        decay_factor = math.exp(-math.log(2) * (elapsed_mins / half_life_mins))
        current_threat_score = state["last_sms_threat_score"] * decay_factor
        
        return {
            "active_threat": True,
            "initial_threat_score": state["last_sms_threat_score"],
            "current_threat_score": round(current_threat_score, 1),
            "time_elapsed_mins": round(elapsed_mins, 1),
            "decay_factor": round(decay_factor, 2)
        }

    def correlate_transaction(self, txn_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Correlates transaction risk with the customer's real-time SMS threat profile.
        If a smishing attack occurred within the threat window, the transaction's scrutiny escalates.
        """
        account_id = txn_result.get("account_id", "ACC-884912")
        base_txn_score = float(txn_result.get("fraud_score", 0.0))
        
        threat_info = self.get_account_threat_level(account_id)
        correlation_reasons = []
        
        if threat_info["active_threat"] and threat_info["current_threat_score"] > 25.0:
            # Active smishing threat detected on this customer's phone!
            threat_boost = 0.35 * threat_info["current_threat_score"]
            
            # If the transaction is on a new device or involves high deviation, compound risk further
            meta = txn_result.get("metadata", {})
            if meta.get("is_new_device") or meta.get("speed_kmh", 0) > 200:
                threat_boost += 15.0
                correlation_reasons.append(
                    "CRITICAL CORRELATION: Account received verified high-risk Smishing lure within the last "
                    f"{threat_info['time_elapsed_mins']:.0f} mins AND transaction initiated from unverified device/location."
                )
            else:
                correlation_reasons.append(
                    f"CORRELATED RISK: Customer targeted by high-risk Smishing ({threat_info['initial_threat_score']:.0f} pts) "
                    f"{threat_info['time_elapsed_mins']:.0f} minutes ago. Transaction risk threshold heightened."
                )
                
            unified_score = min(100.0, base_txn_score + threat_boost)
        else:
            unified_score = base_txn_score

        unified_score = round(unified_score, 1)
        
        # Policy Evaluation on Unified Score
        if unified_score >= 80.0:
            final_decision = "DECLINE_AND_FREEZE"
            policy_desc = "Instant Transaction Block & Emergency Account Quarantine"
            action_code = "BLOCK"
        elif unified_score >= 50.0:
            final_decision = "STEP_UP_2FA"
            policy_desc = "Out-of-Band Biometric or In-App Push Authorization Required"
            action_code = "CHALLENGE"
        elif unified_score >= 30.0:
            final_decision = "FLAG_MANUAL_REVIEW"
            policy_desc = "Approved with Continuous Fraud Operations Telemetry"
            action_code = "MONITOR"
        else:
            final_decision = "APPROVE"
            policy_desc = "Approved (Standard Behavioral Profile)"
            action_code = "ALLOW"

        timeline_entry = {
            "event_id": f"EVT-TXN-{len(self.event_timeline)+1:05d}",
            "type": "TXN_EVALUATION",
            "account_id": account_id,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "score": unified_score,
            "summary": f"Txn ${txn_result.get('amount', 0):,.2f} assessed -> {final_decision}",
            "details": correlation_reasons or ["Standard single-channel transaction check"]
        }
        self.event_timeline.append(timeline_entry)

        return {
            "account_id": account_id,
            "base_txn_score": base_txn_score,
            "unified_score": unified_score,
            "cross_channel_boost": round(unified_score - base_txn_score, 1),
            "final_decision": final_decision,
            "policy_description": policy_desc,
            "action_code": action_code,
            "active_smishing_context": threat_info,
            "correlation_reasons": correlation_reasons,
            "base_transaction_details": txn_result
        }

    def reset_account_state(self, account_id: str):
        """Clears threats and resets account to clean baseline."""
        if account_id in self.account_states:
            self.account_states[account_id] = {
                "account_id": account_id,
                "active_smishing_threat": False,
                "last_sms_threat_score": 0.0,
                "last_sms_timestamp": None,
                "threat_decay_minutes": self.threat_window_minutes,
                "recent_sms_history": [],
                "account_locked": False
            }
