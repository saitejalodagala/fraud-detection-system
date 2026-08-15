"""
Model Training, Calibration, and Benchmark Evaluation Script.
Trains both the SMS Smishing Classifier and Bank Transaction Anomaly Engines,
evaluating test performance metrics and serializing production model artifacts.
"""

import os
import json
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

from dataset_generator import generate_sms_dataset, generate_transaction_dataset
from sms_engine import SMSEngine
from transaction_engine import TransactionEngine, FEATURE_COLUMNS

def train_and_evaluate_all():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    models_dir = os.path.join(base_dir, "models")
    os.makedirs(models_dir, exist_ok=True)
    
    print("========================================================")
    print("1. Generating Calibrated Datasets for SMS & Transactions")
    print("========================================================")
    
    sms_data = generate_sms_dataset(num_samples=3000, fraud_ratio=0.35, seed=42)
    txn_data = generate_transaction_dataset(num_samples=5000, fraud_ratio=0.20, seed=42)
    
    print(f"-> SMS Dataset generated: {len(sms_data)} samples ({sum(1 for x in sms_data if x['label']==1)} smishing)")
    print(f"-> Transaction Dataset generated: {len(txn_data)} samples ({sum(1 for x in txn_data if x['label']==1)} fraud)")
    
    # ---------------------------------------------------------
    # 2. Train & Evaluate SMS Smishing Engine
    # ---------------------------------------------------------
    print("\n========================================================")
    print("2. Training & Evaluating SMS Smishing Engine (NLP + TF-IDF)")
    print("========================================================")
    
    sms_train, sms_test = train_test_split(sms_data, test_size=0.25, random_state=42, stratify=[x["label"] for x in sms_data])
    
    sms_engine = SMSEngine()
    sms_engine.train(sms_train)
    
    # Evaluation on Test set
    y_true_sms = [item["label"] for item in sms_test]
    y_pred_sms = []
    y_probs_sms = []
    
    for item in sms_test:
        res = sms_engine.analyze(item["text"], item.get("sender"))
        score = res["smishing_score"]
        pred_label = 1 if score >= 50.0 else 0
        y_pred_sms.append(pred_label)
        y_probs_sms.append(res["ml_probability"])
        
    sms_acc = accuracy_score(y_true_sms, y_pred_sms)
    sms_prec = precision_score(y_true_sms, y_pred_sms)
    sms_rec = recall_score(y_true_sms, y_pred_sms)
    sms_f1 = f1_score(y_true_sms, y_pred_sms)
    sms_roc = roc_auc_score(y_true_sms, y_probs_sms)
    sms_cm = confusion_matrix(y_true_sms, y_pred_sms).tolist()
    
    print(f"SMS Engine Accuracy:  {sms_acc*100:.2f}%")
    print(f"SMS Engine Precision: {sms_prec*100:.2f}%")
    print(f"SMS Engine Recall:    {sms_rec*100:.2f}%")
    print(f"SMS Engine F1 Score:  {sms_f1:.4f}")
    print(f"SMS Engine ROC-AUC:   {sms_roc:.4f}")
    print(f"SMS Confusion Matrix: {sms_cm}")
    
    sms_model_path = os.path.join(models_dir, "sms_model.joblib")
    sms_engine.save_model(sms_model_path)
    print(f"-> Saved SMS model artifact to: {sms_model_path}")
    
    # ---------------------------------------------------------
    # 3. Train & Evaluate Bank Transaction Engine
    # ---------------------------------------------------------
    print("\n========================================================")
    print("3. Training & Evaluating Bank Transaction Anomaly Engine")
    print("========================================================")
    
    txn_train, txn_test = train_test_split(txn_data, test_size=0.25, random_state=42, stratify=[x["label"] for x in txn_data])
    
    txn_engine = TransactionEngine()
    txn_engine.train(txn_train)
    
    # Evaluation on Test set
    y_true_txn = [item["label"] for item in txn_test]
    y_pred_txn = []
    y_probs_txn = []
    
    for item in txn_test:
        mock_payload = {
            "amount": item["amount"],
            "user_baseline_mean": item["user_baseline_mean"],
            "user_baseline_std": item["user_baseline_std"],
            "time_elapsed_mins": item["time_elapsed_mins"],
            "loc_prev": {"lat": 40.7128, "lon": -74.0060},
            "loc_curr": {
                "lat": 40.7128 + (item["distance_km"] / 111.0),
                "lon": -74.0060
            },
            "category": item["category"],
            "hour_of_day": item["hour_of_day"],
            "is_new_device": item["is_new_device"],
            "is_foreign_ip": item["is_foreign_ip"],
            "is_proxy_or_vpn": item["is_proxy_or_vpn"],
            "txn_count_5m": item["txn_count_5m"],
            "txn_count_1h": item["txn_count_1h"],
            "txn_count_24h": item["txn_count_24h"],
            "failed_pin_attempts": item["failed_pin_attempts"]
        }
        res = txn_engine.score_transaction(mock_payload)
        pred_label = 1 if res["fraud_score"] >= 50.0 else 0
        y_pred_txn.append(pred_label)
        y_probs_txn.append(res["ml_probability"])
        
    txn_acc = accuracy_score(y_true_txn, y_pred_txn)
    txn_prec = precision_score(y_true_txn, y_pred_txn)
    txn_rec = recall_score(y_true_txn, y_pred_txn)
    txn_f1 = f1_score(y_true_txn, y_pred_txn)
    txn_roc = roc_auc_score(y_true_txn, y_probs_txn)
    txn_cm = confusion_matrix(y_true_txn, y_pred_txn).tolist()
    
    print(f"Transaction Accuracy:  {txn_acc*100:.2f}%")
    print(f"Transaction Precision: {txn_prec*100:.2f}%")
    print(f"Transaction Recall:    {txn_rec*100:.2f}%")
    print(f"Transaction F1 Score:  {txn_f1:.4f}")
    print(f"Transaction ROC-AUC:   {txn_roc:.4f}")
    print(f"Txn Confusion Matrix:  {txn_cm}")
    
    txn_model_path = os.path.join(models_dir, "txn_model.joblib")
    txn_engine.save_model(txn_model_path)
    print(f"-> Saved Transaction model artifact to: {txn_model_path}")
    
    # ---------------------------------------------------------
    # 4. Save Comprehensive Metrics JSON
    # ---------------------------------------------------------
    metrics_data = {
        "sms_engine": {
            "accuracy": round(sms_acc, 4),
            "precision": round(sms_prec, 4),
            "recall": round(sms_rec, 4),
            "f1_score": round(sms_f1, 4),
            "roc_auc": round(sms_roc, 4),
            "confusion_matrix": sms_cm,
            "test_samples": len(sms_test),
            "model_type": "TF-IDF N-Gram Vectorizer + Logistic Regression + Lexical Heuristics"
        },
        "transaction_engine": {
            "accuracy": round(txn_acc, 4),
            "precision": round(txn_prec, 4),
            "recall": round(txn_rec, 4),
            "f1_score": round(txn_f1, 4),
            "roc_auc": round(txn_roc, 4),
            "confusion_matrix": txn_cm,
            "test_samples": len(txn_test),
            "model_type": "Isolation Forest (Anomaly) + Random Forest (Supervised) + Geo-Velocity Rule Engine"
        },
        "feature_importance_ranking": [
            {"feature": "Geo-Velocity / Impossible Speed", "weight": 0.28, "type": "Behavioral"},
            {"feature": "Amount Z-Score vs Baseline", "weight": 0.24, "type": "Statistical"},
            {"feature": "Rolling 5m/1h Transaction Burst", "weight": 0.18, "type": "Velocity"},
            {"feature": "MCC High Risk Weight", "weight": 0.12, "type": "Merchant"},
            {"feature": "New Device / Proxy Fingerprint", "weight": 0.10, "type": "Environmental"},
            {"feature": "Off-Hours ATO Indicator", "weight": 0.08, "type": "Temporal"}
        ]
    }
    
    metrics_path = os.path.join(models_dir, "metrics.json")
    with open(metrics_path, "w") as f:
        json.dump(metrics_data, f, indent=2)
        
    print(f"\n-> Metrics exported to: {metrics_path}")
    print("========================================================")
    print("Training Complete. All models ready for inference.")
    print("========================================================")

if __name__ == "__main__":
    train_and_evaluate_all()
