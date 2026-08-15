"""
Pydantic Schemas for FraudSentinel AI API.
"""

from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field

class SMSAnalyzeRequest(BaseModel):
    text: str = Field(..., description="Content of the SMS message")
    sender: Optional[str] = Field(None, description="Sender ID or phone number")
    account_id: Optional[str] = Field("ACC-884912", description="Associated account ID for threat state tracking")

class RiskToken(BaseModel):
    token: str
    importance: float

class SMSAnalyzeResponse(BaseModel):
    text: str
    sender: str
    smishing_score: float
    risk_level: str
    ml_probability: float
    heuristic_score: float
    threat_indicators: List[str]
    urls_detected: List[str]
    top_risk_tokens: List[RiskToken]
    recommendation: str

class GeoPoint(BaseModel):
    lat: float
    lon: float

class TransactionScoreRequest(BaseModel):
    account_id: Optional[str] = "ACC-884912"
    transaction_id: Optional[str] = None
    amount: float = Field(..., gt=0, description="Transaction amount in currency units")
    user_baseline_mean: float = Field(100.0, description="Customer average transaction amount")
    user_baseline_std: float = Field(35.0, description="Customer standard deviation in transaction amount")
    category: str = Field("online_retail", description="Merchant category code type")
    loc_prev: Optional[GeoPoint] = Field(default_factory=lambda: GeoPoint(lat=40.7128, lon=-74.0060))
    loc_curr: Optional[GeoPoint] = Field(default_factory=lambda: GeoPoint(lat=40.7128, lon=-74.0060))
    time_elapsed_mins: float = Field(60.0, ge=0.1, description="Minutes elapsed since previous transaction")
    hour_of_day: int = Field(14, ge=0, le=23, description="Hour of the transaction (0-23)")
    is_new_device: int = Field(0, ge=0, le=1)
    is_foreign_ip: int = Field(0, ge=0, le=1)
    is_proxy_or_vpn: int = Field(0, ge=0, le=1)
    txn_count_5m: int = Field(1, ge=1)
    txn_count_1h: int = Field(1, ge=1)
    txn_count_24h: int = Field(2, ge=1)
    failed_pin_attempts: int = Field(0, ge=0)

class RiskFactor(BaseModel):
    factor: str
    severity: str
    impact: str
    description: str

class TransactionScoreResponse(BaseModel):
    transaction_id: str
    account_id: str
    amount: float
    category: str
    fraud_score: float
    decision: str
    decision_label: str
    action_code: str
    ml_probability: float
    anomaly_score: float
    rule_score: float
    risk_factors: List[RiskFactor]
    geo_speed_kmh: float
    amount_zscore: float
    amount_ratio: float
    metadata: Dict[str, Any]

class UnifiedAssessmentRequest(BaseModel):
    account_id: str = "ACC-884912"
    sms_text: Optional[str] = None
    sms_sender: Optional[str] = None
    transaction: Optional[TransactionScoreRequest] = None

class UnifiedAssessmentResponse(BaseModel):
    account_id: str
    base_txn_score: float
    unified_score: float
    cross_channel_boost: float
    final_decision: str
    policy_description: str
    action_code: str
    active_smishing_context: Dict[str, Any]
    correlation_reasons: List[str]
    base_transaction_details: Optional[Dict[str, Any]] = None
    sms_details: Optional[Dict[str, Any]] = None
