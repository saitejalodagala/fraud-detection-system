# FraudSentinel AI - Dual-Engine Fraud SMS & Bank Transaction Anomaly Detection System

**FraudSentinel AI** is a financial cybersecurity platform designed to detect and thwart modern multi-stage financial cyberattacks. It unites **NLP-driven SMS Smishing & Phishing Detection** with **Behavioral Bank Transaction Anomaly Detection** using **Cross-Channel Threat Fusion**.

---

## 💡 The Core Problem & Intuition

Traditional banking security systems operate in disconnected silos:
1. **SMS / Telecom Filters**: Screen text messages for spam keywords, but have no connection to the customer's core banking ledger.
2. **Transaction Fraud Engines**: Evaluate card swipes and wire transfers in isolation based on spending baselines and card rules.

### The Attack Kill-Chain Vulnerability
Modern fraudsters execute attacks in coordinated multi-channel phases:
1. **Smishing Phase**: The victim receives an urgent SMS: *"Your Bank Account is blocked due to KYC expiry. Click bit.ly/bank-kyc-portal to verify."*
2. **Harvesting Phase**: The victim is tricked into revealing credentials or 2FA credentials.
3. **Transaction Fraud Phase**: Within 10 to 30 minutes, the attacker attempts an overseas wire transfer or high-value purchase.
4. **The Siloed Failure**: If evaluated in isolation, a moderate transaction amount might only trigger standard SMS OTP authentication (which the attacker easily intercepts through the phishing session).

### How FraudSentinel Solves This (Cross-Channel Threat Fusion)
When FraudSentinel detects a high-risk smishing attempt on a customer's phone, it establishes an **Active Threat Window** (with exponential time-decay) on their banking profile. If an anomalous transaction occurs during this active window, the system elevates the risk threshold, automatically executing an **Immediate Transaction Block & Emergency Account Quarantine**, safeguarding funds before they can be stolen.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    subgraph Ingestion["1. Multi-Channel Data Ingestion"]
        SMS[Incoming SMS Stream / User Reports]
        TXN[Bank Account Transaction Stream]
    end

    subgraph SMS_Engine["2. SMS Smishing & Phishing Engine"]
        NLP[NLP Feature Extraction & TF-IDF]
        URL[URL & Phishing Domain Heuristics]
        LEX[Urgency & Lure Lexicon Scoring]
        SMS_ML[Smishing ML Classifier]
    end

    subgraph TXN_Engine["3. Transaction Anomaly Engine"]
        BEH[Customer Baseline Profiler: Mean, StDev, MCC]
        GEO[Geo-Velocity & Speed Impossibility Matrix]
        ANO[Isolation Forest Anomaly Scorer]
        TXN_ML[Supervised Fraud Classifier]
    end

    subgraph Correlation["4. Cross-Channel Threat Fusion"]
        FUSION[Unified Risk Engine: Combines SMS Threat Window + TXN Risk]
        DECISION[Decision Engine: Approve / Step-Up MFA / Freeze Account]
    end

    subgraph Presentation["5. Real-Time SOC Dashboard & Studio"]
        LIVE[Live SOC Telemetry Stream]
        ANALYZER[Interactive SMS & TXN Test Benches]
        KILLCHAIN[Multi-Stage Kill-Chain Simulator]
        METRICS[Explainable AI & Model Performance]
    end

    SMS --> NLP & URL & LEX --> SMS_ML --> FUSION
    TXN --> BEH & GEO & ANO --> TXN_ML --> FUSION
    FUSION --> DECISION --> LIVE & ANALYZER & KILLCHAIN & METRICS
```

---

## 🚀 Key Features

### 1. SMS Smishing & Phishing NLP Engine
- **Phishing URL & Domain Analyzer**: Detects raw IP addresses, URL shorteners (`bit.ly`, `tinyurl`), suspicious TLDs (`.xyz`, `.top`, `.tk`), punycode, and hyphenated bank impersonation domains.
- **Urgency & Scarcity Lexicon Scoring**: Identifies coercive panic keywords ("immediately", "suspended within 24h", "power disconnect").
- **Asset / Credential Harvester Detector**: Flags sensitive requests for PAN cards, KYC updates, APK installations, lottery claims, and fake OTP traps.
- **TF-IDF + ML Probability Model**: Character and word n-gram vectorization with calibrated classification.

### 2. Bank Transaction Anomaly & Behavior Engine
- **Statistical Spending Baseline Profiler**: Computes real-time Z-scores ($z = \frac{\text{amount} - \mu}{\sigma}$) and baseline multiplier ratios.
- **Geo-Velocity Speed Impossibility**: Calculates great-circle Haversine distance and transit speed ($v = \frac{\Delta d}{\Delta t}$). Flags travel exceeding physical limits (> 800 km/h) between consecutive swipes.
- **Rolling Burst Velocity**: Analyzes transaction frequency in 5-minute, 1-hour, and 24-hour windows to identify automated card-draining attacks.
- **Dual ML Pipeline**: Combines **Isolation Forest** (for zero-day behavioral novelty) with **Random Forest** (for supervised fraud patterns).

### 3. Cross-Channel Threat Fusion & Automated Policies
- **Time-Decaying Threat Window**: Exponential half-life decay ($\text{Decay} = e^{-\lambda \Delta t}$) after an SMS attack.
- **Four-Tier Policy Matrix**:
  - `0 - 34 pts`: **APPROVE** (Standard clearance)
  - `35 - 54 pts`: **FLAG FOR MONITORING** (Background telemetry)
  - `55 - 79 pts`: **STEP-UP 2FA** (In-app push / biometric authorization)
  - `80 - 100 pts`: **DECLINE & FREEZE** (Emergency transaction halt & account lock)

### 4. Interactive SOC Web Studio
- **Live SOC Telemetry**: Streaming security feed with real-time risk gauges and pause/play controls.
- **SMS Inspector**: Preset test scenarios and instant token explainability.
- **Transaction Sandbox**: Interactive sliders for amounts, locations, travel speed, and device parameters.
- **Interactive Kill-Chain Walkthrough**: Guided scenario visualizing the interception of a multi-stage attack.
- **Model Performance & Admin Tuning**: Benchmark analytics and threshold sliders.

---

## 🛠️ Quickstart & Running Locally

### 1. Run the Web Application
```powershell
python run_server.py
```
Open your browser at: **`http://localhost:8000`**

### 2. Run Automated Unit Tests
```powershell
python -m pytest backend/tests/ -v
```

### 3. Retrain Models
```powershell
python backend/ml/train_models.py
```

---

## 📡 REST API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/api/sms/analyze` | `POST` | Scan an SMS for smishing and update account threat state |
| `/api/transactions/score` | `POST` | Evaluate a transaction against behavioral baseline & anomaly models |
| `/api/unified/assess` | `POST` | Perform cross-channel threat fusion combining SMS and transaction |
| `/api/accounts` | `GET` | List mock accounts with active threat states |
| `/api/accounts/{id}/reset` | `POST` | Reset an account's threat window |
| `/api/simulation/random-event` | `GET` | Generate a synthetic real-time event for the SOC feed |
| `/api/metrics` | `GET` | Retrieve AI model accuracy, precision, recall, and ROC-AUC metrics |

---

## 📁 Repository Structure

```
fraud_detection_system/
├── backend/
│   ├── ml/
│   │   ├── dataset_generator.py     # Calibrated synthetic data generator
│   │   ├── sms_engine.py            # NLP + URL + Heuristic Smishing Detector
│   │   ├── transaction_engine.py    # Multivariate Anomaly & Geo-Velocity Engine
│   │   ├── correlation_engine.py    # Cross-channel Threat Fusion State Manager
│   │   ├── train_models.py          # Model training, evaluation & serialization
│   │   └── models/                  # Serialized .joblib artifacts & metrics
│   ├── api/
│   │   ├── models.py                # Pydantic schemas
│   │   └── main.py                  # FastAPI application & endpoints
│   ├── static/
│   │   ├── index.html               # SOC Studio Single Page App
│   │   ├── style.css                # Custom CSS design system
│   │   └── app.js                   # Interactive client application
│   └── tests/
│       ├── test_sms_engine.py       # SMS Smishing unit tests
│       ├── test_txn_engine.py       # Transaction fraud unit tests
│       └── test_correlation.py      # Threat fusion unit tests
├── run_server.py                    # One-click startup script
├── requirements.txt                 # Dependencies
└── README.md                        # Documentation & Architecture Handbook
```
