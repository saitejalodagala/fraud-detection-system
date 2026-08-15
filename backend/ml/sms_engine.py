"""
SMS Smishing & Phishing Detection Engine.
Combines Lexical/Structural Feature Heuristics, URL Reputation Analysis,
Urgency/Lure Regex Extractors, and TF-IDF Machine Learning Classifier.
"""

import re
import math
import os
import joblib
import numpy as np
from typing import Dict, List, Any, Optional
from urllib.parse import urlparse
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier

# Suspicious URL shorteners
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "goo.gl", "qr.ae", "v.ht", "rb.gy"
}

# Suspicious / Free / High-Abuse TLDs
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "live", "cc", "vip", "work", "click",
    "gq", "cf", "ml", "info", "fit", "buzz", "club", "surf", "icu"
}

# High-risk urgency and panic keywords
URGENCY_KEYWORDS = [
    "urgent", "immediately", "blocked", "suspended", "terminated", "deactivated",
    "24 hours", "12 hours", "action required", "critical alert", "emergency",
    "expire today", "unauthorized", "unusual activity", "disconnect", "penalty"
]

# Sensitive credential / lure keywords
LURE_KEYWORDS = [
    "kyc", "pan card", "ssn", "verify", "claim", "lottery", "winner",
    "refund", "airdrop", "crypto", "free bonus", "tax refund", "apk",
    "password", "netbanking", "one-time password", "otp", "pin", "customs fee"
]

# Legitimate trusted bank domain patterns
TRUSTED_BANK_DOMAINS = {
    "chase.com", "hdfcbank.com", "wellsfargo.com", "bankofamerica.com",
    "sbi.co.in", "citi.com", "barclays.co.uk", "hsbc.com", "capitalone.com",
    "amazon.com", "apple.com", "google.com", "paypal.com", "uber.com"
}


class SMSEngine:
    def __init__(self, model_path: Optional[str] = None):
        self.vectorizer: Optional[TfidfVectorizer] = None
        self.ml_model: Optional[Any] = None
        self.is_trained: bool = False
        
        if model_path and os.path.exists(model_path):
            self.load_model(model_path)
            
    def _extract_urls(self, text: str) -> List[str]:
        """Extracts all URLs and domain-like patterns from message text."""
        url_pattern = r'(https?://[^\s<>"]+|www\.[^\s<>"]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/[^\s]*)?|[a-zA-Z0-9-]+\.[a-zA-Z]{2,6}(?:/[^\s]*)?)'
        urls = re.findall(url_pattern, text)
        # Clean trailing punctuations like period or comma
        cleaned_urls = []
        for u in urls:
            u_clean = u.rstrip(".,;!?'\")")
            if "." in u_clean and not u_clean.startswith("Dr.") and not u_clean.startswith("Mr.") and not u_clean.startswith("Rs."):
                cleaned_urls.append(u_clean)
        return cleaned_urls

    def _analyze_url(self, url: str) -> Dict[str, Any]:
        """Inspects URL structure for malicious smishing signatures."""
        flags = []
        risk_score = 0.0
        
        url_lower = url.lower()
        if not (url_lower.startswith("http://") or url_lower.startswith("https://")):
            url_to_parse = "http://" + url_lower
        else:
            url_to_parse = url_lower
            
        try:
            parsed = urlparse(url_to_parse)
            domain = parsed.netloc.split(":")[0]
            
            # Check for raw IP address in URL
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', domain):
                flags.append(f"Raw IP address domain detected: {domain}")
                risk_score += 40.0
                
            # Check for URL Shorteners
            for shortener in SHORTENER_DOMAINS:
                if shortener in domain:
                    flags.append(f"URL Shortener detected ({shortener}) hiding actual destination")
                    risk_score += 25.0
                    break
                    
            # Check for Suspicious TLDs
            tld = domain.split(".")[-1] if "." in domain else ""
            if tld in SUSPICIOUS_TLDS:
                flags.append(f"Suspicious high-abuse top-level domain (.{tld})")
                risk_score += 35.0
                
            # Check for Typosquatting / Hyphenated Bank Mimicry
            banking_keywords = ["bank", "chase", "hdfc", "sbi", "bofa", "secure", "verify", "kyc", "auth", "login", "portal", "card"]
            hyphen_count = domain.count("-")
            matched_keywords = [kw for kw in banking_keywords if kw in domain]
            
            if matched_keywords and not any(domain.endswith(trusted) for trusted in TRUSTED_BANK_DOMAINS):
                if hyphen_count >= 2 or len(matched_keywords) >= 2 or tld in SUSPICIOUS_TLDS:
                    flags.append(f"Deceptive bank-mimicking domain pattern: '{domain}'")
                    risk_score += 40.0
                    
            # Check for suspicious path keywords like /pan, /kyc, /verify.php, .apk
            path = parsed.path.lower()
            if ".apk" in path:
                flags.append("Direct malicious Android APK download link in SMS")
                risk_score += 50.0
            elif any(sub in path for sub in ["kyc", "verify", "pan", "login", "auth", "cancel"]):
                flags.append(f"Suspicious credential harvesting endpoint in URL path: '{path}'")
                risk_score += 20.0
                
            # Protocol check
            if url_lower.startswith("http://"):
                flags.append("Insecure HTTP protocol used for purported banking action")
                risk_score += 15.0

        except Exception:
            flags.append("Malformed or suspicious URL structure")
            risk_score += 20.0
            domain = url
            
        return {
            "url": url,
            "domain": domain,
            "flags": flags,
            "risk_contribution": min(risk_score, 100.0)
        }

    def _extract_heuristics(self, text: str, sender: Optional[str] = None) -> Dict[str, Any]:
        """Extracts rule-based lexical, urgency, and structural threat indicators."""
        text_lower = text.lower()
        threat_indicators = []
        heuristic_score = 0.0
        
        # 1. URL Analysis
        urls = self._extract_urls(text)
        url_analyses = [self._analyze_url(u) for u in urls]
        for u_res in url_analyses:
            threat_indicators.extend(u_res["flags"])
            heuristic_score += u_res["risk_contribution"]
            
        # 2. Urgency and Panic Analysis
        matched_urgency = [kw for kw in URGENCY_KEYWORDS if kw in text_lower]
        if matched_urgency:
            threat_indicators.append(f"High-pressure urgency terms detected: {', '.join(matched_urgency[:3])}")
            heuristic_score += min(len(matched_urgency) * 15.0, 35.0)
            
        # 3. Lure / Asset Harvesting Analysis
        matched_lures = [kw for kw in LURE_KEYWORDS if kw in text_lower]
        if matched_lures:
            # Differentiate between legitimate OTP alert vs Phishing OTP theft
            if "otp" in matched_lures or "one-time password" in matched_lures:
                if urls or "cancel" in text_lower or "link" in text_lower or "call" in text_lower:
                    threat_indicators.append("Deceptive OTP / 2FA credential harvesting or unauthorized txn trap")
                    heuristic_score += 35.0
                else:
                    # Legitimate OTP format usually has "never share" or standard bank text
                    if "never share" in text_lower or "do not share" in text_lower:
                        heuristic_score -= 15.0  # Common safety disclaimer in legitimate OTPs
            if any(l in matched_lures for l in ["kyc", "pan card", "ssn"]):
                threat_indicators.append(f"Sensitive identity/KYC verification prompt: {', '.join(matched_lures[:2])}")
                heuristic_score += 30.0
            if any(l in matched_lures for l in ["lottery", "winner", "prize", "airdrop", "crypto", "free bonus", "tax refund"]):
                threat_indicators.append("Financial reward / lottery / refund lure detected")
                heuristic_score += 40.0
            if "apk" in matched_lures:
                threat_indicators.append("Urges downloading external application file (APK)")
                heuristic_score += 45.0
                
        # 4. ALL CAPS / Excessive Punctuation
        words = text.split()
        if len(words) > 3:
            caps_ratio = sum(1 for c in text if c.isupper()) / max(len(text), 1)
            if caps_ratio > 0.40:
                threat_indicators.append("Aggressive ALL CAPS text styling (panic induction tactic)")
                heuristic_score += 15.0
                
        # 5. Sender Profile
        if sender:
            sender_upper = sender.upper()
            if any(scam_kw in sender_upper for scam_kw in ["KYC", "ALERT", "SECURE", "NOTICE", "UPDATE"]):
                threat_indicators.append(f"Suspicious generic sender identity: '{sender}'")
                heuristic_score += 20.0
            elif sender.startswith("+") and len(sender) > 10 and urls:
                threat_indicators.append("Bank/Service alert sent from personal/unregistered mobile number with URL")
                heuristic_score += 25.0
                
        return {
            "urls_detected": urls,
            "url_analyses": url_analyses,
            "threat_indicators": list(set(threat_indicators)),
            "heuristic_score": max(0.0, min(heuristic_score, 100.0))
        }

    def train(self, dataset: List[Dict[str, Any]]):
        """Trains the ML TF-IDF + Logistic/Ensemble model on provided dataset."""
        texts = [item["text"] for item in dataset]
        labels = [item["label"] for item in dataset]
        
        self.vectorizer = TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=4000,
            sublinear_tf=True
        )
        X = self.vectorizer.fit_transform(texts)
        
        self.ml_model = LogisticRegression(class_weight="balanced", C=2.0, max_iter=500)
        self.ml_model.fit(X, labels)
        self.is_trained = True

    def save_model(self, filepath: str):
        """Saves model and vectorizer to disk."""
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump({"vectorizer": self.vectorizer, "model": self.ml_model}, filepath)

    def load_model(self, filepath: str):
        """Loads trained model artifacts from disk."""
        data = joblib.load(filepath)
        self.vectorizer = data["vectorizer"]
        self.ml_model = data["model"]
        self.is_trained = True

    def analyze(self, text: str, sender: Optional[str] = None) -> Dict[str, Any]:
        """
        Performs hybrid NLP, Heuristic and URL analysis on an incoming SMS.
        Returns smishing score, risk level, threat indicators, and explainability.
        """
        # 1. Heuristic & Structural Analysis
        heuristics = self._extract_heuristics(text, sender)
        heuristic_score = heuristics["heuristic_score"]
        
        # 2. Machine Learning Probability
        ml_score = 0.0
        ml_prob = 0.0
        top_tokens = []
        
        if self.is_trained and self.vectorizer and self.ml_model:
            vec = self.vectorizer.transform([text])
            probs = self.ml_model.predict_proba(vec)[0]
            ml_prob = float(probs[1])  # Class 1 is Smishing/Fraud
            ml_score = ml_prob * 100.0
            
            # Extract top contributing n-grams for explainability
            feature_names = self.vectorizer.get_feature_names_out()
            feature_indices = vec.nonzero()[1]
            coefs = self.ml_model.coef_[0]
            
            scored_tokens = []
            for idx in feature_indices:
                token_weight = coefs[idx] * vec[0, idx]
                scored_tokens.append((feature_names[idx], float(token_weight)))
                
            scored_tokens.sort(key=lambda x: x[1], reverse=True)
            top_tokens = [{"token": t, "importance": round(w, 3)} for t, w in scored_tokens[:5] if w > 0]

        # 3. Hybrid Fusion
        # If strong heuristic signature exists (e.g. suspicious URL + urgency), prioritize high confidence
        if heuristic_score >= 60.0:
            final_score = 0.45 * ml_score + 0.55 * heuristic_score
            final_score = max(final_score, heuristic_score * 0.95)
        elif self.is_trained:
            final_score = 0.60 * ml_score + 0.40 * heuristic_score
        else:
            final_score = heuristic_score
            
        final_score = round(min(max(final_score, 0.0), 100.0), 1)
        
        # 4. Risk Classification
        if final_score >= 70.0:
            risk_level = "CRITICAL_FRAUD"
            recommendation = "DANGER: Do NOT click any links, enter credentials, or call provided numbers. Report this SMS to your bank's fraud desk immediately."
        elif final_score >= 40.0:
            risk_level = "SUSPICIOUS"
            recommendation = "CAUTION: Message contains suspicious patterns. Independently verify with your bank through official banking apps or verified numbers."
        else:
            risk_level = "SAFE"
            recommendation = "Message appears authentic and standard. Regular vigilance applies."

        return {
            "text": text,
            "sender": sender or "UNKNOWN",
            "smishing_score": final_score,
            "risk_level": risk_level,
            "ml_probability": round(ml_prob, 3),
            "heuristic_score": round(heuristic_score, 1),
            "threat_indicators": heuristics["threat_indicators"],
            "urls_detected": heuristics["urls_detected"],
            "top_risk_tokens": top_tokens,
            "recommendation": recommendation
        }
