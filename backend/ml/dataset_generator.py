"""
Dataset Generator for FraudSentinel AI.
Generates rich, calibrated datasets for both SMS Smishing and Bank Transaction Fraud.
"""

import random
import numpy as np
from datetime import datetime, timedelta

# ---------------------------------------------------------
# SMS Dataset Templates & Corpus
# ---------------------------------------------------------

LEGITIMATE_SMS_TEMPLATES = [
    "Your one-time password (OTP) for NetBanking login is {otp}. Valid for 5 mins. Never share OTP with anyone.",
    "INR {amount:.2f} debited from a/c ending {acc_last4} on {date} at {merchant}. Avl Bal: INR {balance:.2f}.",
    "USD {amount:.2f} spent on your Chase Sapphire Card ending in {acc_last4} at {merchant}.",
    "Your salary of USD {amount:.2f} has been credited to your checking account ending in {acc_last4}.",
    "Dear Customer, your statement for account ending {acc_last4} for the month of {month} is now available in your mobile app.",
    "Appointment confirmed with Dr. {name} on {date} at 10:30 AM. Reply RESCHEDULE if needed.",
    "Your Amazon package with tracking ID #{track_id} has been delivered to your front porch.",
    "Hey! Are we still meeting for lunch tomorrow at 1 PM?",
    "Your Uber ride receipt: USD {amount:.2f} charged to card ending in {acc_last4}. Thanks for riding.",
    "Your monthly electricity bill of USD {amount:.2f} is generated. Due date: {date}. Pay via official utility portal.",
    "Your flight booking {flight_code} to Chicago is confirmed for {date}. Check-in opens 24h prior.",
    "Hi Mom, I just reached the airport safely. Will call you once I board.",
    "Reminder: Your gym membership renewal of ${amount:.2f} is scheduled for {date}.",
    "Security Notice: New login detected on your account from Chrome on Mac OS. If this was you, no action is needed.",
    "Your food delivery from {merchant} is arriving in 10 minutes. Delivery partner: {name}.",
    "Your verification code for Discord is {otp}. Do not share this code.",
    "Google verification code: {otp}. Use this to verify your login.",
    "Bank Alert: Monthly interest of USD {amount:.2f} credited to savings a/c ending {acc_last4}.",
]

SMISHING_SMS_TEMPLATES = [
    "URGENT: Your {bank} account ending {acc_last4} has been SUSPENDED due to unverified KYC. Click {url} immediately to prevent closure.",
    "ALERT: Unauthorized transaction of USD {amount:.2f} detected on your {bank} card. If NOT you, CANCEL NOW at {url}",
    "Dear Customer, your PAN card is not linked to your {bank} account. Account will be blocked in 24 hrs. Update now: {url}",
    "CONGRATULATIONS! You have won a cash lottery prize of USD {large_amount:,.2f} from {brand}. Claim your reward here: {url}",
    "IRS Notification: You have a pending tax refund of USD {amount:.2f}. Verify your banking details immediately at {url}",
    "USPS ALERT: Package #{track_id} cannot be delivered due to an unpaid customs fee of $1.85. Settle fee at {url} to avoid return to sender.",
    "Your {bank} mobile banking app will be deactivated today. Download the required mandatory security patch APK: {url}",
    "Security Alert: Your {bank} netbanking password was changed from IP {ip}. Not you? Revert immediately at {url}",
    "URGENT: A transfer of USD {amount:.2f} to foreign account is pending your 2FA verification. If you did not authorize this, click {url}",
    "Claim your free ${large_amount} crypto airdrop bonus on Binance now! Limited slots available: {url}",
    "Electricity Board Alert: Your power connection will be DISCONNECTED tonight at 9:30 PM due to unpaid previous bill. Call executive immediately at {phone} or pay via {url}",
    "Job Offer: Earn $350-$800 daily working from home on Telegram. Deposit $50 starter fee to receive your first payout: {url}",
    "Dear user, your SIM card will be blocked within 12 hours due to pending KYC verification. Please click {url} to update document.",
    "Urgent message from Apple Support: Your iPhone location was detected in Ukraine. Sign in to Find My to secure device: {url}",
    "Dear valued customer, your {bank} reward points worth ${amount:.2f} will expire today. Redeem for direct cash deposit here: {url}"
]

BANKS = ["Chase Bank", "HDFC Bank", "Wells Fargo", "Bank of America", "SBI", "Citibank", "Barclays", "HSBC", "Capital One"]
MERCHANTS = ["Starbucks", "Target", "Amazon", "Trader Joe's", "Shell Oil", "Netflix", "Uber", "Apple Store", "Walmart", "Costco"]
PHISHING_DOMAINS = [
    "http://chase-bank-security-verify.xyz/login",
    "http://hdfc-kyc-update-portal.top/verify.php",
    "http://bit.ly/bank-auth-urgent-291",
    "http://192.168.1.105/sbi/netbanking-update",
    "https://tinyurl.com/bofa-fraud-cancel",
    "http://wellsfargo-account-reactivation.info/auth",
    "https://secure-bank-alert-update.live/pan",
    "http://usps-delivery-redelivery-fee.tk/pay",
    "http://tax-irs-gov-refund-claim.xyz/portal",
    "https://apple-id-security-cloud-login.top/account",
    "http://citi-banking-auth-code99.cc/unlock",
    "http://paypal-security-alert-center.vip/resolve"
]


def generate_sms_dataset(num_samples: int = 2500, fraud_ratio: float = 0.35, seed: int = 42):
    """
    Generates a balanced/controlled SMS dataset with labelled categories and realistic text structures.
    """
    random.seed(seed)
    np.random.seed(seed)
    
    samples = []
    num_fraud = int(num_samples * fraud_ratio)
    num_ham = num_samples - num_fraud
    
    # Generate Legitimate (Ham) Messages
    for i in range(num_ham):
        template = random.choice(LEGITIMATE_SMS_TEMPLATES)
        msg = template.format(
            otp=f"{random.randint(100000, 999999)}",
            amount=round(random.uniform(3.5, 450.0), 2),
            acc_last4=f"{random.randint(1000, 9999)}",
            date=(datetime.now() - timedelta(days=random.randint(0, 30))).strftime("%d-%b-%Y"),
            merchant=random.choice(MERCHANTS),
            balance=round(random.uniform(500, 15000), 2),
            month=random.choice(["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]),
            name=random.choice(["Smith", "Patel", "Johnson", "Davis", "Sharma", "Williams"]),
            track_id=f"TRK{random.randint(1000000, 9999999)}",
            flight_code=f"UA{random.randint(100, 999)}"
        )
        samples.append({
            "text": msg,
            "label": 0,  # Legitimate
            "category": "legitimate",
            "sender": random.choice(["VM-HDFCBK", "CHASE", "AMZN", "UBER", "+18005550199", "GOOGLE", "+14155552671"])
        })
        
    # Generate Smishing/Phishing (Fraud) Messages
    for i in range(num_fraud):
        template = random.choice(SMISHING_SMS_TEMPLATES)
        bank = random.choice(BANKS)
        url = random.choice(PHISHING_DOMAINS)
        msg = template.format(
            bank=bank,
            acc_last4=f"{random.randint(1000, 9999)}",
            url=url,
            amount=round(random.uniform(250.0, 4800.0), 2),
            large_amount=random.choice([5000, 10000, 50000, 100000]),
            brand=random.choice(["Amazon Promo", "State Lottery", "Apple Promo", "CryptoAir"]),
            track_id=f"US{random.randint(100000, 999999)}",
            ip=f"{random.randint(45, 210)}.{random.randint(10, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}",
            phone=f"+1-800-{random.randint(100,999)}-{random.randint(1000,9999)}"
        )
        samples.append({
            "text": msg,
            "label": 1,  # Smishing / Fraud
            "category": "smishing",
            "sender": random.choice(["+1987654321", "NOTICE", "INFO-ALERT", "SECURE-BNK", "+447911123456", "KYC-UPDATE", "+919812300001"])
        })
        
    random.shuffle(samples)
    return samples


# ---------------------------------------------------------
# Bank Transaction Dataset Generator
# ---------------------------------------------------------

CITIES = [
    {"name": "New York, USA", "lat": 40.7128, "lon": -74.0060},
    {"name": "Los Angeles, USA", "lat": 34.0522, "lon": -118.2437},
    {"name": "Chicago, USA", "lat": 41.8781, "lon": -87.6298},
    {"name": "London, UK", "lat": 51.5074, "lon": -0.1278},
    {"name": "Mumbai, India", "lat": 19.0760, "lon": 72.8777},
    {"name": "Singapore", "lat": 1.3521, "lon": 103.8198},
    {"name": "Lagos, Nigeria", "lat": 6.5244, "lon": 3.3792},
    {"name": "Tokyo, Japan", "lat": 35.6762, "lon": 139.6503},
    {"name": "Sydney, Australia", "lat": -33.8688, "lon": 151.2093},
    {"name": "Toronto, Canada", "lat": 43.6532, "lon": -79.3832},
]

MCC_CATEGORIES = {
    "grocery": {"risk_weight": 0.05, "avg_amount": 65.0, "mcc": "5411"},
    "restaurant": {"risk_weight": 0.08, "avg_amount": 45.0, "mcc": "5812"},
    "rideshare_transit": {"risk_weight": 0.05, "avg_amount": 25.0, "mcc": "4121"},
    "online_retail": {"risk_weight": 0.20, "avg_amount": 110.0, "mcc": "5311"},
    "electronics": {"risk_weight": 0.45, "avg_amount": 750.0, "mcc": "5732"},
    "crypto_exchange": {"risk_weight": 0.85, "avg_amount": 2200.0, "mcc": "6051"},
    "wire_transfer_remittance": {"risk_weight": 0.80, "avg_amount": 3500.0, "mcc": "4829"},
    "gambling_casino": {"risk_weight": 0.75, "avg_amount": 600.0, "mcc": "7995"},
    "jewelry_luxury": {"risk_weight": 0.60, "avg_amount": 1800.0, "mcc": "5944"}
}


def haversine_distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Calculates great-circle distance between two geographic coordinates in kilometers."""
    R = 6371.0
    dlat = np.radians(lat2 - lat1)
    dlon = np.radians(lon2 - lon1)
    a = np.sin(dlat / 2.0)**2 + np.cos(np.radians(lat1)) * np.cos(np.radians(lat2)) * np.sin(dlon / 2.0)**2
    c = 2 * np.arcsin(np.sqrt(np.clip(a, 0, 1)))
    return R * c


def generate_transaction_dataset(num_samples: int = 4000, fraud_ratio: float = 0.20, seed: int = 42):
    """
    Generates realistic multivariate banking transaction samples with behavioral baselines,
    geo-velocities, time patterns, device trust, and ground-truth fraud labels.
    """
    random.seed(seed)
    np.random.seed(seed)
    
    samples = []
    num_fraud = int(num_samples * fraud_ratio)
    num_legit = num_samples - num_fraud
    
    # 1. Generate Normal / Legitimate Transactions
    for _ in range(num_legit):
        # User baseline spending
        user_baseline_mean = random.uniform(40.0, 180.0)
        user_baseline_std = user_baseline_mean * random.uniform(0.2, 0.45)
        
        # Transaction Amount: close to baseline normal distribution
        amount = max(3.0, float(np.random.normal(user_baseline_mean, user_baseline_std)))
        
        # Location & Geo-velocity: local city, low travel speed
        home_city = random.choice(CITIES[:5])  # USA/Local base
        lat1, lon1 = home_city["lat"], home_city["lon"]
        # Small jitter (within same metro area: 0 to 25 km)
        lat2 = lat1 + random.uniform(-0.15, 0.15)
        lon2 = lon1 + random.uniform(-0.15, 0.15)
        
        time_elapsed_mins = random.uniform(15, 1440)  # 15m to 24h
        distance_km = haversine_distance_km(lat1, lon1, lat2, lon2)
        speed_kmh = (distance_km / (time_elapsed_mins / 60.0)) if time_elapsed_mins > 0 else 0
        
        # Normal category selection
        cat_key = random.choices(
            list(MCC_CATEGORIES.keys()),
            weights=[35, 25, 20, 15, 3, 0.5, 0.5, 0.5, 0.5]
        )[0]
        category_info = MCC_CATEGORIES[cat_key]
        
        # Time of day: mostly waking hours (07:00 to 23:00)
        hour = int(random.choices(
            list(range(24)),
            weights=[1, 1, 1, 1, 1, 2, 5, 8, 9, 8, 8, 8, 8, 8, 8, 8, 7, 7, 6, 5, 4, 3, 2, 1]
        )[0])
        
        # Device & IP trust
        is_new_device = 1 if random.random() < 0.06 else 0
        is_foreign_ip = 1 if random.random() < 0.03 else 0
        is_proxy_or_vpn = 1 if random.random() < 0.04 else 0
        
        # Rolling velocity (transactions in last 5m, 1h, 24h)
        txn_count_5m = random.choices([1, 2, 3], weights=[90, 8, 2])[0]
        txn_count_1h = random.choices([1, 2, 3, 4], weights=[80, 14, 5, 1])[0]
        txn_count_24h = random.randint(1, 8)
        
        # Failed PIN/CVV attempts in last 24h
        failed_pin_attempts = random.choices([0, 1, 2], weights=[94, 5, 1])[0]
        
        samples.append({
            "amount": round(amount, 2),
            "user_baseline_mean": round(user_baseline_mean, 2),
            "user_baseline_std": round(user_baseline_std, 2),
            "amount_to_mean_ratio": round(amount / user_baseline_mean, 2),
            "amount_zscore": round((amount - user_baseline_mean) / max(user_baseline_std, 1.0), 2),
            "time_elapsed_mins": round(time_elapsed_mins, 1),
            "distance_km": round(distance_km, 2),
            "speed_kmh": round(speed_kmh, 2),
            "mcc_risk_weight": category_info["risk_weight"],
            "hour_of_day": hour,
            "is_new_device": is_new_device,
            "is_foreign_ip": is_foreign_ip,
            "is_proxy_or_vpn": is_proxy_or_vpn,
            "txn_count_5m": txn_count_5m,
            "txn_count_1h": txn_count_1h,
            "txn_count_24h": txn_count_24h,
            "failed_pin_attempts": failed_pin_attempts,
            "category": cat_key,
            "city_source": home_city["name"],
            "city_target": home_city["name"],
            "label": 0  # Legitimate
        })
        
    # 2. Generate Fraudulent Transactions (Account Takeover, Card Cloning, Geo Hopping, Panic Bursts)
    for _ in range(num_fraud):
        fraud_type = random.choice(["large_spike", "geo_velocity", "velocity_burst", "high_risk_crypto_wire", "ato_midnight"])
        
        user_baseline_mean = random.uniform(40.0, 150.0)
        user_baseline_std = user_baseline_mean * random.uniform(0.2, 0.4)
        
        if fraud_type == "large_spike":
            amount = user_baseline_mean * random.uniform(6.0, 35.0)  # Extreme multiplier
            cat_key = random.choice(["electronics", "jewelry_luxury", "online_retail", "wire_transfer_remittance"])
            city1 = random.choice(CITIES[:4])
            city2 = city1
            time_elapsed_mins = random.uniform(30, 200)
            distance_km = random.uniform(5, 50)
            speed_kmh = distance_km / (time_elapsed_mins / 60.0)
            hour = random.randint(1, 23)
            is_new_device = 1 if random.random() < 0.70 else 0
            is_foreign_ip = 1 if random.random() < 0.40 else 0
            is_proxy_or_vpn = 1 if random.random() < 0.60 else 0
            txn_count_5m = random.randint(1, 3)
            txn_count_1h = random.randint(2, 6)
            txn_count_24h = random.randint(4, 12)
            failed_pin_attempts = random.randint(0, 2)
            
        elif fraud_type == "geo_velocity":
            # Physical impossibility: NYC to London or Tokyo in 30 minutes!
            amount = user_baseline_mean * random.uniform(1.5, 8.0)
            cat_key = random.choice(["electronics", "jewelry_luxury", "online_retail", "restaurant"])
            city1 = CITIES[0]  # NYC
            city2 = random.choice([CITIES[3], CITIES[5], CITIES[6], CITIES[7]])  # London / Lagos / Tokyo / Singapore
            time_elapsed_mins = random.uniform(10, 45)  # 10 to 45 mins
            distance_km = haversine_distance_km(city1["lat"], city1["lon"], city2["lat"], city2["lon"])
            speed_kmh = distance_km / (time_elapsed_mins / 60.0)  # > 5,000 km/h!
            hour = random.randint(0, 23)
            is_new_device = 1
            is_foreign_ip = 1
            is_proxy_or_vpn = 1 if random.random() < 0.75 else 0
            txn_count_5m = 1
            txn_count_1h = 2
            txn_count_24h = 3
            failed_pin_attempts = random.randint(0, 1)
            
        elif fraud_type == "velocity_burst":
            # Card drained via multiple rapid transactions
            amount = user_baseline_mean * random.uniform(2.0, 5.0)
            cat_key = random.choice(["online_retail", "electronics", "crypto_exchange"])
            city1 = random.choice(CITIES)
            city2 = city1
            time_elapsed_mins = random.uniform(1, 5)
            distance_km = random.uniform(1, 10)
            speed_kmh = distance_km / (time_elapsed_mins / 60.0)
            hour = random.randint(0, 23)
            is_new_device = 1 if random.random() < 0.60 else 0
            is_foreign_ip = 1 if random.random() < 0.50 else 0
            is_proxy_or_vpn = 1 if random.random() < 0.70 else 0
            txn_count_5m = random.randint(4, 9)  # 4-9 txns in 5 mins!
            txn_count_1h = random.randint(8, 20)
            txn_count_24h = random.randint(12, 35)
            failed_pin_attempts = random.randint(1, 4)
            
        elif fraud_type == "high_risk_crypto_wire":
            # Direct cash out / crypto drain
            amount = random.uniform(1800.0, 9500.0)
            cat_key = random.choice(["crypto_exchange", "wire_transfer_remittance", "gambling_casino"])
            city1 = random.choice(CITIES[:3])
            city2 = random.choice(CITIES[5:])
            time_elapsed_mins = random.uniform(20, 120)
            distance_km = haversine_distance_km(city1["lat"], city1["lon"], city2["lat"], city2["lon"])
            speed_kmh = distance_km / (time_elapsed_mins / 60.0)
            hour = random.randint(0, 23)
            is_new_device = 1
            is_foreign_ip = 1
            is_proxy_or_vpn = 1
            txn_count_5m = random.randint(1, 3)
            txn_count_1h = random.randint(2, 5)
            txn_count_24h = random.randint(3, 10)
            failed_pin_attempts = random.randint(0, 2)
            
        else:  # ato_midnight
            # Account takeover in the middle of the night
            amount = user_baseline_mean * random.uniform(4.0, 15.0)
            cat_key = random.choice(["online_retail", "wire_transfer_remittance", "electronics"])
            city1 = random.choice(CITIES[:3])
            city2 = city1
            time_elapsed_mins = random.uniform(60, 300)
            distance_km = random.uniform(10, 80)
            speed_kmh = distance_km / (time_elapsed_mins / 60.0)
            hour = random.choice([2, 3, 4])  # 2 AM - 4 AM
            is_new_device = 1
            is_foreign_ip = 1 if random.random() < 0.60 else 0
            is_proxy_or_vpn = 1 if random.random() < 0.70 else 0
            txn_count_5m = random.randint(2, 4)
            txn_count_1h = random.randint(3, 6)
            txn_count_24h = random.randint(4, 9)
            failed_pin_attempts = random.choices([0, 2, 3], weights=[40, 35, 25])[0]
            
        category_info = MCC_CATEGORIES[cat_key]
        
        samples.append({
            "amount": round(amount, 2),
            "user_baseline_mean": round(user_baseline_mean, 2),
            "user_baseline_std": round(user_baseline_std, 2),
            "amount_to_mean_ratio": round(amount / user_baseline_mean, 2),
            "amount_zscore": round((amount - user_baseline_mean) / max(user_baseline_std, 1.0), 2),
            "time_elapsed_mins": round(time_elapsed_mins, 1),
            "distance_km": round(distance_km, 2),
            "speed_kmh": round(speed_kmh, 2),
            "mcc_risk_weight": category_info["risk_weight"],
            "hour_of_day": hour,
            "is_new_device": is_new_device,
            "is_foreign_ip": is_foreign_ip,
            "is_proxy_or_vpn": is_proxy_or_vpn,
            "txn_count_5m": txn_count_5m,
            "txn_count_1h": txn_count_1h,
            "txn_count_24h": txn_count_24h,
            "failed_pin_attempts": failed_pin_attempts,
            "category": cat_key,
            "city_source": city1["name"] if isinstance(city1, dict) else str(city1),
            "city_target": city2["name"] if isinstance(city2, dict) else str(city2),
            "label": 1  # Fraudulent
        })
        
    random.shuffle(samples)
    return samples
