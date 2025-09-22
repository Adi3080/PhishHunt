# ml_model.py
import os
import joblib
import re
import requests
from urllib.parse import urlparse

try:
    from config import PHISHTANK_API_KEY, GOOGLE_SAFE_BROWSING_KEY
except Exception:
    PHISHTANK_API_KEY = os.environ.get("PHISHTANK_API_KEY")
    GOOGLE_SAFE_BROWSING_KEY = os.environ.get("GOOGLE_SAFE_BROWSING_KEY")

MODEL_PATH = "phishing_model.pkl"

FEATURE_ORDER = [
    'url_length',
    'num_dots',
    'num_digits',
    'num_special',
    'has_https',
    'has_ip',
    'suspicious_tld'
]

_model = None
def _load_model():
    global _model
    if _model is None:
        if os.path.exists(MODEL_PATH):
            _model = joblib.load(MODEL_PATH)
        else:
            _model = None
    return _model

def extract_features(url: str):
    features = {}
    features['url_length'] = len(url)
    features['num_dots'] = url.count('.')
    features['num_digits'] = sum(c.isdigit() for c in url)
    features['num_special'] = sum(c in ['@', '-', '_', '?', '=', '&', '%'] for c in url)
    features['has_https'] = 1 if url.lower().startswith("https") else 0
    features['has_ip'] = 1 if re.match(r'http[s]?://\d+\.\d+\.\d+\.\d+', url) else 0
    features['suspicious_tld'] = 1 if any(tld in url for tld in ['.tk', '.ml', '.ga', '.cf', '.gq']) else 0
    return features

def rule_checks(url: str):
    reasons = []
    tips = []
    parsed = urlparse(url if url.startswith('http') else 'http://' + url)
    hostname = parsed.netloc or parsed.path

    if "@" in url:
        reasons.append("Contains '@' — attacker can hide the real host before the @.")
        tips.append("Avoid URLs with '@' unless you expect them.")
    if '-' in hostname:
        reasons.append("Host contains '-' which is sometimes used in deceptive domains.")
        tips.append("Check domain carefully; hyphens are suspicious in brand names.")
    if url.count('.') > 5:
        reasons.append("Too many dots in URL — long subdomain chains can mask the real domain.")
        tips.append("Long chains of subdomains are often used to impersonate popular sites.")
    if not url.lower().startswith("https"):
        reasons.append("Does not use HTTPS.")
        tips.append("Don't submit credentials on non-HTTPS pages.")
    if re.match(r'http[s]?://\d+\.\d+\.\d+\.\d+', url):
        reasons.append("URL uses an IP address instead of a domain.")
        tips.append("Legitimate services usually use domain names, not raw IPs.")
    if len(hostname) > 60:
        reasons.append("Very long hostname.")
        tips.append("Long hostnames can attempt to include a trusted brand inside a longer string.")
    if not reasons:
        tips.append("No obvious rule-based red flags found; still inspect page contents and certificate if unsure.")
    return reasons, tips

def predict_url_ml(url: str):
    model = _load_model()
    if model is None:
        return "Unknown", 0.0, {}

    feats = extract_features(url)
    # Ensure the same feature order as training
    X = [[feats[f] for f in FEATURE_ORDER]]

    # top-level prediction & probability
    try:
        pred = model.predict(X)[0]
    except Exception:
        pred = model.predict(X)[0] if hasattr(model, "predict") else 0

    confidence = 0.0
    try:
        proba = model.predict_proba(X)[0]
        confidence = max(proba) * 100.0
    except Exception:
        confidence = 0.0

    # per-estimator probs (if possible)
    per_model = {}
    try:
        # pipeline -> scaler + clf
        scaler = model.named_steps.get('scaler', None)
        clf = model.named_steps.get('clf', None)
        if scaler is not None:
            X_scaled = scaler.transform(X)
        else:
            X_scaled = X

        if clf is not None and hasattr(clf, "named_estimators_"):
            for name, est in clf.named_estimators_.items():
                try:
                    if hasattr(est, "predict_proba"):
                        p = est.predict_proba(X_scaled)[0]
                        per_model[name] = {'label': int(est.predict(X_scaled)[0]), 'prob': round(max(p) * 100.0, 2)}
                    else:
                        per_model[name] = {'label': int(est.predict(X_scaled)[0]), 'prob': None}
                except Exception:
                    per_model[name] = {'label': None, 'prob': None}
    except Exception:
        per_model = {}

    label_text = "Phishing" if int(pred) == 1 else "Legitimate"
    return label_text, round(confidence, 2), per_model

def check_phishtank(url: str):
    if not PHISHTANK_API_KEY:
        return False, {}
    try:
        api = "https://checkurl.phishtank.com/checkurl/"
        payload = {"url": url, "format": "json", "app_key": PHISHTANK_API_KEY}
        r = requests.post(api, data=payload, timeout=5)
        if r.status_code == 200:
            data = r.json()
            is_phish = bool(data.get("results", {}).get("in_database") and data["results"].get("valid"))
            return is_phish, data
    except Exception:
        pass
    return False, {}

def check_google_safe_browsing(url: str):
    if not GOOGLE_SAFE_BROWSING_KEY:
        return False, {}
    try:
        api = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFE_BROWSING_KEY}"
        body = {
            "client": {"clientId": "phishhunt", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        r = requests.post(api, json=body, timeout=5)
        if r.status_code == 200:
            data = r.json()
            if data.get("matches"):
                return True, data
    except Exception:
        pass
    return False, {}

def analyze_url(url: str):
    url = url.strip()
    if not url.startswith("http"):
        url = "http://" + url

    reasons, tips = rule_checks(url)
    ml_label, ml_confidence, per_model = predict_url_ml(url)
    phishtank_flag, phish_data = check_phishtank(url)
    google_flag, google_data = check_google_safe_browsing(url)

    # Hybrid decision with ML confidence weighting
    suspicious_score = 0
    if reasons:
        suspicious_score += 1

    # weigh ML by confidence
    if ml_label == "Phishing":
        if ml_confidence >= 75:
            suspicious_score += 3
        elif ml_confidence >= 55:
            suspicious_score += 2
        else:
            suspicious_score += 1

    if phishtank_flag or google_flag:
        suspicious_score += 3

    # final
    final_result = "Phishing" if suspicious_score >= 3 else "Legitimate" if suspicious_score == 0 else "Suspicious"

    details = {
        "final_result": final_result,
        "rule_reasons": reasons or ["No suspicious patterns detected."],
        "awareness_tips": tips,
        "ml_label": ml_label,
        "ml_confidence": ml_confidence,
        "per_model": per_model,
        "phishtank_flag": phishtank_flag,
        "phishtank_data": phish_data,
        "google_flag": google_flag,
        "google_data": google_data
    }
    return details
