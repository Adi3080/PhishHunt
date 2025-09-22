# detection.py
import re
from urllib.parse import urlparse
from ml_model import predict_url_ml

def analyze_url(url: str):
    reasons = []

    # --- Rule-based checks ---
    if "@" in url:
        reasons.append("URL contains '@' symbol")
    if "-" in url:
        reasons.append("URL contains '-' which is suspicious")
    if url.count('.') > 5:
        reasons.append("Too many dots in URL")
    if not url.lower().startswith("https"):
        reasons.append("URL does not use HTTPS")

    # Rule-based result
    rule_based_result = "Phishing" if reasons else "Legitimate"

    # --- ML-based check ---
    ml_label, confidence = predict_url_ml(url)

    # --- Final Hybrid Decision ---
    if rule_based_result == "Phishing" or ml_label == "Phishing":
        final_result = "Phishing"
    else:
        final_result = "Legitimate"

    return {
        "final_result": final_result,
        "rule_based": rule_based_result,
        "ml_based": f"{ml_label} ({confidence}%)",
        "reasons": reasons if reasons else ["No suspicious patterns detected."]
    }
