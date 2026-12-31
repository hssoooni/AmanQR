"""
AmanQR - Decision Engine v6 (Final)
Hybrid: URL Rules + WHOIS + ML + VirusTotal + URLhaus + Hosting Abuse
"""
import os
import joblib
import numpy as np
import re
from urllib.parse import urlparse

from src.url_analyzer import (
    analyze_url, clean_url, extract_features_for_ml,
    check_hosting_abuse,
    TRUSTED_TLD_SUFFIXES,
)
from src.whois_checker import whois_check
from src.api_checker import check_external_apis
from src.url_unshortener import analyze_with_unshortening, is_shortener
from src.threat_classifier import classify_threat
from src.homograph_detector import detect_homograph
from src.dynamic_analyzer import analyze_dynamic_sync


MODEL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(MODEL_DIR, 'models', 'lightgbm_model.pkl')
FEATURES_PATH = os.path.join(MODEL_DIR, 'models', 'feature_columns.pkl')

ML_MODEL = None
ML_FEATURES = None
ML_AVAILABLE = False

try:
    ML_MODEL = joblib.load(MODEL_PATH)
    ML_FEATURES = joblib.load(FEATURES_PATH)
    ML_AVAILABLE = True
    print(f"ML model loaded: {len(ML_FEATURES)} features")
except Exception as e:
    print(f"ML not loaded: {e}")


SAFE_ORGS = {
    'github.com': ['torvalds', 'microsoft', 'google', 'facebook',
                   'apple', 'amazon', 'netflix', 'python',
                   'nodejs', 'tensorflow', 'pytorch', 'docker',
                   'kubernetes', 'mongodb', 'redis', 'nginx'],
    'gitlab.com': ['gitlab-org', 'gnome', 'kde'],
}


def predict_ml(url):
    if not ML_AVAILABLE:
        return 0.5, 0
    try:
        features = extract_features_for_ml(url)
        if features is None:
            return 0.5, 0
        fv = np.array([[features.get(f, 0) for f in ML_FEATURES]])
        proba = ML_MODEL.predict_proba(fv)[0][1]
        return float(proba), 1
    except Exception:
        return 0.5, 0


def is_safe_org(domain, path):
    domain_lower = domain.lower()
    path_lower = path.lower()
    for host, orgs in SAFE_ORGS.items():
        if host in domain_lower:
            for org in orgs:
                if f'/{org}/' in path_lower or path_lower.startswith(f'/{org}'):
                    return True, org
    return False, None


def decide(url):
    if not url:
        return {
            "verdict": "ERROR", "score": 0, "confidence": 0,
            "reasons": ["Could not decode QR code"],
            "emoji": "?", "color": "gray", "url": "",
        }

    url_clean = clean_url(url) or url

    # Unshortening
    unshort_result = {"is_shortened": False, "final_url": url_clean, "redirect_chain": []}
    actual_url = url_clean
    try:
        if is_shortener(url_clean):
            unshort_result = analyze_with_unshortening(url_clean)
            if unshort_result['success'] and unshort_result['final_url'] != url_clean:
                actual_url = unshort_result['final_url']
    except Exception:
        pass

    # Parse
    try:
        parsed = urlparse(actual_url if '://' in actual_url else 'http://' + actual_url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
    except Exception:
        domain, path = "", ""

    url_lower = url_clean.lower()

    # ============================================================
    # HOMOGRAPH CHECK (highest priority)
    # ============================================================
    homograph_is_attack, homograph_reasons, homograph_decoded = detect_homograph(actual_url)
    if homograph_is_attack:
        final_score = 90.0
        verdict = "LIKELY MALICIOUS"
        emoji = "RED"
        color = "red"
        confidence = 95
        threat_info = {
            'attack_type': 'HOMOGRAPH',
            'attack_type_ar': 'هجوم Homograph',
            'severity': 'CRITICAL',
            'severity_ar': 'حرج',
            'indicators': homograph_reasons,
            'explanation': f'URL uses fake Unicode characters to impersonate {homograph_decoded}',
            'explanation_ar': f'الرابط يستخدم أحرف Unicode مزيّفة لانتحال {homograph_decoded}',
            'icon': 'X',
            'color': 'red',
        }
        return {
            "verdict": verdict, "score": final_score,
            "confidence": confidence,
            "reasons": homograph_reasons,
            "emoji": emoji, "color": color, "url": url_clean,
            "threat_info": threat_info,
            "ml_proba": 0, "ml_used": 0,
            "url_score": 0, "whois_score": 0,
            "abuse_score": 0, "api_score": 0,
            "api_vt": 0, "api_uh": 0,
            "is_trusted": False,
        }
    has_https = url_lower.startswith('https://')

    # Hosting Abuse
    abuse_score = 0
    abuse_reasons = []
    try:
        abuse_score, abuse_reasons = check_hosting_abuse(domain, path)
    except Exception:
        pass

    is_safe_org_flag, safe_org_name = is_safe_org(domain, path)

    # URL Rules
    try:
        result_url = analyze_url(actual_url)
        if len(result_url) == 3:
            url_score, url_reasons, _ = result_url
        else:
            url_score, url_reasons = result_url
    except Exception:
        url_score, url_reasons = 0, []

    # ML
    ml_proba, ml_used = predict_ml(actual_url)
    ml_score = ml_proba * 100

    # WHOIS
    whois_score = 0
    whois_reason = None
    domain_is_old = False
    if url_score >= 20 or abuse_score >= 20:
        try:
            whois_score, whois_reason = whois_check(actual_url)
            if whois_reason and 'old' in str(whois_reason).lower():
                domain_is_old = True
        except Exception:
            pass

    # External APIs
    api_result = {"score": 0, "reasons": [], "vt_score": 0, "uh_score": 0}
    try:
        api_result = check_external_apis(actual_url)
    except Exception:
        pass

    api_score = api_result.get("score", 0)
    api_reasons = api_result.get("reasons", [])

    is_gov_edu = any(domain.endswith(s) for s in TRUSTED_TLD_SUFFIXES) if domain else False

    # Priority-based decision
    # ============================================================
    # DYNAMIC ANALYSIS (open URL in isolated browser)
    # ============================================================
    dynamic_result = None
    dynamic_score = 0
    dynamic_used = False
    
    # Only run dynamic analysis for suspicious URLs (to save time)
    if url_score >= 20 or url_score >= 20:
        try:
            dynamic_result = analyze_dynamic_sync(actual_url, timeout=30000)
            if dynamic_result:
                err = dynamic_result.get('error', '')
                # SSRF blocked is a threat indicator, not a failure
                if 'SSRF blocked' in err or not err:
                    dynamic_score = dynamic_result.get('behavior_score', 0)
                    dynamic_used = True
        except Exception as e:
            pass
    

    if is_safe_org_flag:
        final_score = 8.0
        url_reasons.insert(0, f"Known safe organization: {safe_org_name}")
    elif abuse_score >= 35:
        final_score = min(90, 65 + abuse_score * 0.4)
    elif api_score >= 50:
        final_score = min(95, 70 + api_score * 0.25)
    elif is_gov_edu:
        final_score = 5.0
    elif has_https and domain_is_old and url_score < 20 and abuse_score == 0:
        final_score = 12.0
    elif has_https and url_score < 15 and abuse_score == 0:
        final_score = 15.0
    else:
        # Hybrid: Static + Dynamic
        if dynamic_used and dynamic_score > 0:
            final_score = (url_score * 0.25) + (whois_score * 0.10) + (ml_score * 0.15) + (api_score * 0.15) + (dynamic_score * 0.35)
        elif dynamic_used:
            # Dynamic analysis succeeded but behavior_score = 0 (safe)
            final_score = (url_score * 0.30) + (whois_score * 0.15) + (ml_score * 0.25) + (api_score * 0.20) + (dynamic_score * 0.10)
        else:
            # Dynamic analysis not used (or failed)
            final_score = (url_score * 0.35) + (whois_score * 0.15) + (ml_score * 0.30) + (api_score * 0.20)
        if has_https and url_score < 25 and ml_proba < 0.85:
            final_score = min(final_score, 55)

    # ============================================================
    # TRUST OVERRIDE: Old domain + HTTPS = likely safe
    # ============================================================
    if domain_is_old and has_https and url_score < 40 and not is_gov_edu:
        # Old domain (WHOIS) + HTTPS = strong trust signal
        # But only if no strong attack indicators
        if api_score == 0 and dynamic_score == 0:
            final_score = min(final_score, 20)
            url_reasons.append("Old domain + HTTPS = likely safe")
    
    final_score = max(0, min(100, final_score))

    if final_score >= 60:
        verdict, emoji, color = "LIKELY MALICIOUS", "RED", "red"
        confidence = min(99, 50 + final_score * 0.5)
    elif final_score >= 30:
        verdict, emoji, color = "SUSPICIOUS", "YELLOW", "orange"
        confidence = min(95, 40 + final_score * 0.6)
    elif final_score <= 20:
        verdict, emoji, color = "LIKELY SAFE", "GREEN", "green"
        confidence = min(99, 70 + (20 - final_score) * 1.5)
    else:
        verdict, emoji, color = "UNKNOWN", "WHITE", "gray"
        confidence = 50

    if not isinstance(abuse_reasons, list):
        abuse_reasons = []
    if not isinstance(api_reasons, list):
        api_reasons = []
    if not isinstance(url_reasons, list):
        url_reasons = []
    all_reasons = list(api_reasons) + list(abuse_reasons) + list(url_reasons)
    if is_gov_edu:
        all_reasons.insert(0, "Official domain (gov.sa / edu.sa)")
    if whois_reason:
        all_reasons.append(whois_reason)
    if not all_reasons:
        all_reasons = ["No suspicious indicators"]

    # Pass verdict + score to classifier for consistency
    threat_info = classify_threat(
        actual_url,
        {
            "url_score": url_score,
            "final_verdict": verdict,
            "final_score": final_score,
        }
    )

    # ============================================================
    # CONSISTENCY CHECK: Align classification with verdict
    # ============================================================
    if verdict == "LIKELY SAFE":
        if threat_info.get('attack_type') not in ['MALWARE', 'PHISHING']:
            threat_info = {
                'attack_type': 'NO_THREAT',
                'attack_type_ar': 'لا يوجد تهديد',
                'severity': 'SAFE',
                'severity_ar': 'آمن',
                'indicators': [],
                'explanation': 'No attack patterns detected',
                'explanation_ar': 'لم يتم اكتشاف أنماط هجوم',
                'icon': 'OK',
                'color': 'green',
            }

    # ============================================================
    # SYNC: If threat_classifier says MALWARE/PHISHING → override verdict
    # ============================================================
    if threat_info and threat_info.get('attack_type') in ('MALWARE', 'PHISHING'):
        if threat_info.get('severity') in ('CRITICAL', 'HIGH'):
            final_score = max(final_score, 75)
            verdict = "LIKELY MALICIOUS"
            emoji = "🔴"
            color = "red"
            confidence = max(confidence, 85)

    return {
        "verdict": verdict, "score": final_score,
        "confidence": confidence, "reasons": all_reasons,
        "emoji": emoji, "color": color, "url": url_clean,
        "threat_info": threat_info,
        "ml_proba": ml_proba, "ml_used": ml_used,
        "url_score": url_score, "whois_score": whois_score,
        "abuse_score": abuse_score,
        "api_score": api_score,
        "api_vt": api_result.get("vt_score", 0),
        "api_uh": api_result.get("uh_score", 0),
        "is_trusted": is_gov_edu,
        "dynamic_score": dynamic_score,
        "dynamic_used": dynamic_used,
        "dynamic_indicators": dynamic_result.get('behavior_indicators', []) if dynamic_result else [],
    }
