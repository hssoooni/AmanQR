
"""
AmanQR - External API Checker
Uses VirusTotal + URLhaus (optional Google Safe Browsing)
"""
import os
import base64
import requests
from urllib.parse import urlparse


def _load_env():
    """Load .env file"""
    env = {}
    env_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        '.env'
    )
    if os.path.exists(env_path):
        with open(env_path, 'r') as f:
            for line in f:
                line = line.strip()
                if '=' in line and not line.startswith('#'):
                    k, v = line.split('=', 1)
                    env[k.strip()] = v.strip()
    return env


_ENV = _load_env()
VT_KEY = _ENV.get('VIRUSTOTAL_API_KEY', '')
UH_KEY = _ENV.get('URLHAUS_AUTH_KEY', '')
GSB_KEY = _ENV.get('GOOGLE_SAFE_BROWSING_KEY', '')


def check_virustotal(url):
    """Check URL with VirusTotal"""
    if not VT_KEY:
        return {'status': 'no_key', 'score': 0, 'reasons': []}

    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip('=')
        headers = {'x-apikey': VT_KEY}
        response = requests.get(
            f'https://www.virustotal.com/api/v3/urls/{url_id}',
            headers=headers,
            timeout=10,
        )
        if response.status_code == 200:
            data = response.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            total = sum(stats.values()) if stats else 0

            score = 0
            reasons = []
            if malicious > 0:
                score = min(100, 50 + malicious * 5)
                reasons.append(f'VirusTotal: {malicious}/{total} engines flagged as malicious')
            elif suspicious > 0:
                score = min(50, 20 + suspicious * 3)
                reasons.append(f'VirusTotal: {suspicious}/{total} engines flagged as suspicious')

            return {'status': 'ok', 'score': score, 'reasons': reasons, 'malicious': malicious}
        elif response.status_code == 404:
            return {'status': 'not_found', 'score': 0, 'reasons': []}
        elif response.status_code == 429:
            return {'status': 'rate_limit', 'score': 0, 'reasons': []}
        else:
            return {'status': f'error_{response.status_code}', 'score': 0, 'reasons': []}
    except Exception as e:
        return {'status': 'exception', 'score': 0, 'reasons': []}


def check_urlhaus(url):
    """Check URL with URLhaus"""
    if not UH_KEY:
        return {'status': 'no_key', 'score': 0, 'reasons': []}

    try:
        headers = {'Auth-Key': UH_KEY}
        response = requests.post(
            'https://urlhaus-api.abuse.ch/v1/url/',
            data={'url': url},
            headers=headers,
            timeout=10,
        )
        if response.status_code == 200:
            data = response.json()
            status = data.get('query_status', '')
            if status == 'ok' or status == 'is_host':
                threat = data.get('threat', 'malware')
                tags = data.get('tags', [])
                score = 100
                reasons = [f'URLhaus: URL found in malware database ({threat})']
                if tags:
                    reasons.append(f'Tags: {", ".join(tags[:3])}')
                return {'status': 'ok', 'score': score, 'reasons': reasons}
            elif status == 'no_results':
                return {'status': 'no_results', 'score': 0, 'reasons': []}
            else:
                return {'status': status, 'score': 0, 'reasons': []}
        else:
            return {'status': f'error_{response.status_code}', 'score': 0, 'reasons': []}
    except Exception:
        return {'status': 'exception', 'score': 0, 'reasons': []}




def check_google_safe_browsing(url):
    """Check URL with Google Safe Browsing API"""
    if not GSB_KEY:
        return {'status': 'no_key', 'score': 0, 'reasons': []}

    try:
        import json
        api_url = f'https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_KEY}'
        payload = {
            'client': {'clientId': 'amanqr', 'clientVersion': '1.0'},
            'threatInfo': {
                'threatTypes': ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
                'platformTypes': ['ANY_PLATFORM'],
                'threatEntryTypes': ['URL'],
                'threatEntries': [{'url': url}]
            }
        }
        response = requests.post(api_url, json=payload, timeout=10)
        if response.status_code == 200:
            data = response.json()
            if data.get('matches'):
                threats = [m.get('threatType', 'UNKNOWN') for m in data['matches']]
                score = 100
                reasons = [f'Google Safe Browsing: {", ".join(threats)}']
                return {'status': 'malicious', 'score': score, 'reasons': reasons, 'threats': threats}
            else:
                return {'status': 'safe', 'score': 0, 'reasons': []}
        elif response.status_code == 400:
            return {'status': 'invalid_key', 'score': 0, 'reasons': []}
        elif response.status_code == 403:
            return {'status': 'quota_exceeded', 'score': 0, 'reasons': []}
        else:
            return {'status': f'error_{response.status_code}', 'score': 0, 'reasons': []}
    except Exception as e:
        return {'status': 'exception', 'score': 0, 'reasons': []}


def check_external_apis(url):
    """Check URL with all available external APIs"""
    vt = check_virustotal(url)
    uh = check_urlhaus(url)
    gsb = check_google_safe_browsing(url)

    total_score = max(vt.get('score', 0), uh.get('score', 0), gsb.get('score', 0))
    all_reasons = vt.get('reasons', []) + uh.get('reasons', []) + gsb.get('reasons', [])

    return {
        'score': total_score,
        'reasons': all_reasons,
        'vt_score': vt.get('score', 0),
        'uh_score': uh.get('score', 0),
        'gsb_score': gsb.get('score', 0),
        'vt_status': vt.get('status'),
        'uh_status': uh.get('status'),
        'gsb_status': gsb.get('status'),
    }
