"""
AmanQR - Threat Classifier v2
Identifies attack type, severity, and provides explanation.
"""
import re
from urllib.parse import urlparse


def classify_threat(url, analysis_result):
    """Classify threat type with better sensitivity."""
    if not url:
        return None

    url_lower = url.lower()

    # ============================================================
    # KNOWN MALICIOUS DOMAINS (highest priority)
    # ============================================================
    KNOWN_MALICIOUS_DOMAINS = {
        'trust-soft.cc',
        'rabbids.cc',
        'polysupport.team',
        'downf468.com',
        'moziloader.com',
    }

    _domain_check = ''
    try:
        from urllib.parse import urlparse as _urlparse
        _parsed = _urlparse(url_lower if '://' in url_lower else 'http://' + url_lower)
        _domain_check = _parsed.netloc.lower()
    except Exception:
        pass

    for _mal in KNOWN_MALICIOUS_DOMAINS:
        if _mal in _domain_check:
            return {
                'attack_type': 'MALWARE',
                'attack_type_ar': 'برمجية خبيثة',
                'severity': 'CRITICAL',
                'severity_ar': 'حرج',
                'indicators': [f'Known malware domain: {_mal}'],
                'explanation': 'Domain is listed in threat intelligence feeds',
                'explanation_ar': 'الدومين مُدرج في قوائم التهديدات المعروفة',
                'icon': 'X',
                'color': 'red',
            }

    try:
        parsed = urlparse(url_lower if '://' in url_lower else 'http://' + url_lower)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        query = parsed.query.lower()
    except:
        domain, path, query = "", "", ""

    url_score = analysis_result.get('url_score', 0)

    threat = {
        'attack_type': 'UNKNOWN',
        'attack_type_ar': 'غير معروف',
        'severity': 'MEDIUM',
        'severity_ar': 'متوسط',
        'indicators': [],
        'explanation': '',
        'explanation_ar': '',
        'icon': '?',
        'color': 'gray',
    }

    # ============================================================
    # VERDICT-BASED CLASSIFICATION
    # ============================================================
    final_verdict = analysis_result.get('final_verdict', '')
    final_score = analysis_result.get('final_score', 0)

    if final_verdict == 'LIKELY SAFE' and final_score <= 15:
        pass

    # ============================================================
    # 0. SCRIPT FILES = MALWARE (highest priority)
    # ============================================================
    dangerous_scripts = ['.sh', '.ps1', '.bat', '.cmd', '.vbs', '.hta',
                         '.wsf', '.exe', '.bin', '.dll', '.scr', '.pif']

    for ext in dangerous_scripts:
        if path.endswith(ext) or f'{ext}?' in url_lower or f'{ext}#' in url_lower:
            threat['attack_type'] = 'MALWARE'
            threat['attack_type_ar'] = 'برمجية خبيثة'
            threat['severity'] = 'CRITICAL'
            threat['severity_ar'] = 'حرج'
            threat['icon'] = 'X'
            threat['color'] = 'red'
            threat['indicators'] = [f'Dangerous script file: {ext}']
            threat['explanation'] = 'URL downloads executable/script file'
            threat['explanation_ar'] = 'الرابط يحمّل ملف تنفيذي أو سكريبت'
            return threat

    # 1. MALWARE
    malware_indicators = []

    # FreeDNS services
    freedns = ['.work.gd', '.ddns.net', '.no-ip.org', '.hopto.org',
               '.zapto.org', '.dynu.com', '.chickenkiller.com',
               '.mooo.com', '.3utilities.com', '.sytes.net']
    for fdns in freedns:
        if fdns in domain:
            malware_indicators.append(f"Free DNS service: {fdns}")
            break

    # IoT malware architecture
    iot_archs = ['mipsel', 'mips', 'arm7', 'arm', 'x86', 'i386',
                 'sparc', 'ppc', 'sh4', 'm68k', 'aarch64', 'armv7']
    for arch in iot_archs:
        if path.endswith(f'/{arch}') or path == f'/{arch}':
            malware_indicators.append(f"IoT malware binary: /{arch}")
            break
    malware_extensions = [
        '.exe', '.dll', '.apk', '.msi', '.bat', '.sh', '.bin',
        '.scr', '.vbs', '.jar', '.ps1', '.cmd', '.hta', '.wsf',
        '.pif', '.com', '.run', '.dmg', '.app', '.deb', '.rpm',
    ]

    if any(path.endswith(ext) for ext in malware_extensions):
        malware_indicators.append(f"Direct file download ({path.split('.')[-1]})")
    if '/bin/' in path or path.endswith('/bin.sh'):
        malware_indicators.append("Binary file path detected")
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
        malware_indicators.append("Direct IP (no domain)")
    if ':' in domain and not domain.endswith(':443') and not domain.endswith(':80'):
        try:
            port = int(domain.split(':')[1])
            if port not in [80, 443, 8080]:
                malware_indicators.append(f"Unusual port {port}")
        except:
            pass

    # Strong malware indicators trigger MALWARE alone
    strong_malware_keywords = [
        'IoT malware', 'Known malware domain', 'Dangerous file',
        'Executable file', 'Binary file', 'Suspicious path on github'
    ]
    has_strong_indicator = any(
        any(kw in ind for kw in strong_malware_keywords)
        for ind in malware_indicators
    )

    if len(malware_indicators) >= 2 or has_strong_indicator:
        threat['attack_type'] = 'MALWARE'
        threat['attack_type_ar'] = 'برمجية خبيثة'
        threat['severity'] = 'CRITICAL'
        threat['severity_ar'] = 'حرج'
        threat['icon'] = 'X'
        threat['color'] = 'red'
        threat['indicators'] = malware_indicators
        threat['explanation'] = 'URL distributes malware or connects to C2 server'
        threat['explanation_ar'] = 'الرابط يوزّع برمجيات خبيثة أو يتصل بسيرفر تحكم'
        return threat

    # 2. PHISHING
    phishing_indicators = []
    brands = ['paypal', 'apple', 'microsoft', 'google', 'amazon',
              'netflix', 'facebook', 'instagram', 'whatsapp',
              'hotmail', 'outlook', 'gmail', 'yahoo', 'bank',
              'stc', 'mobily', 'zain', 'rajhi', 'alahli']
    phishing_keywords = ['login', 'signin', 'sign-in', 'verify',
                        'verification', 'account', 'update', 'secure',
                        'security', 'confirm', 'password', 'wallet',
                        'authenticate', 'recovery', 'unlock', 'suspended']

    domain_base = domain.split('.')[0] if domain else ''
    for brand in brands:
        if brand in path.lower() and brand not in domain_base:
            phishing_indicators.append(f"Brand '{brand}' in URL path")
            break
        domain_clean = domain_base.replace('0','o').replace('1','l').replace('3','e')
        if brand in domain_clean and brand != domain_base and brand not in domain_base:
            phishing_indicators.append(f"Typosquatting of '{brand}'")
            break
    false_positives = ['vscode', 'code', 'source', 'repository', 'repo',
                       'docs', 'api', 'sdk', 'framework']

    found_keywords = []
    for kw in phishing_keywords:
        if kw in url_lower:
            if any(fp in url_lower for fp in false_positives):
                if kw in ['signin', 'verify', 'account', 'password', 'confirm']:
                    found_keywords.append(kw)
            else:
                found_keywords.append(kw)
    if found_keywords:
        phishing_indicators.append(f"Phishing keywords: {', '.join(found_keywords[:3])}")
    if len(phishing_indicators) >= 1:
        threat['attack_type'] = 'PHISHING'
        threat['attack_type_ar'] = 'تصيّد'
        threat['severity'] = 'HIGH'
        threat['severity_ar'] = 'عالي'
        threat['icon'] = 'X'
        threat['color'] = 'red'
        threat['indicators'] = phishing_indicators
        threat['explanation'] = 'URL attempts to steal credentials via fake page'
        threat['explanation_ar'] = 'الرابط يحاول سرقة بيانات الدخول عبر صفحة مزيّفة'
        return threat

    # 3. HACKED SITE ABUSE
    hacked_indicators = []
    if re.search(r'/[a-z0-9]{15,}', path):
        hacked_indicators.append("Random-looking path")
    if re.search(r'/[a-z0-9]{8,}', path) and not any(kw in path for kw in
        ['about', 'contact', 'product', 'service', 'blog', 'news', 'home']):
        if '/x' in path or re.search(r'/[a-z]\d{3,}', path):
            hacked_indicators.append("Suspicious path pattern")
    suspicious_paths = ['/admin.php', '/wp-admin', '/phpmyadmin',
                        '/.env', '/.git', '/backup', '/shell.php',
                        '/c99.php', '/r57.php', '/upload.php']
    for sp in suspicious_paths:
        if sp in path:
            hacked_indicators.append(f"Exposed file: {sp}")
            break
    if path.count('/') >= 4:
        hacked_indicators.append("Deep subdirectory")
    if len(hacked_indicators) >= 1 and url_score >= 25:
        threat['attack_type'] = 'HACKED_SITE'
        threat['attack_type_ar'] = 'موقع مخترق'
        threat['severity'] = 'HIGH'
        threat['severity_ar'] = 'عالي'
        threat['icon'] = 'X'
        threat['color'] = 'orange'
        threat['indicators'] = hacked_indicators
        threat['explanation'] = 'URL hosted on compromised legitimate website'
        threat['explanation_ar'] = 'الرابط مستضاف على موقع شرعي مخترق'
        return threat

    # 4. SCAM / FRAUD
    scam_indicators = []
    if any(tld in domain for tld in ['.tk', '.ml', '.ga', '.cf', '.gq']):
        scam_indicators.append(f"Free TLD ({domain.split('.')[-1]})")
    if any(kw in url_lower for kw in ['free', 'winner', 'prize', 'lottery', 'gift']):
        scam_indicators.append("Scam keywords")
    if len(scam_indicators) >= 1 and url_score >= 30:
        threat['attack_type'] = 'SCAM'
        threat['attack_type_ar'] = 'احتيال'
        threat['severity'] = 'HIGH'
        threat['severity_ar'] = 'عالي'
        threat['icon'] = 'X'
        threat['color'] = 'orange'
        threat['indicators'] = scam_indicators
        threat['explanation'] = 'URL is likely a scam or fraud attempt'
        threat['explanation_ar'] = 'الرابط على الأرجح محاولة احتيال'
        return threat

    # 5. SUSPICIOUS INFRASTRUCTURE
    infra_indicators = []
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
        infra_indicators.append("Direct IP address")
    if ':' in domain:
        try:
            port = int(domain.split(':')[1])
            if port not in [80, 443, 8080]:
                infra_indicators.append(f"Unusual port {port}")
        except:
            pass
    if not url_lower.startswith('https://'):
        infra_indicators.append("No HTTPS")
    if domain.count('.') > 2:
        infra_indicators.append("Multiple subdomains")
    if len(infra_indicators) >= 2:
        threat['attack_type'] = 'SUSPICIOUS_INFRA'
        threat['attack_type_ar'] = 'بنية مشبوهة'
        threat['severity'] = 'MEDIUM'
        threat['severity_ar'] = 'متوسط'
        threat['icon'] = '!'
        threat['color'] = 'yellow'
        threat['indicators'] = infra_indicators
        threat['explanation'] = 'URL uses suspicious infrastructure'
        threat['explanation_ar'] = 'الرابط يستخدم بنية تحتية مشبوهة'
        return threat

    # 6. NO THREAT
    threat['attack_type'] = 'NO_THREAT'
    threat['attack_type_ar'] = 'لا يوجد تهديد'
    threat['severity'] = 'SAFE'
    threat['severity_ar'] = 'آمن'
    threat['icon'] = 'OK'
    threat['color'] = 'green'
    threat['explanation'] = 'No attack patterns detected'
    threat['explanation_ar'] = 'لم يتم اكتشاف أنماط هجوم'

    return threat
