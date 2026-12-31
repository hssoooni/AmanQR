"""
AmanQR - Homograph Detector
Detects IDN homograph attacks (Cyrillic/Greek letters that look Latin).
"""
import re
from urllib.parse import urlparse


# Cyrillic → Latin lookalikes
CYRILLIC_TO_LATIN = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
    'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's',
    'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'һ': 'h', 'ӏ': 'l',
    'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
    'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
    'Х': 'X',
}

# Greek → Latin lookalikes
GREEK_TO_LATIN = {
    'α': 'a', 'β': 'b', 'ε': 'e', 'ι': 'i', 'κ': 'k',
    'ν': 'v', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u',
    'χ': 'x',
}

# Known brands to check homographs against
KNOWN_BRANDS = [
    'apple', 'google', 'microsoft', 'paypal', 'amazon',
    'facebook', 'instagram', 'twitter', 'netflix', 'linkedin',
    'github', 'dropbox', 'adobe', 'whatsapp', 'youtube',
    'stc', 'mobily', 'zain', 'aramco', 'sabb', 'rajhi',
]


def detect_homograph(url):
    """
    Detect homograph attacks.
    Returns: (is_attack, reasons, decoded_domain)
    """
    if not url or not isinstance(url, str):
        return False, [], None

    try:
        parsed = urlparse(url if '://' in url else 'http://' + url)
        domain = parsed.netloc.lower()
    except Exception:
        return False, [], None

    if not domain:
        return False, [], None

    reasons = []
    decoded = domain

    # 1. Check for Cyrillic/Greek characters
    has_cyrillic = any(c in CYRILLIC_TO_LATIN for c in domain)
    has_greek = any(c in GREEK_TO_LATIN for c in domain)

    if has_cyrillic or has_greek:
        # Decode to Latin lookalike
        decoded = ''.join(
            CYRILLIC_TO_LATIN.get(c, GREEK_TO_LATIN.get(c, c))
            for c in domain
        )

        reasons.append(f"Contains Cyrillic/Greek characters")

        # Check if decoded looks like a brand
        for brand in KNOWN_BRANDS:
            if brand in decoded and brand not in domain:
                reasons.append(f"Impersonates brand: {brand}")
                return True, reasons, decoded

        # Even without brand match, Cyrillic in domain is suspicious
        return True, reasons, decoded

    # 2. Check for punycode (xn--)
    if 'xn--' in domain:
        reasons.append("Uses punycode (IDN domain)")
        return True, reasons, decoded

    return False, reasons, decoded
