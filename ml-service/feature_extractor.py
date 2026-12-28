import re
from urllib.parse import urlparse
import tldextract
import whois
from datetime import datetime
from ssl_check import check_ssl
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

SUSPICIOUS_KEYWORDS = ['login', 'verify', 'secure', 'update', 'account', 'bank']

URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'rebrand.ly', 'cutt.ly', 'rb.gy', 'shorturl.at',
    'tiny.cc', 'bl.ink', 'lnkd.in', 's.id', 't.ly', 'shorte.st', 'v.gd',
}


def is_shortened_url(registered_domain):
    """Returns True if the domain matches a known URL shortening service."""
    if not registered_domain:
        return False
    return registered_domain.lower().strip('.') in URL_SHORTENERS


def normalize_url(url):
    """Preserves explicit http/https schemes; defaults bare URLs to https://."""
    url = (url or '').strip()
    if not url.startswith('http://') and not url.startswith('https://'):
        url = 'https://' + url
    return url


def extract_features(url):
    """
    Extracts features from the given URL for ML model prediction.
    Returns (features_dict, ssl_info_dict).
    """
    url = normalize_url(url)

    parsed_url = urlparse(url)
    extracted_domain = tldextract.extract(url)

    url_length = len(url)
    qty_dot_url = url.count('.')
    qty_at_url = 1 if '@' in url else 0
    qty_hyphen_url = url.count('-')
    https_token = 1 if parsed_url.scheme == 'https' else 0

    ip_pattern = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
    ip_present = 1 if ip_pattern.match(extracted_domain.domain) else 0

    subdomains = extracted_domain.subdomain.split('.')
    subdomains = [sd for sd in subdomains if sd and sd != 'www']
    qty_subdomain = len(subdomains)

    suspicious_words = sum(1 for keyword in SUSPICIOUS_KEYWORDS if keyword in url.lower())

    domain_age_days = 0
    registration_length_days = 0

    if ip_present == 0:
        try:
            full_domain = f"{extracted_domain.domain}.{extracted_domain.suffix}"

            def do_whois():
                return whois.whois(full_domain)

            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(do_whois)
                try:
                    domain_info = future.result(timeout=5)

                    creation_date = domain_info.creation_date
                    expiration_date = domain_info.expiration_date

                    if isinstance(creation_date, list):
                        creation_date = creation_date[0]
                    if isinstance(expiration_date, list):
                        expiration_date = expiration_date[0]

                    now = datetime.now()
                    if creation_date:
                        domain_age_days = (now - creation_date).days
                    if expiration_date:
                        registration_length_days = (expiration_date - now).days
                except (FuturesTimeoutError, Exception):
                    pass  # WHOIS timed out or failed — use default 0 values
        except Exception:
            pass

    domain_age_days = max(0, domain_age_days)
    registration_length_days = max(0, registration_length_days)

    features = {
        'url_length': url_length,
        'qty_dot_url': qty_dot_url,
        'qty_at_url': qty_at_url,
        'qty_hyphen_url': qty_hyphen_url,
        'https_token': https_token,
        'ip_present': ip_present,
        'qty_subdomain': qty_subdomain,
        'suspicious_words': suspicious_words,
        'domain_age_days': domain_age_days,
        'registration_length_days': registration_length_days,
    }

    # --- SSL Check (non-blocking, HTTPS only) ---
    ssl_info = None
    hostname = extracted_domain.registered_domain or parsed_url.hostname
    if hostname and ip_present == 0:
        ssl_info = check_ssl(hostname)

    return features, ssl_info


def explain_features(features, ssl_info=None, is_shortener=False):
    """Returns human-readable warning flags based on feature values, SSL info, and shortener status."""
    flags = []

    if is_shortener:
        flags.append("Uses a URL shortening service — the final destination is hidden and could not be verified.")
    if features['qty_dot_url'] > 3:
        flags.append("Multiple dot-separated segments used — common technique to obscure the real domain.")
    if features['qty_at_url'] == 1:
        flags.append("Contains '@' symbol — often used to bypass basic URL inspection.")
    if features['qty_hyphen_url'] > 2:
        flags.append("Excessive hyphens detected — often used to spoof legitimate brand domains.")
    if features['https_token'] == 0:
        flags.append("Connection is not secured with HTTPS.")
    if features['ip_present'] == 1:
        flags.append("Uses an IP address instead of a registered domain name.")
    if features['qty_subdomain'] > 1:
        flags.append("Multiple subdomains present — used to create fake authority (e.g., paypal.com.evil.com).")
    if features['suspicious_words'] > 0:
        flags.append(f"Contains {features['suspicious_words']} suspicious keyword(s) commonly found in phishing URLs.")
    if features['domain_age_days'] > 0 and features['domain_age_days'] < 180:
        flags.append("Domain is newly registered (less than 6 months old) — high phishing risk signal.")

    # SSL Flags
    if ssl_info:
        if ssl_info.get('error'):
            error_msg = ssl_info['error']
            if 'timed out' in error_msg.lower() or 'Connection timed out' in error_msg:
                flags.append("SSL certificate could not be verified (connection timed out — may be a network issue).")
            else:
                flags.append(f"SSL issue detected: {error_msg}")
        elif ssl_info.get('expired'):
            flags.append("SSL certificate is expired.")
        elif ssl_info.get('days_remaining') is not None and ssl_info['days_remaining'] < 30:
            flags.append(f"SSL certificate expires very soon ({ssl_info['days_remaining']} days remaining).")
        if ssl_info.get('valid') and not ssl_info.get('domain_match'):
            flags.append("SSL certificate domain mismatch — the cert does not match this URL's hostname.")

    return flags
