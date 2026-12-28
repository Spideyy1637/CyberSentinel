import pandas as pd
import requests
import os
import tldextract
import re
from urllib.parse import urlparse
import sys

# Import the feature extractor logic
# Assuming we are in phishing-detector/dataset/
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'ml-service'))
from feature_extractor import SUSPICIOUS_KEYWORDS

def extract_features_lexical(url):
    try:
        url = str(url)
        if not url.startswith('http://') and not url.startswith('https://'):
            url = 'http://' + url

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

        return {
            'url_length': url_length,
            'qty_dot_url': qty_dot_url,
            'qty_at_url': qty_at_url,
            'qty_hyphen_url': qty_hyphen_url,
            'https_token': https_token,
            'ip_present': ip_present,
            'qty_subdomain': qty_subdomain,
            'suspicious_words': suspicious_words,
        }
    except Exception:
        return None

def download_datasets():
    # PhishTank mirror
    phish_url = "https://raw.githubusercontent.com/arvindeybram/phishing/master/phishtank.csv"
    # Benign Gov mirror
    benign_url = "https://raw.githubusercontent.com/cisagov/dotgov-data/main/current-full.csv"

    os.makedirs('dataset', exist_ok=True)
    p_path = 'dataset/phishtank.csv'
    b_path = 'dataset/benign_gov.csv'

    if not os.path.exists(p_path):
        print("Downloading PhishTank mirror...")
        r = requests.get(phish_url)
        with open(p_path, 'wb') as f: f.write(r.content)

    if not os.path.exists(b_path):
        print("Downloading Benign (Gov) data...")
        r = requests.get(benign_url)
        with open(b_path, 'wb') as f: f.write(r.content)

    return p_path, b_path

def build_dataset(p_path, b_path, sample_size=5000):
    print(f"Building dataset (sample size: {sample_size})...")

    # Load data with low_memory=False to avoid warnings
    phish_df = pd.read_csv(p_path, low_memory=False)
    # Flexible column selection for PhishTank
    phish_col = 'url' if 'url' in phish_df.columns else phish_df.columns[1]
    phish_urls = phish_df[phish_col].dropna().head(sample_size).tolist()

    benign_df = pd.read_csv(b_path, low_memory=False)
    # Flexible column selection for Gov data (Domain name)
    benign_col = 'Domain name' if 'Domain name' in benign_df.columns else 'Domain Name' if 'Domain Name' in benign_df.columns else benign_df.columns[0]
    benign_domains = benign_df[benign_col].dropna().head(sample_size).tolist()
    benign_urls = [f"https://{d}" for d in benign_domains]

    dataset = []

    print(f"Extracting phishing features from {len(phish_urls)} URLs...")
    for i, url in enumerate(phish_urls):
        if i % 1000 == 0: print(f"Processed {i}...")
        f = extract_features_lexical(url)
        if f:
            f['phishing'] = 1
            dataset.append(f)

    print(f"Extracting benign features from {len(benign_urls)} URLs...")
    for i, url in enumerate(benign_urls):
        if i % 1000 == 0: print(f"Processed {i}...")
        f = extract_features_lexical(url)
        if f:
            f['phishing'] = 0
            dataset.append(f)

    final_df = pd.DataFrame(dataset)
    output = 'dataset/phishing_dataset_real.csv'
    final_df.to_csv(output, index=False)
    print(f"COMPLETE! Saved {len(final_df)} samples to {output}")

if __name__ == "__main__":
    p, b = download_datasets()
    build_dataset(p, b)
