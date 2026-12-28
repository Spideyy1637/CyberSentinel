import pandas as pd
import numpy as np
import random
import os

def generate_synthetic_dataset(num_samples=5000):
    np.random.seed(42)
    random.seed(42)

    data = []
    
    for _ in range(num_samples):
        # 0 = Safe, 1 = Suspicious (phishing-like), 2 = Dangerous (phishing)
        # However, for binary classification typically 0 = Safe, 1 = Phishing
        # We will use 0 = Safe, 1 = Phishing, and let probability determine risk level
        is_phishing = np.random.choice([0, 1], p=[0.5, 0.5])
        
        # Features
        # 1. URL Length (Safe generally shorter, Phishing longer)
        url_length = int(np.random.normal(40, 15)) if is_phishing == 0 else int(np.random.normal(80, 30))
        url_length = max(10, url_length)
        
        # 2. Number of dots (Safe: 1-2, Phishing: often > 2)
        qty_dot_url = int(np.random.poisson(1.5)) if is_phishing == 0 else int(np.random.poisson(3.5))
        qty_dot_url = max(0, min(10, qty_dot_url))
        
        # 3. Presence of '@' (Safe: 0, Phishing: often 1)
        qty_at_url = 0 if is_phishing == 0 else np.random.choice([0, 1], p=[0.9, 0.1])
        
        # 4. Presence of '-' (Safe: 0-1, Phishing: often > 1)
        qty_hyphen_url = int(np.random.poisson(0.5)) if is_phishing == 0 else int(np.random.poisson(2.0))
        qty_hyphen_url = max(0, min(10, qty_hyphen_url))
        
        # 5. HTTPS usage (1 = Yes, 0 = No)
        https_token = np.random.choice([1, 0], p=[0.95, 0.05]) if is_phishing == 0 else np.random.choice([1, 0], p=[0.4, 0.6])
        
        # 6. IP address instead of domain (1 = Yes, 0 = No)
        ip_present = 0 if is_phishing == 0 else np.random.choice([0, 1], p=[0.85, 0.15])
        
        # 7. Number of subdomains (0 is technically 1 dot usually, let's say safe: 0-1, phishing: 1-3)
        qty_subdomain = int(np.random.poisson(0.2)) if is_phishing == 0 else int(np.random.poisson(1.5))
        qty_subdomain = max(0, min(5, qty_subdomain))
        
        # 8. Suspicious keywords count (login, verify, secure, update, account, bank)
        suspicious_words = int(np.random.poisson(0.1)) if is_phishing == 0 else int(np.random.poisson(1.2))
        suspicious_words = max(0, min(6, suspicious_words))
        

        data.append([
            url_length, qty_dot_url, qty_at_url, qty_hyphen_url, https_token,
            ip_present, qty_subdomain, suspicious_words, is_phishing
        ])
        
    columns = [
        'url_length', 'qty_dot_url', 'qty_at_url', 'qty_hyphen_url', 'https_token',
        'ip_present', 'qty_subdomain', 'suspicious_words', 'phishing'
    ]
    
    df = pd.DataFrame(data, columns=columns)
    
    os.makedirs(os.path.dirname(os.path.abspath(__file__)), exist_ok=True)
    file_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'phishing_dataset.csv')
    df.to_csv(file_path, index=False)
    print(f"Generated synthetic dataset with {num_samples} samples at {file_path}")

if __name__ == "__main__":
    generate_synthetic_dataset()
