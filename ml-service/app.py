from flask import Flask, request, jsonify
from feature_extractor import extract_features, explain_features, is_shortened_url, normalize_url
import joblib
import pandas as pd
import numpy as np
import os
import json
import tldextract as _tldx

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, 'model.pkl')
METADATA_PATH = os.path.join(BASE_DIR, 'model_metadata.json')

model = None
metadata = None
shap_explainer = None

def load_resources():
    global model, metadata, shap_explainer
    try:
        if os.path.exists(MODEL_PATH):
            model = joblib.load(MODEL_PATH)
            print(f"Loaded model from {MODEL_PATH}")

            if os.path.exists(METADATA_PATH):
                with open(METADATA_PATH, 'r') as f:
                    metadata = json.load(f)
                print("Loaded model metadata.")
            else:
                print("Warning: model_metadata.json not found.")

            # Initialise SHAP explainer safely
            try:
                import shap
                features = metadata.get('features', [])
                clf = model.named_steps['classifier']
                scaler = model.named_steps['scaler']

                # Build a background dataset of zeros for KernelExplainer
                background = np.zeros((1, len(features)))

                def predict_fn(X_raw):
                    df = pd.DataFrame(X_raw, columns=features)
                    return model.predict_proba(df)

                shap_explainer = (predict_fn, background, features)
                print("SHAP explainer ready (KernelExplainer).")
            except Exception as e:
                print(f"SHAP initialisation skipped: {e}")
                shap_explainer = None
        else:
            print("Warning: model.pkl not found. Train the model first.")
    except Exception as e:
        print(f"Error loading resources: {e}")

load_resources()

# ---------------------------------------------------------------------------
# Trusted TLDs and well-known safe domains that should never be auto-labelled
# "Dangerous" purely from URL-structure features.
# ---------------------------------------------------------------------------
TRUSTED_TLDS = {
    # Academic
    '.ac.in', '.edu', '.edu.in', '.ac.uk', '.edu.au',
    # Government
    '.gov', '.gov.in', '.gov.uk', '.gov.au',
    # International orgs
    '.int',
}

KNOWN_SAFE_DOMAINS = {
    'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
    'github.com', 'stackoverflow.com', 'wikipedia.org',
    'youtube.com', 'linkedin.com', 'twitter.com', 'facebook.com',
}


def determine_risk(probability):
    if probability <= 0.40:
        return 'Safe'
    elif probability <= 0.80:   # Raised from 0.70 → needs higher certainty for Dangerous
        return 'Suspicious'
    else:
        return 'Dangerous'


def get_model_confidence(probability):
    """Confidence of the underlying ML probability score alone (not safety certainty)."""
    if probability > 0.8 or probability < 0.2:
        return 'high'
    elif probability > 0.6 or probability < 0.4:
        return 'medium'
    return 'low'


def heuristic_adjust(raw_prob, features, ssl_info):
    """
    Nudge the raw ML probability up or down based on clear rule-based signals.
    Returns an adjusted probability clamped to [0.0, 1.0].
    """
    score = raw_prob

    ssl_valid_ok = (
        ssl_info
        and ssl_info.get('valid')
        and not ssl_info.get('expired')
        and ssl_info.get('domain_match')
    )
    ssl_has_error = bool(ssl_info and ssl_info.get('error'))

    # --- Positive signals (reduce phishing probability) ---
    if features.get('https_token') == 1 and not ssl_has_error:
        score -= 0.05   # HTTPS is only a positive signal when SSL didn't fail
    if ssl_valid_ok:
        score -= 0.10   # Valid, non-expired, domain-matched SSL
    if (
        features.get('suspicious_words', 0) == 0
        and features.get('qty_hyphen_url', 0) <= 1
        and features.get('https_token') == 1
        and not ssl_has_error
    ):
        score -= 0.03   # Clean lexical structure + verified HTTPS only

    # --- Negative signals (increase phishing probability) ---
    if features.get('https_token') == 0:
        score += 0.05   # Unencrypted HTTP (modest nudge; not phishing on its own)
    if ssl_info and ssl_info.get('valid'):
        if ssl_info.get('expired'):
            score += 0.15   # Expired SSL cert
        if not ssl_info.get('domain_match'):
            score += 0.15   # Hostname does not match SSL cert
    if features.get('ip_present') == 1:
        score += 0.20   # IP address instead of domain — strong phishing signal
    if features.get('qty_at_url') == 1:
        score += 0.15   # '@' in URL
    if features.get('suspicious_words', 0) >= 3:
        score += 0.10   # Many suspicious keywords
    if features.get('qty_subdomain', 0) >= 3:
        score += 0.08   # Excessive subdomains

    return round(max(0.0, min(1.0, score)), 4)


def assess_risk(raw_phishing_prob, features_dict, ssl_info, registered_domain, suffix):
    """
    Combines ML probability, heuristic adjustments, trust overrides, URL shortener
    checks, and SSL verification status into an honest risk assessment.
    Separates model_confidence from overall safety certainty (confidence).
    """
    shortener = is_shortened_url(registered_domain)
    phishing_prob = heuristic_adjust(raw_phishing_prob, features_dict, ssl_info)
    model_confidence = get_model_confidence(raw_phishing_prob)
    risk_level = determine_risk(phishing_prob)
    confidence = model_confidence
    prediction = 'phishing' if phishing_prob > 0.5 else 'legitimate'
    assessment_note = None

    # Trust override (caps Dangerous -> Suspicious for academic/gov/known-safe domains)
    risk_level, phishing_prob = apply_trust_override(
        risk_level, phishing_prob, registered_domain, suffix
    )
    prediction = 'phishing' if phishing_prob > 0.5 else 'legitimate'

    # Shortened URL: destination is hidden, never present as confidently Safe
    if shortener:
        if risk_level == 'Safe':
            risk_level = 'Inconclusive'
            prediction = 'inconclusive'
        if confidence == 'high' and risk_level != 'Dangerous':
            confidence = 'low'
        assessment_note = (
            'This URL uses a link-shortening service. Its final destination is hidden '
            'and was not inspected, so it cannot be verified as Safe.'
        )

    # SSL verification issues must not be silently ignored or labeled confidently Safe
    ssl_error = bool(ssl_info and ssl_info.get('error'))
    ssl_expired = bool(ssl_info and ssl_info.get('valid') and ssl_info.get('expired'))
    ssl_mismatch = bool(ssl_info and ssl_info.get('valid') and not ssl_info.get('domain_match'))

    if ssl_expired or ssl_mismatch:
        if risk_level == 'Safe':
            risk_level = 'Suspicious'
        if confidence == 'high' and risk_level != 'Dangerous':
            confidence = 'low'
        reason = 'SSL certificate is expired' if ssl_expired else 'SSL certificate domain mismatch'
        assessment_note = assessment_note or f'{reason}; treat this URL with caution.'
    elif ssl_error:
        if risk_level == 'Safe':
            risk_level = 'Inconclusive'
            prediction = 'inconclusive'
        if risk_level != 'Dangerous':
            confidence = 'low'
        assessment_note = assessment_note or (
            'SSL certificate could not be verified (site may be unreachable or misconfigured). '
            'This URL cannot be confirmed as Safe.'
        )
    elif features_dict.get('https_token') == 0 and risk_level == 'Safe' and confidence == 'high':
        confidence = 'medium'
        assessment_note = assessment_note or (
            'Connection uses unencrypted HTTP. No phishing patterns were found, '
            'but safety certainty is reduced.'
        )

    return {
        'prediction': prediction,
        'risk_level': risk_level,
        'risk_score': round(phishing_prob, 4),
        'model_score': round(float(raw_phishing_prob), 4),
        'confidence': confidence,
        'model_confidence': model_confidence,
        'is_shortener': shortener,
        'assessment_note': assessment_note,
    }


def apply_trust_override(risk_level, adjusted_prob, registered_domain, suffix):
    """
    Override risk level for clearly legitimate domains.
    Caps 'Dangerous' → 'Suspicious' for trusted TLDs and known-safe domains.
    """
    # Check known safe domains
    if registered_domain in KNOWN_SAFE_DOMAINS:
        if risk_level == 'Dangerous':
            return 'Suspicious', min(adjusted_prob, 0.75)

    # Check trusted TLDs
    for tld in TRUSTED_TLDS:
        if suffix.endswith(tld.lstrip('.')) or f'.{suffix}'.endswith(tld):
            if risk_level == 'Dangerous':
                return 'Suspicious', min(adjusted_prob, 0.78)

    return risk_level, adjusted_prob

def compute_shap(feature_df):
    """Compute SHAP values using KernelExplainer. Returns dict or None."""
    if shap_explainer is None:
        return None
    try:
        import shap
        predict_fn, background, feature_names = shap_explainer
        explainer = shap.KernelExplainer(predict_fn, background)
        # Silence SHAP verbosity
        import logging
        logging.getLogger('shap').setLevel(logging.WARNING)
        shap_vals = explainer.shap_values(feature_df.values, nsamples=100, silent=True)
        # shap_vals is list [class0, class1]; take class 1 (phishing)
        vals = shap_vals[1][0] if isinstance(shap_vals, list) else shap_vals[0]
        return {name: round(float(v), 5) for name, v in zip(feature_names, vals)}
    except Exception as e:
        print(f"SHAP error: {e}")
        return None

@app.route('/predict', methods=['POST'])
def predict():
    if model is None or metadata is None:
        return jsonify({'error': 'Model not loaded. Run train_model.py first.'}), 503

    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({'error': 'Missing url in request body.'}), 400

    url = normalize_url(data['url'])

    try:
        # 1. Feature extraction + SSL check
        features_dict, ssl_info = extract_features(url)

        # 2. Build DataFrame in training feature order
        feature_names = metadata.get('features', list(features_dict.keys()))
        feature_df = pd.DataFrame([features_dict])
        
        # Ensure all expected features exist (fill missing with 0) and drop extras
        feature_df = feature_df.reindex(columns=feature_names, fill_value=0)

        # 3. Predict
        probabilities = model.predict_proba(feature_df)[0]
        raw_phishing_prob = float(probabilities[1])

        # 4. Combined risk assessment (ML + heuristics + shortener + SSL status)
        _ext = _tldx.extract(url)
        assessment = assess_risk(
            raw_phishing_prob,
            features_dict,
            ssl_info,
            _ext.registered_domain,
            _ext.suffix,
        )

        # 5. Human-readable flags
        feature_flags = explain_features(
            features_dict, ssl_info, is_shortener=assessment['is_shortener']
        )

        # 6. SHAP (best-effort, non-blocking)
        shap_values = compute_shap(feature_df)

        return jsonify({
            'url':              url,
            'prediction':       assessment['prediction'],
            'risk_level':       assessment['risk_level'],
            'risk_score':       assessment['risk_score'],
            'model_score':      assessment['model_score'],
            'confidence':       assessment['confidence'],
            'model_confidence': assessment['model_confidence'],
            'is_shortener':     assessment['is_shortener'],
            'assessment_note':  assessment['assessment_note'],
            'features':         features_dict,
            'feature_flags':    feature_flags,
            'ssl_info':         ssl_info,
            'shap_values':      shap_values,
        })

    except Exception as e:
        import traceback
        print(traceback.format_exc())
        return jsonify({'error': 'Prediction failed.', 'details': str(e)}), 500

@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'ok' if model else 'no_model',
        'shap':   shap_explainer is not None,
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
