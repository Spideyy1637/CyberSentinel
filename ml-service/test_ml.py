import unittest
import pandas as pd
from feature_extractor import (
    extract_features,
    explain_features,
    is_shortened_url,
    normalize_url,
)
import app as ml_app


class TestFeatureExtractor(unittest.TestCase):

    def test_normalize_url_defaults_bare_to_https(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com")
        self.assertEqual(normalize_url("bit.ly/42uV1Ns"), "https://bit.ly/42uV1Ns")

    def test_normalize_url_preserves_explicit_scheme(self):
        self.assertEqual(normalize_url("http://example.com"), "http://example.com")
        self.assertEqual(normalize_url("https://example.com"), "https://example.com")

    def test_extract_features_safe_url(self):
        features, _ = extract_features("https://www.google.com")
        self.assertEqual(features['https_token'], 1)
        self.assertEqual(features['ip_present'], 0)
        self.assertEqual(features['qty_at_url'], 0)
        self.assertLessEqual(features['qty_dot_url'], 2)

    def test_extract_features_explicit_http_url(self):
        features, _ = extract_features("http://example.com")
        self.assertEqual(features['https_token'], 0)

    def test_extract_features_bare_url_uses_https(self):
        features, _ = extract_features("example.com")
        self.assertEqual(features['https_token'], 1)

    def test_extract_features_phishing_url(self):
        url = "http://login-update-secure.bank.com.suspicious-domain.info/verify@account"
        features, _ = extract_features(url)
        self.assertEqual(features['https_token'], 0)
        self.assertEqual(features['qty_at_url'], 1)
        self.assertGreater(features['qty_hyphen_url'], 2)
        self.assertGreaterEqual(features['suspicious_words'], 3)

    def test_shortener_detection(self):
        for domain in ("bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "rb.gy"):
            self.assertTrue(is_shortened_url(domain), f"Expected shortener: {domain}")
        self.assertFalse(is_shortened_url("google.com"))
        self.assertFalse(is_shortened_url("example.org"))

    def test_explain_features_includes_shortener_and_ssl(self):
        phishing_features, _ = extract_features("http://192.168.1.1/login-update")
        ssl_err = {'valid': False, 'error': 'SSL verification failed: test', 'expired': True, 'domain_match': False}
        explanations = explain_features(phishing_features, ssl_info=ssl_err, is_shortener=True)
        self.assertTrue(any("shortening service" in flag for flag in explanations))
        self.assertTrue(any("IP address" in flag for flag in explanations))
        self.assertTrue(any("suspicious keyword(s)" in flag for flag in explanations))
        self.assertTrue(any("HTTPS" in flag for flag in explanations))
        self.assertTrue(any("SSL issue detected" in flag for flag in explanations))


class TestRiskAssessment(unittest.TestCase):

    def test_model_classes_and_probability_mapping(self):
        self.assertIsNotNone(ml_app.model)
        clf = ml_app.model.named_steps['classifier']
        self.assertEqual(list(clf.classes_), [0, 1])

        feature_names = ml_app.metadata['features']
        safe_row = pd.DataFrame([{
            'url_length': 22, 'qty_dot_url': 2, 'qty_at_url': 0, 'qty_hyphen_url': 0,
            'https_token': 1, 'ip_present': 0, 'qty_subdomain': 0, 'suspicious_words': 0,
        }])[feature_names]
        phish_row = pd.DataFrame([{
            'url_length': 90, 'qty_dot_url': 5, 'qty_at_url': 1, 'qty_hyphen_url': 3,
            'https_token': 0, 'ip_present': 1, 'qty_subdomain': 3, 'suspicious_words': 4,
        }])[feature_names]

        safe_prob = float(ml_app.model.predict_proba(safe_row)[0][1])
        phish_prob = float(ml_app.model.predict_proba(phish_row)[0][1])
        self.assertLess(safe_prob, 0.2)
        self.assertGreater(phish_prob, 0.8)

    def test_normal_https_with_valid_ssl_is_safe(self):
        feats = {'https_token': 1, 'ip_present': 0, 'qty_at_url': 0,
                 'qty_hyphen_url': 0, 'qty_subdomain': 0, 'suspicious_words': 0}
        ssl_ok = {'valid': True, 'expired': False, 'domain_match': True, 'error': None}
        res = ml_app.assess_risk(0.05, feats, ssl_ok, 'google.com', 'com')
        self.assertEqual(res['risk_level'], 'Safe')
        self.assertEqual(res['confidence'], 'high')
        self.assertEqual(res['model_confidence'], 'high')

    def test_shortener_never_confidently_safe(self):
        feats = {'https_token': 1, 'ip_present': 0, 'qty_at_url': 0,
                 'qty_hyphen_url': 0, 'qty_subdomain': 0, 'suspicious_words': 0}
        ssl_ok = {'valid': True, 'expired': False, 'domain_match': True, 'error': None}
        res = ml_app.assess_risk(0.0, feats, ssl_ok, 'bit.ly', 'ly')
        self.assertEqual(res['risk_level'], 'Inconclusive')
        self.assertEqual(res['prediction'], 'inconclusive')
        self.assertEqual(res['confidence'], 'low')
        self.assertEqual(res['model_confidence'], 'high')  # kept separate!
        self.assertTrue(res['is_shortener'])
        self.assertIn('hidden', res['assessment_note'].lower())

    def test_ssl_verification_failure_is_inconclusive(self):
        feats = {'https_token': 1, 'ip_present': 0, 'qty_at_url': 0,
                 'qty_hyphen_url': 0, 'qty_subdomain': 0, 'suspicious_words': 0}
        ssl_err = {'valid': False, 'expired': True, 'domain_match': False,
                   'error': 'SSL verification failed: unable to get local issuer certificate'}
        res = ml_app.assess_risk(0.02, feats, ssl_err, 'example.com', 'com')
        self.assertEqual(res['risk_level'], 'Inconclusive')
        self.assertEqual(res['prediction'], 'inconclusive')
        self.assertEqual(res['confidence'], 'low')
        self.assertEqual(res['model_confidence'], 'high')
        self.assertIsNotNone(res['assessment_note'])

    def test_expired_ssl_raises_to_suspicious(self):
        feats = {'https_token': 1, 'ip_present': 0, 'qty_at_url': 0,
                 'qty_hyphen_url': 0, 'qty_subdomain': 0, 'suspicious_words': 0}
        ssl_expired = {'valid': True, 'expired': True, 'domain_match': True, 'error': None}
        res = ml_app.assess_risk(0.05, feats, ssl_expired, 'example.com', 'com')
        self.assertEqual(res['risk_level'], 'Suspicious')
        self.assertEqual(res['confidence'], 'low')

    def test_explicit_http_not_automatically_phishing(self):
        feats = {'https_token': 0, 'ip_present': 0, 'qty_at_url': 0,
                 'qty_hyphen_url': 0, 'qty_subdomain': 0, 'suspicious_words': 0}
        res = ml_app.assess_risk(0.05, feats, None, 'example.com', 'com')
        self.assertEqual(res['risk_level'], 'Safe')
        self.assertEqual(res['prediction'], 'legitimate')
        self.assertEqual(res['confidence'], 'medium')  # capped below high on HTTP

    def test_unreachable_host_not_labeled_safe(self):
        feats = {'https_token': 1, 'ip_present': 0, 'qty_at_url': 0,
                 'qty_hyphen_url': 0, 'qty_subdomain': 0, 'suspicious_words': 0}
        ssl_unreachable = {'valid': False, 'expired': True, 'domain_match': False,
                           'error': 'Connection timed out'}
        res = ml_app.assess_risk(0.0, feats, ssl_unreachable, 'unreachable.example', 'example')
        self.assertEqual(res['risk_level'], 'Inconclusive')
        self.assertEqual(res['confidence'], 'low')


if __name__ == '__main__':
    unittest.main()
