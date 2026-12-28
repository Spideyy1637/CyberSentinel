import ssl
import socket
from datetime import datetime

def check_ssl(hostname, port=443, timeout=5):
    """
    Checks SSL certificate details for a given hostname.
    Returns a dict with:
      - valid: bool — was a cert retrieved without error?
      - issuer: str
      - subject: str
      - not_before: str
      - not_after: str
      - days_remaining: int (negative if expired)
      - expired: bool
      - domain_match: bool
      - error: str | None
    """
    result = {
        'valid': False,
        'issuer': None,
        'subject': None,
        'not_before': None,
        'not_after': None,
        'days_remaining': None,
        'expired': True,
        'domain_match': False,
        'error': None,
    }

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        # Issuer
        issuer_dict = dict(x[0] for x in cert.get('issuer', []))
        result['issuer'] = issuer_dict.get('organizationName', 'Unknown')

        # Subject
        subject_dict = dict(x[0] for x in cert.get('subject', []))
        result['subject'] = subject_dict.get('commonName', hostname)

        # Dates
        date_fmt = '%b %d %H:%M:%S %Y %Z'
        not_after_str = cert.get('notAfter', '')
        not_before_str = cert.get('notBefore', '')

        result['not_before'] = not_before_str
        result['not_after'] = not_after_str

        if not_after_str:
            expiry_date = datetime.strptime(not_after_str, date_fmt)
            now = datetime.utcnow()
            days = (expiry_date - now).days
            result['days_remaining'] = days
            result['expired'] = days < 0

        # Domain match: verify SAN or CN covers the hostname
        san_list = [v for _, v in cert.get('subjectAltName', [])]
        if san_list:
            result['domain_match'] = any(
                hostname == s or (s.startswith('*.') and hostname.endswith(s[2:]))
                for s in san_list
            )
        else:
            cn = subject_dict.get('commonName', '')
            result['domain_match'] = (hostname == cn) or (cn.startswith('*.') and hostname.endswith(cn[2:]))

        result['valid'] = True

    except ssl.SSLCertVerificationError as e:
        result['error'] = f'SSL verification failed: {str(e)}'
    except ssl.SSLError as e:
        result['error'] = f'SSL error: {str(e)}'
    except socket.timeout:
        result['error'] = 'Connection timed out'
    except ConnectionRefusedError:
        result['error'] = 'Connection refused on port 443'
    except Exception as e:
        result['error'] = f'Could not retrieve SSL cert: {str(e)}'

    return result
