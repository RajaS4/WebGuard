import requests
import time
from urllib.parse import urlparse

def check_hsts(headers):
    """Check Strict-Transport-Security header"""
    hsts = headers.get('strict-transport-security', '')
    
    if hsts:
        max_age = 0
        includeSubDomains = 'includesubdomains' in hsts.lower()
        preload = 'preload' in hsts.lower()
        
        for part in hsts.split(';'):
            if 'max-age' in part.lower():
                try:
                    max_age = int(part.split('=')[1].strip())
                except:
                    pass
        
        if max_age >= 31536000 and includeSubDomains:
            return {
                'status': 'success',
                'icon': '✅',
                'header': 'Strict-Transport-Security (HSTS)',
                'value': hsts,
                'message': f'HSTS correct geconfigureerd (max-age: {max_age}s)',
                'advice': 'Perfect! HSTS forceert HTTPS voor minimaal 1 jaar.',
                'score': 10
            }
        elif max_age > 0:
            return {
                'status': 'warning',
                'icon': '⚠️',
                'header': 'Strict-Transport-Security (HSTS)',
                'value': hsts,
                'message': f'HSTS aanwezig maar suboptimaal (max-age: {max_age}s)',
                'advice': 'Verhoog max-age naar minimaal 31536000 (1 jaar) en voeg "includeSubDomains" toe.',
                'score': 5
            }
    
    return {
        'status': 'error',
        'icon': '❌',
        'header': 'Strict-Transport-Security (HSTS)',
        'value': None,
        'message': 'HSTS header ontbreekt',
        'advice': 'Voeg "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload" toe om HTTPS af te dwingen.',
        'score': 0
    }

def check_csp(headers):
    """Check Content-Security-Policy header"""
    csp = headers.get('content-security-policy', '')
    
    if csp:
        has_unsafe = 'unsafe-inline' in csp or 'unsafe-eval' in csp
        has_default_src = 'default-src' in csp
        
        if has_default_src and not has_unsafe:
            return {
                'status': 'success',
                'icon': '✅',
                'header': 'Content-Security-Policy (CSP)',
                'value': csp[:100] + '...' if len(csp) > 100 else csp,
                'message': 'CSP correct geconfigureerd',
                'advice': 'Goede CSP policy die XSS aanvallen voorkomt.',
                'score': 10
            }
        else:
            return {
                'status': 'warning',
                'icon': '⚠️',
                'header': 'Content-Security-Policy (CSP)',
                'value': csp[:100] + '...' if len(csp) > 100 else csp,
                'message': 'CSP aanwezig maar met onveilige directives' if has_unsafe else 'CSP mist default-src',
                'advice': 'Verwijder "unsafe-inline" en "unsafe-eval" voor betere beveiliging tegen XSS.',
                'score': 5
            }
    
    return {
        'status': 'error',
        'icon': '❌',
        'header': 'Content-Security-Policy (CSP)',
        'value': None,
        'message': 'CSP header ontbreekt',
        'advice': 'Implementeer een Content-Security-Policy om XSS en data injection aanvallen te voorkomen.',
        'score': 0
    }

def check_x_content_type_options(headers):
    """Check X-Content-Type-Options header"""
    xcto = headers.get('x-content-type-options', '')
    
    if xcto.lower() == 'nosniff':
        return {
            'status': 'success',
            'icon': '✅',
            'header': 'X-Content-Type-Options',
            'value': xcto,
            'message': 'MIME-type sniffing geblokkeerd',
            'advice': 'Perfect! Voorkomt MIME-type confusion attacks.',
            'score': 10
        }
    
    return {
        'status': 'error',
        'icon': '❌',
        'header': 'X-Content-Type-Options',
        'value': None,
        'message': 'X-Content-Type-Options header ontbreekt',
        'advice': 'Voeg "X-Content-Type-Options: nosniff" toe om MIME-type sniffing te voorkomen.',
        'score': 0
    }

def check_x_frame_options(headers):
    """Check X-Frame-Options header"""
    xfo = headers.get('x-frame-options', '')
    
    if xfo.lower() in ['deny', 'sameorigin']:
        return {
            'status': 'success',
            'icon': '✅',
            'header': 'X-Frame-Options',
            'value': xfo,
            'message': f'Clickjacking bescherming actief ({xfo})',
            'advice': 'Perfect! Voorkomt dat je site in een iframe wordt geladen.',
            'score': 10
        }
    elif xfo:
        return {
            'status': 'warning',
            'icon': '⚠️',
            'header': 'X-Frame-Options',
            'value': xfo,
            'message': 'X-Frame-Options aanwezig maar niet optimaal',
            'advice': 'Gebruik "DENY" of "SAMEORIGIN" voor betere clickjacking bescherming.',
            'score': 5
        }
    
    return {
        'status': 'error',
        'icon': '❌',
        'header': 'X-Frame-Options',
        'value': None,
        'message': 'X-Frame-Options header ontbreekt',
        'advice': 'Voeg "X-Frame-Options: DENY" of "SAMEORIGIN" toe om clickjacking te voorkomen.',
        'score': 0
    }

def check_x_xss_protection(headers):
    """Check X-XSS-Protection header"""
    xss = headers.get('x-xss-protection', '')
    
    if xss == '0':
        return {
            'status': 'info',
            'icon': 'ℹ️',
            'header': 'X-XSS-Protection',
            'value': xss,
            'message': 'XSS filter uitgeschakeld (moderne browsers negeren dit)',
            'advice': 'Header is deprecated. Focus op een goede Content-Security-Policy.',
            'score': 8
        }
    elif '1' in xss:
        return {
            'status': 'success',
            'icon': '✅',
            'header': 'X-XSS-Protection',
            'value': xss,
            'message': 'XSS filter ingeschakeld',
            'advice': 'Header is deprecated maar nog steeds nuttig voor oudere browsers.',
            'score': 8
        }
    
    return {
        'status': 'warning',
        'icon': '⚠️',
        'header': 'X-XSS-Protection',
        'value': None,
        'message': 'X-XSS-Protection header ontbreekt',
        'advice': 'Header is deprecated. Focus op een sterke Content-Security-Policy in plaats daarvan.',
        'score': 7
    }

def check_referrer_policy(headers):
    """Check Referrer-Policy header"""
    referrer = headers.get('referrer-policy', '')
    
    secure_policies = ['no-referrer', 'strict-origin', 'strict-origin-when-cross-origin', 'same-origin']
    
    if referrer.lower() in secure_policies:
        return {
            'status': 'success',
            'icon': '✅',
            'header': 'Referrer-Policy',
            'value': referrer,
            'message': f'Veilige referrer policy ({referrer})',
            'advice': 'Perfect! Beperkt de hoeveelheid referrer informatie die wordt gedeeld.',
            'score': 10
        }
    elif referrer:
        return {
            'status': 'warning',
            'icon': '⚠️',
            'header': 'Referrer-Policy',
            'value': referrer,
            'message': 'Referrer policy kan strikter',
            'advice': 'Overweeg "strict-origin-when-cross-origin" of "no-referrer" voor betere privacy.',
            'score': 5
        }
    
    return {
        'status': 'error',
        'icon': '❌',
        'header': 'Referrer-Policy',
        'value': None,
        'message': 'Referrer-Policy header ontbreekt',
        'advice': 'Voeg "Referrer-Policy: strict-origin-when-cross-origin" toe voor betere privacy.',
        'score': 0
    }

def check_permissions_policy(headers):
    """Check Permissions-Policy header"""
    perms = headers.get('permissions-policy', headers.get('feature-policy', ''))
    
    if perms:
        return {
            'status': 'success',
            'icon': '✅',
            'header': 'Permissions-Policy',
            'value': perms[:100] + '...' if len(perms) > 100 else perms,
            'message': 'Browser features worden gecontroleerd',
            'advice': 'Perfect! Beperkt toegang tot gevoelige browser APIs.',
            'score': 10
        }
    
    return {
        'status': 'warning',
        'icon': '⚠️',
        'header': 'Permissions-Policy',
        'value': None,
        'message': 'Permissions-Policy header ontbreekt',
        'advice': 'Voeg Permissions-Policy toe om toegang tot camera, microfoon, geolocation etc. te beperken.',
        'score': 5
    }

def check_server_header(headers):
    """Check Server header (information disclosure)"""
    server = headers.get('server', '')
    
    if not server:
        return {
            'status': 'success',
            'icon': '✅',
            'header': 'Server Header',
            'value': None,
            'message': 'Server header verborgen',
            'advice': 'Perfect! Geen server informatie gelekt.',
            'score': 10
        }
    
    has_version = any(char.isdigit() for char in server)
    
    if has_version:
        return {
            'status': 'warning',
            'icon': '⚠️',
            'header': 'Server Header',
            'value': server,
            'message': 'Server header lekt versie informatie',
            'advice': 'Verberg of verwijder de Server header om information disclosure te voorkomen.',
            'score': 5
        }
    
    return {
        'status': 'info',
        'icon': 'ℹ️',
        'header': 'Server Header',
        'value': server,
        'message': 'Server header aanwezig',
        'advice': 'Overweeg de Server header te verbergen voor betere security through obscurity.',
        'score': 7
    }

async def run_scan(target_url, ip_address):
    start_time = time.time()
    
    if not target_url.startswith(('http://', 'https://')):
        target_url = f'https://{target_url}'
    
    try:
        response = requests.get(target_url, timeout=10, verify=False, allow_redirects=True)
        headers = {k.lower(): v for k, v in response.headers.items()}
        
        checks = {
            'hsts': check_hsts(headers),
            'csp': check_csp(headers),
            'x_content_type': check_x_content_type_options(headers),
            'x_frame_options': check_x_frame_options(headers),
            'x_xss_protection': check_x_xss_protection(headers),
            'referrer_policy': check_referrer_policy(headers),
            'permissions_policy': check_permissions_policy(headers),
            'server_header': check_server_header(headers)
        }
        
        total_score = sum(check['score'] for check in checks.values())
        max_score = len(checks) * 10
        percentage = int((total_score / max_score) * 100)
        
        success_count = sum(1 for c in checks.values() if c['status'] == 'success')
        warning_count = sum(1 for c in checks.values() if c['status'] == 'warning')
        error_count = sum(1 for c in checks.values() if c['status'] == 'error')
        
        if percentage >= 90:
            grade = 'A+'
            grade_color = 'green'
        elif percentage >= 80:
            grade = 'A'
            grade_color = 'green'
        elif percentage >= 70:
            grade = 'B'
            grade_color = 'blue'
        elif percentage >= 60:
            grade = 'C'
            grade_color = 'yellow'
        elif percentage >= 50:
            grade = 'D'
            grade_color = 'orange'
        else:
            grade = 'F'
            grade_color = 'red'
        
        duration = f"{time.time() - start_time:.2f}s"
        
        return {
            'target': target_url,
            'status_code': response.status_code,
            'checks': checks,
            'summary': {
                'score': percentage,
                'grade': grade,
                'grade_color': grade_color,
                'total_checks': len(checks),
                'passed': success_count,
                'warnings': warning_count,
                'failed': error_count,
                'duration': duration
            }
        }
        
    except requests.exceptions.RequestException as e:
        raise Exception(f"Failed to fetch headers: {str(e)}")

