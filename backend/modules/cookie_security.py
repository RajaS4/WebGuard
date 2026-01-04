import time
from playwright.sync_api import sync_playwright
from datetime import datetime

def analyze_cookie(cookie):
    """Analyze a cookie object and return security assessment"""
    cookie_data = {
        'name': cookie.get('name', ''),
        'value': cookie.get('value', ''),
        'domain': cookie.get('domain', ''),
        'path': cookie.get('path', '/'),
        'expires': cookie.get('expires', -1),
        'secure': cookie.get('secure', False),
        'httponly': cookie.get('httpOnly', False),
        'samesite': cookie.get('sameSite', None),
        'is_session': cookie.get('expires', -1) == -1,
        'issues': [],
        'score': 0
    }
    
    if not cookie_data['secure']:
        cookie_data['issues'].append('Missing Secure flag - Cookie can be sent over HTTP')
    
    if not cookie_data['httponly']:
        cookie_data['issues'].append('Missing HttpOnly flag - Vulnerable to XSS attacks')
    
    if not cookie_data['samesite']:
        cookie_data['issues'].append('Missing SameSite attribute - Vulnerable to CSRF')
    elif cookie_data['samesite'] == 'None' and not cookie_data['secure']:
        cookie_data['issues'].append('SameSite=None requires Secure flag')
    
    if cookie_data['samesite']:
        cookie_data['samesite'] = cookie_data['samesite'].capitalize()
    
    score = 0
    if cookie_data['secure']: score += 3
    if cookie_data['httponly']: score += 3
    if cookie_data['samesite'] in ['Strict', 'Lax']: score += 3
    elif cookie_data['samesite'] == 'None': score += 1
    if cookie_data['domain'].startswith('.'): score += 1
    
    cookie_data['score'] = score
    
    return cookie_data

def run_scan(target_url, ip_address):
    start_time = time.time()
    
    if not target_url.startswith(('http://', 'https://')):
        target_url = f'https://{target_url}'
    
    cookies_found = {}
    issues_summary = {
        'missing_secure': 0,
        'missing_httponly': 0,
        'missing_samesite': 0,
        'session_cookies': 0,
        'persistent_cookies': 0,
        'total_cookies': 0
    }
    
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                ignore_https_errors=True
            )
            page = context.new_page()
            
            try:
                page.goto(target_url, wait_until='networkidle', timeout=15000)
                page.wait_for_timeout(2000)
            except Exception as e:
                page.goto(target_url, wait_until='domcontentloaded', timeout=10000)
                page.wait_for_timeout(2000)
            
            browser_cookies = context.cookies()
            
            for cookie in browser_cookies:
                analyzed = analyze_cookie(cookie)
                cookies_found[analyzed['name']] = analyzed
            
            browser.close()
        
        for cookie_name, cookie_data in cookies_found.items():
            issues_summary['total_cookies'] += 1
            
            if not cookie_data['secure']:
                issues_summary['missing_secure'] += 1
            if not cookie_data['httponly']:
                issues_summary['missing_httponly'] += 1
            if not cookie_data['samesite']:
                issues_summary['missing_samesite'] += 1
            
            if cookie_data['is_session']:
                issues_summary['session_cookies'] += 1
            else:
                issues_summary['persistent_cookies'] += 1
        
        if issues_summary['total_cookies'] > 0:
            total_possible_score = issues_summary['total_cookies'] * 10
            total_score = sum(cookie['score'] for cookie in cookies_found.values())
            score_percentage = int((total_score / total_possible_score) * 100)
        else:
            score_percentage = 100
        
        if score_percentage >= 90:
            grade = 'A+'
        elif score_percentage >= 80:
            grade = 'A'
        elif score_percentage >= 70:
            grade = 'B'
        elif score_percentage >= 60:
            grade = 'C'
        elif score_percentage >= 50:
            grade = 'D'
        else:
            grade = 'F'
        
        duration = f"{time.time() - start_time:.2f}s"
        
        return {
            'target': target_url,
            'cookies': cookies_found,
            'summary': {
                'total_cookies': issues_summary['total_cookies'],
                'session_cookies': issues_summary['session_cookies'],
                'persistent_cookies': issues_summary['persistent_cookies'],
                'missing_secure': issues_summary['missing_secure'],
                'missing_httponly': issues_summary['missing_httponly'],
                'missing_samesite': issues_summary['missing_samesite'],
                'score': score_percentage,
                'grade': grade,
                'duration': duration
            }
        }
        
    except Exception as e:
        raise Exception(f"Failed to fetch cookies: {str(e)}")

