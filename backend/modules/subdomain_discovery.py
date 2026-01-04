import requests
import time
from datetime import datetime
from urllib.parse import urlparse

CRT_SH_API = "https://crt.sh/?q={}&output=json"

def parse_subdomains_from_cert(name_value):
    """Extract all subdomains/domains from a certificate name_value field"""
    domains = set()
    for line in name_value.split('\n'):
        domain = line.strip()
        if domain and not domain.startswith('*'):
            domains.add(domain.lower())
        elif domain.startswith('*.'):
            domains.add(domain[2:].lower())
    return domains

def is_cert_valid(not_before, not_after):
    """Check if certificate is currently valid"""
    try:
        now = datetime.utcnow()
        before = datetime.strptime(not_before, "%Y-%m-%dT%H:%M:%S")
        after = datetime.strptime(not_after, "%Y-%m-%dT%H:%M:%S")
        return before <= now <= after
    except:
        return False

def fetch_certificates(domain):
    """Fetch all certificates from crt.sh for a domain"""
    try:
        response = requests.get(CRT_SH_API.format(domain), timeout=15)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        print(f"Error fetching certificates: {e}")
    return []

async def run_scan(target_url, ip_address):
    start_time = time.time()
    
    parsed = urlparse(target_url)
    domain = parsed.netloc or parsed.path
    
    if domain.startswith('www.'):
        domain = domain[4:]
    
    certificates = fetch_certificates(domain)
    
    subdomains_data = {}
    all_subdomains = set()
    
    for cert in certificates:
        name_value = cert.get('name_value', '')
        common_name = cert.get('common_name', '')
        not_before = cert.get('not_before', '')
        not_after = cert.get('not_after', '')
        issuer = cert.get('issuer_name', '')
        
        domains_in_cert = parse_subdomains_from_cert(name_value)
        if common_name:
            cn_clean = common_name.strip().lower()
            if not cn_clean.startswith('*'):
                domains_in_cert.add(cn_clean)
        
        is_valid = is_cert_valid(not_before, not_after)
        
        for sub in domains_in_cert:
            all_subdomains.add(sub)
            
            if sub not in subdomains_data:
                subdomains_data[sub] = {
                    'subdomain': sub,
                    'certificates': [],
                    'valid_cert_count': 0,
                    'expired_cert_count': 0,
                    'first_seen': not_before,
                    'last_seen': not_before
                }
            
            cert_info = {
                'issuer': issuer,
                'not_before': not_before,
                'not_after': not_after,
                'is_valid': is_valid,
                'serial': cert.get('serial_number', ''),
                'id': cert.get('id', '')
            }
            
            if not any(c['serial'] == cert_info['serial'] for c in subdomains_data[sub]['certificates']):
                subdomains_data[sub]['certificates'].append(cert_info)
                
                if is_valid:
                    subdomains_data[sub]['valid_cert_count'] += 1
                else:
                    subdomains_data[sub]['expired_cert_count'] += 1
                
                if not_before < subdomains_data[sub]['first_seen']:
                    subdomains_data[sub]['first_seen'] = not_before
                if not_before > subdomains_data[sub]['last_seen']:
                    subdomains_data[sub]['last_seen'] = not_before
    
    for sub_data in subdomains_data.values():
        sub_data['certificates'].sort(key=lambda x: x['not_before'], reverse=True)
        sub_data['certificates'] = sub_data['certificates'][:5]
    
    subdomains_list = sorted(
        subdomains_data.values(), 
        key=lambda x: (x['valid_cert_count'] == 0, x['subdomain'])
    )
    
    main_domain = domain
    direct_subdomains = []
    deep_subdomains = []
    
    for sub_data in subdomains_list:
        sub = sub_data['subdomain']
        if sub == main_domain:
            continue
        
        if sub.endswith('.' + main_domain):
            parts = sub.replace('.' + main_domain, '').split('.')
            if len(parts) == 1:
                direct_subdomains.append(sub_data)
            else:
                deep_subdomains.append(sub_data)
    
    duration = f"{time.time() - start_time:.2f}s"
    
    return {
        'domain': domain,
        'total_subdomains': len(all_subdomains) - 1,
        'total_certificates': len(certificates),
        'direct_subdomains': direct_subdomains,
        'deep_subdomains': deep_subdomains,
        'summary': {
            'total_found': len(all_subdomains) - 1,
            'direct': len(direct_subdomains),
            'deep': len(deep_subdomains),
            'total_certs': len(certificates),
            'duration': duration
        }
    }

