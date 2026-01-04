import requests
import time
import whois as python_whois
from datetime import datetime
from urllib.parse import urlparse

DNS_API = "https://dns.google/resolve"

COMMON_DKIM_SELECTORS = [
    'default', 'google', 'k1', 's1', 's2', 'selector1', 'selector2',
    'mail', 'dkim', 'mandrill', 'smtp', 'email', 'protonmail'
]

def query_dns(domain, record_type):
    try:
        response = requests.get(DNS_API, params={'name': domain, 'type': record_type}, timeout=5)
        response.raise_for_status()
        return response.json()
    except:
        return None

def check_a_records(domain):
    result = query_dns(domain, 'A')
    if result and result.get('Answer'):
        ips = [r['data'] for r in result['Answer'] if r.get('type') == 1]
        return {
            'status': 'success',
            'icon': '✅',
            'title': 'Domein Bestaat (A Record)',
            'message': f"Gevonden IP-adressen: {', '.join(ips)}",
            'advice': 'Het domein verwijst correct naar een of meer servers.',
            'data': ips
        }
    return {
        'status': 'error',
        'icon': '❌',
        'title': 'A Record',
        'message': 'Geen A-records gevonden.',
        'advice': 'Het domein heeft geen IPv4-adres. Controleer je DNS-configuratie.'
    }

def check_aaaa_records(domain):
    result = query_dns(domain, 'AAAA')
    if result and result.get('Answer'):
        ips = [r['data'] for r in result['Answer'] if r.get('type') == 28]
        return {
            'status': 'success',
            'icon': '✅',
            'title': 'Domein Bestaat (AAAA Record)',
            'message': f"Gevonden IPv6-adressen: {', '.join(ips)}",
            'advice': 'Het domein heeft IPv6-ondersteuning.',
            'data': ips
        }
    return {
        'status': 'info',
        'icon': 'ℹ️',
        'title': 'Domein Bestaat (AAAA Record)',
        'message': 'Geen AAAA-records gevonden.',
        'advice': 'Het domein heeft geen IPv6-adres. Overweeg IPv6-ondersteuning voor de toekomst.'
    }

def check_mx_records(domain):
    result = query_dns(domain, 'MX')
    if result and result.get('Answer'):
        mx_records = []
        for r in result['Answer']:
            if r.get('type') == 15:
                parts = r['data'].split()
                if len(parts) >= 2:
                    mx_records.append({'priority': parts[0], 'server': parts[1]})
        if mx_records:
            servers = ', '.join([f"{mx['server']} (priority {mx['priority']})" for mx in mx_records])
            return {
                'status': 'success',
                'icon': '✅',
                'title': 'MX Records',
                'message': f"Gevonden mail servers: {servers}",
                'advice': 'E-mail is correct geconfigureerd.',
                'data': mx_records
            }
    return {
        'status': 'error',
        'icon': '❌',
        'title': 'MX Record',
        'message': 'Geen MX-records gevonden.',
        'advice': 'Configureer MX-records als je e-mail wilt ontvangen op dit domein.'
    }

def check_spf_record(domain):
    result = query_dns(domain, 'TXT')
    if result and result.get('Answer'):
        for r in result['Answer']:
            if r.get('type') == 16:
                txt_data = r['data'].strip('"')
                if txt_data.startswith('v=spf1'):
                    return {
                        'status': 'success',
                        'icon': '✅',
                        'title': 'SPF Record',
                        'message': f"SPF-record gevonden: {txt_data}",
                        'advice': 'SPF is correct geconfigureerd om e-mailspoofing te voorkomen.',
                        'data': txt_data
                    }
    return {
        'status': 'error',
        'icon': '❌',
        'title': 'SPF Record',
        'message': 'Geen SPF-record gevonden.',
        'advice': 'Maak een SPF-record aan om e-mailspoofing te voorkomen.'
    }

def check_dmarc_record(domain):
    dmarc_domain = f"_dmarc.{domain}"
    result = query_dns(dmarc_domain, 'TXT')
    if result and result.get('Answer'):
        for r in result['Answer']:
            if r.get('type') == 16:
                txt_data = r['data'].strip('"')
                if txt_data.startswith('v=DMARC1'):
                    return {
                        'status': 'success',
                        'icon': '✅',
                        'title': 'DMARC Record',
                        'message': f"DMARC-record gevonden: {txt_data}",
                        'advice': 'DMARC is correct geconfigureerd om phishing en spoofing tegen te gaan.',
                        'data': txt_data
                    }
    return {
        'status': 'error',
        'icon': '❌',
        'title': 'DMARC Record',
        'message': f"Geen DMARC record gevonden op {dmarc_domain}",
        'advice': 'Publiceer een DMARC-record om je domein te beschermen tegen phishing en spoofing.'
    }

def check_dkim_records(domain):
    found_selectors = []
    for selector in COMMON_DKIM_SELECTORS:
        dkim_domain = f"{selector}._domainkey.{domain}"
        result = query_dns(dkim_domain, 'TXT')
        if result and result.get('Answer'):
            for r in result['Answer']:
                if r.get('type') == 16:
                    txt_data = r['data'].strip('"')
                    if 'v=DKIM1' in txt_data or 'k=rsa' in txt_data:
                        found_selectors.append({'selector': selector, 'record': txt_data})
    
    if found_selectors:
        selectors = ', '.join([s['selector'] for s in found_selectors])
        return {
            'status': 'success',
            'icon': '✅',
            'title': 'DKIM Records',
            'message': f"DKIM gevonden voor selectors: {selectors}",
            'advice': 'DKIM is correct geconfigureerd.',
            'data': found_selectors
        }
    return {
        'status': 'error',
        'icon': '❌',
        'title': 'DKIM Record',
        'message': 'Geen DKIM-records gevonden met bekende selectors.',
        'advice': 'Configureer DKIM bij je e-mailprovider.'
    }

def check_dnssec(domain):
    result = query_dns(domain, 'DNSKEY')
    if result and result.get('Answer'):
        keys = [r['data'] for r in result['Answer'] if r.get('type') == 48]
        if keys:
            return {
                'status': 'success',
                'icon': '✅',
                'title': 'DNSSEC',
                'message': f"DNSSEC is actief ({len(keys)} DNSKEY records gevonden).",
                'advice': 'DNSSEC beschermt tegen DNS-spoofing.',
                'data': keys
            }
    return {
        'status': 'warning',
        'icon': '⚠️',
        'title': 'DNSSEC',
        'message': 'Geen DNSKEY records gevonden.',
        'advice': 'Activeer DNSSEC bij je registrar om DNS-spoofing tegen te gaan.'
    }

def check_soa_record(domain):
    result = query_dns(domain, 'SOA')
    if result and result.get('Answer'):
        for r in result['Answer']:
            if r.get('type') == 6:
                return {
                    'status': 'success',
                    'icon': '✅',
                    'title': 'SOA Record',
                    'message': f"SOA-record gevonden: {r['data']}",
                    'advice': 'Start of Authority record is correct geconfigureerd.',
                    'data': r['data']
                }
    return {
        'status': 'error',
        'icon': '❌',
        'title': 'SOA Record',
        'message': 'Geen SOA-record gevonden.',
        'advice': 'Elk domein moet een SOA (Start of Authority) record hebben.'
    }

def check_nameservers(domain):
    result = query_dns(domain, 'NS')
    if result and result.get('Answer'):
        nameservers = [r['data'].rstrip('.') for r in result['Answer'] if r.get('type') == 2]
        if len(nameservers) >= 2:
            return {
                'status': 'success',
                'icon': '✅',
                'title': 'Nameservers',
                'message': f"Gevonden nameservers ({len(nameservers)}): {', '.join(nameservers)}",
                'advice': 'Je domein heeft voldoende redundantie met meerdere nameservers.',
                'data': nameservers
            }
        elif len(nameservers) == 1:
            return {
                'status': 'warning',
                'icon': '⚠️',
                'title': 'Nameservers Redundantie',
                'message': f"Aantal nameservers: {len(nameservers)} ({nameservers[0]})",
                'advice': 'Voeg minstens een tweede nameserver toe voor redundantie.',
                'data': nameservers
            }
    return {
        'status': 'error',
        'icon': '❌',
        'title': 'Nameservers Redundantie',
        'message': 'Aantal nameservers: 0',
        'advice': 'Voeg minstens een tweede nameserver toe voor redundantie.'
    }

def check_txt_records(domain):
    result = query_dns(domain, 'TXT')
    findings = []
    if result and result.get('Answer'):
        for r in result['Answer']:
            if r.get('type') == 16:
                txt_data = r['data'].strip('"')
                if txt_data.startswith('v=spf1') or txt_data.startswith('v=DMARC1') or 'v=DKIM1' in txt_data:
                    continue
                
                finding = {'record': txt_data, 'type': 'info', 'note': ''}
                
                if any(keyword in txt_data.lower() for keyword in ['ip=', 'password', 'key=', 'secret', 'token']):
                    finding['type'] = 'warning'
                    finding['note'] = '⚠️ Mogelijk gevoelige informatie gedetecteerd'
                
                findings.append(finding)
    
    if findings:
        sensitive_count = sum(1 for f in findings if f['type'] == 'warning')
        if sensitive_count > 0:
            return {
                'status': 'warning',
                'icon': '⚠️',
                'title': 'TXT Records',
                'message': f"Gevonden {len(findings)} TXT records ({sensitive_count} mogelijk gevoelig)",
                'advice': 'Controleer of er geen gevoelige informatie in TXT records staat.',
                'data': findings
            }
        return {
            'status': 'info',
            'icon': 'ℹ️',
            'title': 'TXT Records',
            'message': f"Gevonden {len(findings)} TXT records",
            'advice': 'TXT records lijken veilig.',
            'data': findings
        }
    return {
        'status': 'info',
        'icon': 'ℹ️',
        'title': 'TXT Records',
        'message': 'Geen overige TXT records gevonden.',
        'advice': ''
    }

def get_whois_info(domain):
    """Fetch WHOIS information using python-whois library"""
    import sys
    
    whois_info = {
        'registrar': None,
        'created': None,
        'expires': None,
        'updated': None,
        'status': [],
        'nameservers': []
    }
    
    try:
        print(f"[WHOIS] Fetching WHOIS for {domain}", file=sys.stderr)
        w = python_whois.whois(domain)
        print(f"[WHOIS] WHOIS lookup successful", file=sys.stderr)
        
        if hasattr(w, 'registrar') and w.registrar:
            whois_info['registrar'] = w.registrar if isinstance(w.registrar, str) else w.registrar[0] if isinstance(w.registrar, list) and w.registrar else None
            print(f"[WHOIS] Registrar: {whois_info['registrar']}", file=sys.stderr)
        
        if hasattr(w, 'creation_date') and w.creation_date:
            created = w.creation_date if isinstance(w.creation_date, datetime) else w.creation_date[0] if isinstance(w.creation_date, list) and w.creation_date else None
            if created:
                whois_info['created'] = created.isoformat()
                print(f"[WHOIS] Created: {whois_info['created']}", file=sys.stderr)
        
        if hasattr(w, 'expiration_date') and w.expiration_date:
            expires = w.expiration_date if isinstance(w.expiration_date, datetime) else w.expiration_date[0] if isinstance(w.expiration_date, list) and w.expiration_date else None
            if expires:
                whois_info['expires'] = expires.isoformat()
                print(f"[WHOIS] Expires: {whois_info['expires']}", file=sys.stderr)
        
        if hasattr(w, 'updated_date') and w.updated_date:
            updated = w.updated_date if isinstance(w.updated_date, datetime) else w.updated_date[0] if isinstance(w.updated_date, list) and w.updated_date else None
            if updated:
                whois_info['updated'] = updated.isoformat()
                print(f"[WHOIS] Updated: {whois_info['updated']}", file=sys.stderr)
        
        if hasattr(w, 'status') and w.status:
            whois_info['status'] = w.status if isinstance(w.status, list) else [w.status] if w.status else []
            print(f"[WHOIS] Status: {whois_info['status']}", file=sys.stderr)
        
        if hasattr(w, 'name_servers') and w.name_servers:
            whois_info['nameservers'] = [ns.lower() for ns in w.name_servers] if isinstance(w.name_servers, list) else [w.name_servers.lower()]
            print(f"[WHOIS] Nameservers: {whois_info['nameservers']}", file=sys.stderr)
        
        has_data = (whois_info['registrar'] or whois_info['created'] or 
                    whois_info['expires'] or whois_info['updated'] or 
                    len(whois_info['nameservers']) > 0 or len(whois_info['status']) > 0)
        
        if has_data:
            print(f"[WHOIS] Returning WHOIS data", file=sys.stderr)
            return whois_info
        
    except Exception as e:
        print(f"[WHOIS] WHOIS lookup failed for {domain}: {e}", file=sys.stderr)
    
    print(f"[WHOIS] No WHOIS data found for {domain}", file=sys.stderr)
    return None

async def run_scan(target_url, ip_address):
    start_time = time.time()
    
    parsed = urlparse(target_url)
    domain = parsed.netloc or parsed.path
    
    dns_checks = {
        'a_record': check_a_records(domain),
        'aaaa_record': check_aaaa_records(domain),
        'mx_records': check_mx_records(domain),
        'spf_record': check_spf_record(domain),
        'dmarc_record': check_dmarc_record(domain),
        'dkim_records': check_dkim_records(domain),
        'dnssec': check_dnssec(domain),
        'soa_record': check_soa_record(domain),
        'nameservers': check_nameservers(domain),
        'txt_records': check_txt_records(domain)
    }
    
    whois_info = get_whois_info(domain)
    
    duration = f"{time.time() - start_time:.2f}s"
    
    success_count = sum(1 for check in dns_checks.values() if check['status'] == 'success')
    warning_count = sum(1 for check in dns_checks.values() if check['status'] == 'warning')
    error_count = sum(1 for check in dns_checks.values() if check['status'] == 'error')
    
    return {
        'domain': domain,
        'dns_checks': dns_checks,
        'whois': whois_info,
        'summary': {
            'total_checks': len(dns_checks),
            'success': success_count,
            'warnings': warning_count,
            'errors': error_count,
            'duration': duration
        }
    }

