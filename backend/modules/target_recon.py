import socket
import requests
import time
from urllib.parse import urlparse
from config.settings import REQUEST_TIMEOUT, IPAPI_URL

def fetch_target_info(target_url):
    parsed_url = urlparse(target_url)
    hostname = parsed_url.netloc or parsed_url.path.split('/')[0]
    
    if not hostname:
        raise ValueError('Invalid URL format')
    
    result = {
        'url': target_url,
        'hostname': hostname,
        'ip': None,
        'status': 'Offline',
        'location': 'Unknown',
        'country_code': None,
        'response_time': None,
        'server': 'Unknown'
    }
    
    try:
        ip_address = socket.gethostbyname(hostname)
        result['ip'] = ip_address
    except socket.gaierror:
        raise ValueError(f'Could not resolve hostname: {hostname}')
    
    try:
        start_time = time.time()
        response = requests.get(
            target_url if target_url.startswith(('http://', 'https://')) else f'http://{target_url}',
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
            verify=False
        )
        response_time = int((time.time() - start_time) * 1000)
        
        result['response_time'] = f'{response_time}ms'
        result['status'] = 'Online' if response.status_code < 500 else 'Degraded'
        result['server'] = response.headers.get('Server', 'Unknown')
        
    except requests.exceptions.Timeout:
        result['status'] = 'Timeout'
        result['response_time'] = f'>{REQUEST_TIMEOUT}000ms'
    except requests.exceptions.ConnectionError:
        result['status'] = 'Offline'
    except requests.exceptions.RequestException:
        result['status'] = 'Error'
    
    try:
        geo_response = requests.get(f'http://ip-api.com/json/{ip_address}?fields=country,countryCode,city', timeout=5)
        if geo_response.status_code == 200:
            geo_data = geo_response.json()
            city = geo_data.get('city', '')
            country = geo_data.get('country', '')
            country_code = geo_data.get('countryCode', '')
            
            if country_code:
                result['country_code'] = country_code
            
            if city and country:
                result['location'] = f'{city}, {country}'
            elif country:
                result['location'] = country
    except:
        pass
    
    return result

