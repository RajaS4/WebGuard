import asyncio
import socket
import re
from datetime import datetime
from modules.cve_lookup import search_cve_by_product

TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 
    5900, 8080, 20, 69, 137, 138, 161, 162, 389, 636, 1433, 1434, 3268, 8443, 49152, 49153,
    5985, 5986, 5432, 1521, 2049, 8000, 8008, 8888, 27017, 6379, 11211, 9200, 9300, 5601,
    514, 515, 631, 9100, 8009, 1099, 2222, 4444, 5555, 7777, 9999, 10000, 
    31337, 4242, 4243, 4786, 5000, 5001, 5432, 5800, 5801, 6000, 6001, 6667, 7001, 8001,
    8081, 8082, 8089, 8090, 8200, 8291, 8530, 8531, 9080, 9090, 10001, 10002, 20000,
    50000, 50001, 50002, 50003, 50004, 50005, 50006, 50007, 50008, 50009
]

PORT_INFO = {
    21: {'name': 'FTP', 'risk': 'high', 'desc': 'File Transfer - often unencrypted'},
    22: {'name': 'SSH', 'risk': 'medium', 'desc': 'Secure Shell - brute force target'},
    23: {'name': 'Telnet', 'risk': 'critical', 'desc': 'Unencrypted remote access'},
    25: {'name': 'SMTP', 'risk': 'medium', 'desc': 'Mail server - spam relay risk'},
    53: {'name': 'DNS', 'risk': 'low', 'desc': 'Domain Name System'},
    80: {'name': 'HTTP', 'risk': 'low', 'desc': 'Web server - unencrypted'},
    110: {'name': 'POP3', 'risk': 'medium', 'desc': 'Email retrieval - unencrypted'},
    143: {'name': 'IMAP', 'risk': 'medium', 'desc': 'Email access - unencrypted'},
    443: {'name': 'HTTPS', 'risk': 'low', 'desc': 'Secure web server'},
    445: {'name': 'SMB', 'risk': 'high', 'desc': 'Windows file sharing - ransomware vector'},
    3306: {'name': 'MySQL', 'risk': 'high', 'desc': 'Database - should not be public'},
    3389: {'name': 'RDP', 'risk': 'critical', 'desc': 'Remote Desktop - major attack vector'},
    5432: {'name': 'PostgreSQL', 'risk': 'high', 'desc': 'Database - should not be public'},
    5900: {'name': 'VNC', 'risk': 'high', 'desc': 'Remote desktop - often weak passwords'},
    6379: {'name': 'Redis', 'risk': 'critical', 'desc': 'Database - no auth by default'},
    8080: {'name': 'HTTP-Alt', 'risk': 'low', 'desc': 'Alternative web server'},
    27017: {'name': 'MongoDB', 'risk': 'critical', 'desc': 'Database - often misconfigured'},
    9200: {'name': 'Elasticsearch', 'risk': 'high', 'desc': 'Search engine - RCE vulnerabilities'},
}

async def scan_port(ip, port, timeout=1):
    try:
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return True
    except:
        return False

async def grab_banner(ip, port, timeout=2):
    try:
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        
        try:
            banner = await asyncio.wait_for(reader.read(1024), timeout=1)
            writer.close()
            await writer.wait_closed()
            return banner.decode('utf-8', errors='ignore').strip()
        except:
            writer.close()
            await writer.wait_closed()
            return None
    except:
        return None

def parse_service_version(banner):
    if not banner:
        return None, None
    
    patterns = {
        'OpenSSH': r'OpenSSH[_\s]+([\d.]+)',
        'Apache': r'Apache[/\s]+([\d.]+)',
        'nginx': r'nginx[/\s]+([\d.]+)',
        'MySQL': r'([\d.]+)-MySQL',
        'Redis': r'Redis.*version[:\s]+([\d.]+)',
        'vsftpd': r'vsftpd[:\s]+([\d.]+)',
        'Microsoft FTP': r'Microsoft FTP.*Version[:\s]+([\d.]+)',
        'ProFTPD': r'ProFTPD[:\s]+([\d.]+)',
    }
    
    for service, pattern in patterns.items():
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            return service, match.group(1)
    
    return None, None

def check_vulnerabilities(service, version):
    if not service or not version:
        return []
    
    product_map = {
        'OpenSSH': 'openssh',
        'Apache': 'apache',
        'nginx': 'nginx',
        'MySQL': 'mysql',
        'Redis': 'redis',
        'vsftpd': 'vsftpd',
        'ProFTPD': 'proftpd',
    }
    
    product = product_map.get(service, service.lower())
    return search_cve_by_product(product, version)

async def scan_single_port(ip, port):
    is_open = await scan_port(ip, port)
    
    if not is_open:
        return None
    
    port_data = {
        'port': port,
        'state': 'open',
        'service': PORT_INFO.get(port, {}).get('name', 'Unknown'),
        'risk': PORT_INFO.get(port, {}).get('risk', 'low'),
        'description': PORT_INFO.get(port, {}).get('desc', ''),
        'banner': None,
        'version': None,
        'vulnerabilities': []
    }
    
    banner = await grab_banner(ip, port)
    if banner:
        port_data['banner'] = banner[:200]
        service, version = parse_service_version(banner)
        if service:
            port_data['service'] = service
        if version:
            port_data['version'] = version
        if service and version:
            port_data['vulnerabilities'] = check_vulnerabilities(service, version)
    
    return port_data

async def scan_ports(ip, ports=None):
    if ports is None:
        ports = TOP_100_PORTS
    
    start_time = datetime.now()
    
    tasks = [scan_single_port(ip, port) for port in ports]
    results = await asyncio.gather(*tasks)
    
    open_ports = [r for r in results if r is not None]
    
    duration = (datetime.now() - start_time).total_seconds()
    
    summary = {
        'total_ports_scanned': len(ports),
        'open_ports': len(open_ports),
        'closed_ports': len(ports) - len(open_ports),
        'duration': f'{duration:.2f}s',
        'critical_risk': sum(1 for p in open_ports if p['risk'] == 'critical'),
        'high_risk': sum(1 for p in open_ports if p['risk'] == 'high'),
        'medium_risk': sum(1 for p in open_ports if p['risk'] == 'medium'),
        'vulnerabilities_found': sum(len(p['vulnerabilities']) for p in open_ports)
    }
    
    return {
        'summary': summary,
        'ports': sorted(open_ports, key=lambda x: x['port'])
    }

