from flask import Flask, jsonify, request
from flask_cors import CORS
from modules.target_recon import fetch_target_info
from modules import port_scanner, dns_whois, subdomain_discovery, security_headers, cookie_security, directory_bruteforce, tech_stack, xss_scanner, sql_injection
from config.settings import FLASK_HOST, FLASK_PORT, FLASK_DEBUG
import warnings
import asyncio
import socket
warnings.filterwarnings('ignore', message='Unverified HTTPS request')

app = Flask(__name__)
CORS(app)

@app.route('/data', methods=['GET', 'POST'])
def data():
    return jsonify({'message': 'Backend verbonden', 'status': 'ok'})

@app.route('/target-info', methods=['POST'])
def target_info():
    try:
        data = request.get_json()
        target_url = data.get('url', '').strip()
        
        if not target_url:
            return jsonify({'error': 'No URL provided'}), 400
        
        result = fetch_target_info(target_url)
        return jsonify(result), 200
        
    except ValueError as e:
        return jsonify({'error': str(e)}), 404
    except Exception as e:
        return jsonify({'error': f'Internal server error: {str(e)}'}), 500

@app.route('/scan/port-scan', methods=['POST'])
def port_scan():
    try:
        data = request.get_json()
        target = data.get('target', '').strip()
        target_ip = data.get('ip')
        
        if not target:
            return jsonify({'error': 'No target provided'}), 400
        
        if target_ip:
            ip = target_ip
        else:
            from urllib.parse import urlparse
            parsed = urlparse(target if target.startswith(('http://', 'https://')) else f'http://{target}')
            hostname = parsed.netloc or parsed.path.split('/')[0]
            
            try:
                ip = socket.gethostbyname(hostname)
            except:
                return jsonify({'error': f'Could not resolve: {hostname}'}), 404
        
        result = asyncio.run(port_scanner.scan_ports(ip))
        
        return jsonify(result), 200
        
    except Exception as e:
        app.logger.error(f"Port scan error: {str(e)}", exc_info=True)
        return jsonify({'error': f'Scan failed: {str(e)}'}), 500

@app.route('/scan/dns-whois', methods=['POST'])
def dns_whois_scan():
    try:
        data = request.get_json()
        target = data.get('target', '').strip()
        target_ip = data.get('ip')
        
        if not target:
            return jsonify({'error': 'No target provided'}), 400
        
        result = asyncio.run(dns_whois.run_scan(target, target_ip))
        
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({'error': f'DNS/WHOIS scan failed: {str(e)}'}), 500

@app.route('/scan/subdomain', methods=['POST'])
def subdomain_scan():
    try:
        data = request.get_json()
        target = data.get('target', '').strip()
        target_ip = data.get('ip')
        
        if not target:
            return jsonify({'error': 'No target provided'}), 400
        
        result = asyncio.run(subdomain_discovery.run_scan(target, target_ip))
        
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({'error': f'Subdomain scan failed: {str(e)}'}), 500

@app.route('/scan/security-headers', methods=['POST'])
def security_headers_scan():
    try:
        data = request.get_json()
        target = data.get('target', '').strip()
        target_ip = data.get('ip')
        
        if not target:
            return jsonify({'error': 'No target provided'}), 400
        
        result = asyncio.run(security_headers.run_scan(target, target_ip))
        
        return jsonify(result), 200
        
    except Exception as e:
        return jsonify({'error': f'Security headers scan failed: {str(e)}'}), 500

@app.route('/scan/cookie-security', methods=['POST'])
def cookie_security_scan():
    try:
        data = request.get_json()
        target = data.get('target', '').strip()
        target_ip = data.get('ip')
        
        if not target:
            return jsonify({'error': 'No target provided'}), 400
        
        result = cookie_security.run_scan(target, target_ip)
        
        return jsonify(result), 200
        
    except Exception as e:
        app.logger.error(f"Cookie security scan error: {str(e)}", exc_info=True)
        return jsonify({'error': f'Cookie security scan failed: {str(e)}'}), 500

@app.route('/scan/directory-bruteforce', methods=['POST'])
def directory_bruteforce_scan():
    try:
        data = request.get_json()
        target = data.get('target', '').strip()
        target_ip = data.get('ip')
        
        if not target:
            return jsonify({'error': 'No target provided'}), 400
        
        result = asyncio.run(directory_bruteforce.run_scan(target, target_ip))
        
        return jsonify(result), 200
        
    except Exception as e:
        app.logger.error(f"Directory bruteforce scan error: {str(e)}", exc_info=True)
        return jsonify({'error': f'Directory bruteforce scan failed: {str(e)}'}), 500

@app.route('/scan/tech-stack', methods=['POST'])
def tech_stack_scan():
    try:
        data = request.get_json()
        target = data.get('target', '').strip()
        target_ip = data.get('ip')
        
        if not target:
            return jsonify({'error': 'No target provided'}), 400
        
        result = tech_stack.run_scan(target, target_ip)
        
        return jsonify(result), 200
        
    except Exception as e:
        app.logger.error(f"Tech stack scan error: {str(e)}", exc_info=True)
        return jsonify({'error': f'Tech stack scan failed: {str(e)}'}), 500

@app.route('/scan/xss', methods=['POST'])
def xss_scan():
    try:
        data = request.get_json()
        target = data.get('target', '').strip()
        target_ip = data.get('ip')
        
        if not target:
            return jsonify({'error': 'No target provided'}), 400
        
        result = xss_scanner.run_scan(target, target_ip)
        
        return jsonify(result), 200
        
    except Exception as e:
        app.logger.error(f"XSS scan error: {str(e)}", exc_info=True)
        return jsonify({'error': f'XSS scan failed: {str(e)}'}), 500

@app.route('/scan/sql-injection', methods=['POST'])
def sql_injection_scan():
    try:
        data = request.get_json()
        target = data.get('target', '').strip()
        target_ip = data.get('ip')
        
        if not target:
            return jsonify({'error': 'No target provided'}), 400
        
        result = sql_injection.run_scan(target, target_ip)
        
        return jsonify(result), 200
        
    except Exception as e:
        app.logger.error(f"SQL injection scan error: {str(e)}", exc_info=True)
        return jsonify({'error': f'SQL injection scan failed: {str(e)}'}), 500

if __name__ == '__main__':
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)
