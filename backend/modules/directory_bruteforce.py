import asyncio
import aiohttp
import time
from urllib.parse import urljoin, urlparse
import hashlib
import logging
import re

logger = logging.getLogger(__name__)

WORDLIST = [
    'admin', 'administrator', 'admin.php', 'admin.html', 'admin/', 'login', 'login.php', 
    'wp-admin', 'wp-login.php', 'phpmyadmin', 'cpanel', 'webmail', 'controlpanel',
    'panel', 'dashboard', 'console', 'management', 'manage', 'portal',
    
    'backup', 'backups', 'old', 'temp', 'tmp', 'test', 'demo', 'dev', 'staging', 'prod', 'production',
    'api', 'v1', 'v2', 'v3', 'api/v1', 'api/v2', 'api/v3', 'rest', 'graphql', 'api-gateway',
    'assets', 'static', 'public', 'files', 'uploads', 'images', 'img', 'css', 'js', 'media',
    'includes', 'inc', 'lib', 'libs', 'vendor', 'node_modules', 'packages', 'dependencies',
    'config', 'conf', 'configuration', 'settings', 'setup', 'configs', 'cfg',
    'docs', 'documentation', 'doc', 'help', 'manual', 'guide', 'wiki',
    'logs', 'log', 'debug', 'error_log', 'access_log', 'error', 'errors',
    'data', 'db', 'database', 'sql', 'mysql', 'postgres', 'mongodb', 'redis',
    'cache', 'sessions', 'session', 'tmp_sessions', 'var/cache',
    
    '.env', '.env.local', '.env.production', '.env.backup', '.env.old', '.env.dev', '.env.sample',
    '.env.example', '.env.test', '.env.staging', 'env', 'env.js', 'environment.js',
    '.git', '.git/config', '.git/HEAD', '.gitignore', '.git/logs/HEAD', '.git/index',
    '.svn', '.svn/entries', '.hg', '.bzr', '.DS_Store',
    'web.config', 'Web.config', 'web.config.bak', 'web.config.old',
    '.htaccess', '.htpasswd', 'httpd.conf', 'apache.conf', 'apache2.conf', 'nginx.conf',
    
    'config.php', 'config.inc.php', 'configuration.php', 'settings.php', 'database.php', 'db.php',
    'wp-config.php', 'wp-config.php.bak', 'wp-config.old', 'wp-config.txt',
    'config.json', 'config.yaml', 'config.yml', 'settings.json', 'settings.yml',
    'package.json', 'package-lock.json', 'composer.json', 'composer.lock',
    'Dockerfile', 'docker-compose.yml', '.dockerignore', 'docker-compose.yaml',
    'Makefile', 'Gruntfile.js', 'gulpfile.js', 'webpack.config.js', 'tsconfig.json',
    'app.config', 'application.properties', 'hibernate.cfg.xml', 'struts.xml',
    
    'credentials', 'credentials.json', 'credentials.txt', 'creds', 'passwords', 'password.txt',
    'id_rsa', 'id_dsa', 'privatekey', 'private.key', '.ssh/id_rsa', 'key.pem', 'cert.pem',
    'server.key', 'server.crt', 'certificate.crt', 'ssl.key',
    'access_token', 'refresh_token', 'jwt_secret', 'api_key', 'api_keys', 'apikeys.txt',
    
    'backup.zip', 'backup.tar.gz', 'backup.sql', 'dump.sql', 'database.sql', 'db.sql', 'mysql.sql',
    'site.zip', 'www.zip', 'public_html.zip', 'htdocs.zip', 'web.zip', 'website.zip',
    'backup.tar', 'backup.rar', 'backup.7z', 'backup.bak', 'site.bak',
    'db_backup.sql', 'mysqldump.sql', 'backup.gz', 'backup.tgz',
    '1.sql', '2.sql', 'old.sql', 'new.sql', 'latest.sql', 'prod.sql',
    
    'src.zip', 'source.zip', 'source.tar.gz', 'code.zip', 'project.zip',
    'app.zip', 'application.zip', 'release.zip', 'master.zip', 'main.zip',
    
    'index.php~', 'index.php.bak', 'index.html.old', 'index.htm', 'index.html.bak',
    'readme.html', 'README.md', 'readme.txt', 'README.txt', 'README', 'CHANGELOG', 'CHANGELOG.md',
    'LICENSE', 'LICENSE.txt', 'COPYING', 'INSTALL', 'INSTALL.txt',
    'robots.txt', 'sitemap.xml', 'sitemap.txt', 'crossdomain.xml', 'clientaccesspolicy.xml',
    'humans.txt', 'security.txt', '.well-known/security.txt', 'BingSiteAuth.xml', 'google-site-verification.html',
    
    'users', 'user', 'accounts', 'account', 'profile', 'profiles', 'members', 'member',
    'register', 'signup', 'signin', 'logout', 'auth', 'authentication',
    
    'api/users', 'api/login', 'api/admin', 'api/config', 'api/debug', 'api/test',
    'api/swagger', 'swagger', 'swagger-ui', 'swagger.json', 'swagger.yaml', 'openapi.json', 'openapi.yaml',
    'api-docs', 'api/docs', 'api/documentation', 'graphql', 'graphiql',
    'api/v1/users', 'api/v1/admin', 'api/v2/users', 'api/health', 'api/status',
    
    'phpinfo.php', 'info.php', 'test.php', 'debug.php', 'shell.php', 'cmd.php', 'console.php',
    'adminer.php', 'pma', 'mysql', 'dbadmin', 'sql.php', 'db_admin.php',
    'server-status', 'server-info', 'status', 'health', 'metrics', 'actuator', 'actuator/health',
    'trace', 'debug/vars', 'debug/pprof', 'debug/default/view', 'phpMyAdmin',
    'solr/admin', 'elasticsearch', '_profiler', '_wdt',
    
    'wp-content', 'wp-includes', 'wp-json', 'xmlrpc.php', 'wp-cron.php',
    'wp-content/uploads', 'wp-content/plugins', 'wp-content/themes',
    'administrator', 'components', 'modules', 'plugins', 'themes', 'templates',
    'sites/default/files', 'sites/default/settings.php', 'sites/all/modules',
    
    '.env.example', 'storage', 'storage/logs', 'bootstrap', 'artisan', 'artisan.php',
    'app', 'application', 'src', 'core', 'system', 'protected',
    'var/log', 'var/cache', 'var/sessions', 'vendor/composer',
    '.symfony', 'symfony.lock', 'requirements.txt', 'Pipfile', 'Gemfile', 'Gemfile.lock',
    
    'stats', 'statistics', 'analytics', 'tracking', 'monitor', 'monitoring',
    'munin', 'nagios', 'grafana', 'kibana', 'prometheus', 'zabbix',
    
    '.gitlab-ci.yml', '.travis.yml', 'Jenkinsfile', '.circleci/config.yml',
    'ansible', 'terraform', 'kubernetes', 'k8s', 'helm',
    
    'aws', 'azure', 'gcp', 'cloud', 'terraform.tfstate', 'secrets',
    
    'private', 'secret', 'internal', 'restricted', 'confidential', 'sensitive',
    'download', 'downloads', 'media', 'attachments', 'files', 'documents',
    'invoice', 'invoices', 'payment', 'payments', 'billing', 'checkout',
    'install', 'setup', 'upgrade', 'migration', 'install.php', 'setup.php',
    'error', '404', '500', 'error.log', 'debug.log', 'app.log',
]

def analyze_content(body, path):
    """Analyze file content for sensitive information"""
    analysis = {
        'has_credentials': False,
        'has_database_info': False,
        'has_api_keys': False,
        'has_source_code': False,
        'findings': [],
        'risk_level': 'medium'
    }
    
    if not body or len(body) < 10:
        return analysis
    
    sample = body[:50000]
    
    if '.env' in path.lower():
        env_patterns = [
            (r'DB_(?:HOST|NAME|USER|PASSWORD|PORT)=(.+)', 'Database credentials'),
            (r'(?:DATABASE|DB)_URL=(.+)', 'Database connection string'),
            (r'(?:API|APP)_KEY=(.+)', 'API key'),
            (r'(?:SECRET|TOKEN|PASSWORD|PASS)=(.+)', 'Secret/Password'),
            (r'AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY)=(.+)', 'AWS credentials'),
            (r'SMTP_(?:HOST|USER|PASSWORD|PORT)=(.+)', 'SMTP credentials'),
        ]
        
        for pattern, desc in env_patterns:
            matches = re.findall(pattern, sample, re.IGNORECASE)
            if matches:
                analysis['has_credentials'] = True
                analysis['findings'].append(f'{desc} found')
                if 'password' in desc.lower() or 'secret' in desc.lower():
                    analysis['risk_level'] = 'critical'
    
    if any(x in path.lower() for x in ['config.php', 'database.php', 'db.php', 'settings.php']):
        config_patterns = [
            (r"[\'\"]host[\'\"].*?[\'\"](.+?)[\'\"]", 'Database host'),
            (r"[\'\"](?:database|dbname)[\'\"].*?[\'\"](.+?)[\'\"]", 'Database name'),
            (r"[\'\"](?:user|username)[\'\"].*?[\'\"](.+?)[\'\"]", 'Database user'),
            (r"[\'\"]password[\'\"].*?[\'\"](.+?)[\'\"]", 'Database password'),
            (r"define\(['\"]DB_(?:HOST|NAME|USER|PASSWORD)['\"],\s*['\"](.+?)['\"]", 'WordPress DB credentials'),
        ]
        
        for pattern, desc in config_patterns:
            matches = re.findall(pattern, sample, re.IGNORECASE)
            if matches:
                analysis['has_database_info'] = True
                analysis['findings'].append(f'{desc} exposed')
                if 'password' in desc.lower():
                    analysis['risk_level'] = 'critical'
    
    if '.sql' in path.lower() or 'dump' in path.lower():
        sql_indicators = [
            'CREATE TABLE',
            'INSERT INTO',
            'CREATE DATABASE',
            'DROP TABLE',
            'ALTER TABLE'
        ]
        
        sql_count = sum(1 for indicator in sql_indicators if indicator in sample.upper())
        if sql_count >= 2:
            analysis['has_database_info'] = True
            analysis['findings'].append('SQL dump with table structures')
            analysis['risk_level'] = 'high'
            
            sensitive_tables = ['users', 'passwords', 'accounts', 'admin', 'payment', 'credit_card']
            for table in sensitive_tables:
                if f'`{table}`' in sample.lower() or f'"{table}"' in sample.lower():
                    analysis['findings'].append(f'Sensitive table "{table}" found')
                    analysis['risk_level'] = 'critical'
    
    api_key_patterns = [
        (r'api[_-]?key["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-]{20,})', 'API key'),
        (r'apikey["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-]{20,})', 'API key'),
        (r'access[_-]?token["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-\.]{20,})', 'Access token'),
        (r'secret[_-]?key["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-]{20,})', 'Secret key'),
        (r'AKIA[0-9A-Z]{16}', 'AWS Access Key'),
        (r'sk-[A-Za-z0-9]{20,}', 'API Secret Key'),
    ]
    
    for pattern, desc in api_key_patterns:
        matches = re.findall(pattern, sample, re.IGNORECASE)
        if matches:
            analysis['has_api_keys'] = True
            analysis['findings'].append(f'{desc} detected')
            analysis['risk_level'] = 'critical'
    
    if '.git' in path.lower():
        git_indicators = ['ref:', 'refs/heads', 'refs/remotes', '[core]', '[remote']
        git_count = sum(1 for indicator in git_indicators if indicator in sample)
        if git_count >= 1:
            analysis['has_source_code'] = True
            analysis['findings'].append('Git repository exposed - source code can be reconstructed')
            analysis['risk_level'] = 'critical'
    
    if 'BEGIN RSA PRIVATE KEY' in sample or 'BEGIN PRIVATE KEY' in sample or 'BEGIN OPENSSH PRIVATE KEY' in sample:
        analysis['has_credentials'] = True
        analysis['findings'].append('Private SSH key exposed')
        analysis['risk_level'] = 'critical'
    
    jwt_pattern = r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
    if re.search(jwt_pattern, sample):
        analysis['has_api_keys'] = True
        analysis['findings'].append('JWT token found')
        analysis['risk_level'] = 'high'
    
    if any(x in path.lower() for x in ['.zip', '.tar', '.gz', '.bak', '.old']):
        code_indicators = ['<?php', '#!/bin/', 'import ', 'require ', 'function ', 'class ', 'def ', 'public ', 'private ']
        code_count = sum(1 for indicator in code_indicators if indicator in sample)
        if code_count >= 2:
            analysis['has_source_code'] = True
            analysis['findings'].append('Backup contains source code')
            analysis['risk_level'] = 'high'
    
    return analysis

async def get_baseline_404(session, base_url):
    """Detect baseline 404 page characteristics to filter false positives"""
    baseline_hashes = []
    baseline_sizes = []
    
    random_paths = [
        'definitely-does-not-exist-12345',
        'random-path-xyz-99999',
        'fake-directory-abc-11111'
    ]
    
    for path in random_paths:
        try:
            url = urljoin(base_url, path)
            async with session.get(url, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=5)) as response:
                if response.status == 200:
                    body = await response.text()
                    content_hash = hashlib.md5(body.encode()).hexdigest()
                    baseline_hashes.append(content_hash)
                    baseline_sizes.append(len(body))
        except:
            pass
    
    if baseline_hashes and len(set(baseline_hashes)) == 1:
        logger.info(f"[Directory Bruteforce] Detected baseline 404 page: size={baseline_sizes[0]} bytes, hash={baseline_hashes[0][:8]}...")
        return {
            'hash': baseline_hashes[0],
            'size': baseline_sizes[0],
            'detected': True
        }
    
    return {'detected': False}

async def check_path(session, base_url, path, semaphore, baseline_404=None):
    """Check if a path exists on the target"""
    async with semaphore:
        url = urljoin(base_url, path)
        try:
            async with session.get(url, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=5)) as response:
                if response.status == 200:
                    body = await response.text()
                    body_size = len(body)
                    content_hash = hashlib.md5(body.encode()).hexdigest()
                    
                    if baseline_404 and baseline_404.get('detected'):
                        if content_hash == baseline_404['hash']:
                            return None
                        
                        size_diff = abs(body_size - baseline_404['size'])
                        if size_diff < (baseline_404['size'] * 0.05):
                            if content_hash == baseline_404['hash']:
                                return None
                    
                    content_analysis = None
                    if any(x in path.lower() for x in ['.env', '.git', 'config', 'backup', '.sql', 'dump', 'database', '.key', '.pem', 'credentials']):
                        content_analysis = analyze_content(body, path)
                        logger.info(f"[Directory Bruteforce] Content analysis for {path}: {content_analysis['findings']}")
                    
                    base_severity = 'high' if any(x in path.lower() for x in ['.env', '.git', 'config', 'backup', 'admin', 'phpinfo', '.sql']) else 'medium'
                    
                    if content_analysis:
                        if content_analysis['risk_level'] == 'critical':
                            severity = 'critical'
                        elif content_analysis['risk_level'] == 'high':
                            severity = 'high'
                        else:
                            severity = base_severity
                    else:
                        severity = base_severity
                    
                    result = {
                        'path': path,
                        'url': url,
                        'status': response.status,
                        'size': body_size,
                        'content_type': response.headers.get('Content-Type', ''),
                        'server': response.headers.get('Server', ''),
                        'severity': severity,
                        'message': 'Publicly accessible',
                        'content_analysis': content_analysis
                    }
                    return result
                    
                elif response.status == 403:
                    result = {
                        'path': path,
                        'url': url,
                        'status': response.status,
                        'size': int(response.headers.get('Content-Length', 0)),
                        'content_type': response.headers.get('Content-Type', ''),
                        'server': response.headers.get('Server', ''),
                        'severity': 'medium',
                        'message': 'Forbidden - exists but access denied'
                    }
                    return result
                    
                elif response.status == 401:
                    result = {
                        'path': path,
                        'url': url,
                        'status': response.status,
                        'size': int(response.headers.get('Content-Length', 0)),
                        'content_type': response.headers.get('Content-Type', ''),
                        'server': response.headers.get('Server', ''),
                        'severity': 'medium',
                        'message': 'Authentication required'
                    }
                    return result
                    
                else:
                    return None
                
        except asyncio.TimeoutError:
            return None
        except Exception:
            return None

async def run_scan(target_url, ip_address):
    """Perform directory brute force scan"""
    start_time = time.time()
    
    if not target_url.startswith(('http://', 'https://')):
        target_url = f'https://{target_url}'
    
    parsed = urlparse(target_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    
    logger.info(f"[Directory Bruteforce] Starting scan on {base_url}")
    logger.info(f"[Directory Bruteforce] Testing {len(WORDLIST)} paths")
    
    findings = []
    
    semaphore = asyncio.Semaphore(50)
    
    try:
        connector = aiohttp.TCPConnector(ssl=False)
        async with aiohttp.ClientSession(
            connector=connector,
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                'Accept': '*/*',
                'Accept-Language': 'en-US,en;q=0.9',
            }
        ) as session:
            logger.info(f"[Directory Bruteforce] Detecting baseline 404 page characteristics...")
            baseline_404 = await get_baseline_404(session, base_url)
            
            if baseline_404.get('detected'):
                logger.info(f"[Directory Bruteforce] ✓ Baseline detected - will filter false positives")
            else:
                logger.info(f"[Directory Bruteforce] No consistent baseline detected - all 200s will be reported")
            
            tasks = [check_path(session, base_url, path, semaphore, baseline_404) for path in WORDLIST]
            
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            findings = [r for r in results if r is not None and not isinstance(r, Exception)]
    
    except Exception as e:
        logger.error(f"[Directory Bruteforce] Scan failed: {e}")
        raise Exception(f"Directory scan failed: {str(e)}")
    
    severity_order = {'critical': 0, 'high': 1, 'medium': 2}
    findings.sort(key=lambda x: (severity_order.get(x['severity'], 3), x['path']))
    
    total_found = len(findings)
    by_status = {}
    by_severity = {'critical': 0, 'high': 0, 'medium': 0}
    
    for finding in findings:
        status = finding['status']
        by_status[status] = by_status.get(status, 0) + 1
        sev = finding['severity']
        if sev in by_severity:
            by_severity[sev] += 1
    
    duration = f"{time.time() - start_time:.2f}s"
    
    total_200_responses = results.count(None) if baseline_404.get('detected') else 0
    
    logger.info(f"[Directory Bruteforce] Scan completed in {duration}")
    logger.info(f"[Directory Bruteforce] Found {total_found} unique accessible paths")
    if baseline_404.get('detected') and total_200_responses > 0:
        logger.info(f"[Directory Bruteforce] Filtered {total_200_responses} false positives (baseline 404 pages)")
    
    return {
        'target': base_url,
        'findings': findings,
        'summary': {
            'total_tested': len(WORDLIST),
            'total_found': total_found,
            'false_positives_filtered': total_200_responses if baseline_404.get('detected') else 0,
            'baseline_detected': baseline_404.get('detected', False),
            'by_status': by_status,
            'by_severity': by_severity,
            'duration': duration
        }
    }

