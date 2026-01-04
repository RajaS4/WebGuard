import time
import requests
import re
from playwright.sync_api import sync_playwright
from modules.cve_lookup import search_cve_by_product
import logging

logger = logging.getLogger(__name__)

TECH_SIGNATURES = {
    'WordPress': {
        'html': [r'/wp-content/', r'/wp-includes/', r'wordpress'],
        'headers': {},
        'js': ['wp'],
        'meta': ['generator.*WordPress']
    },
    'Drupal': {
        'html': [r'Drupal', r'/sites/default/', r'/sites/all/'],
        'headers': {'X-Drupal-Cache': '.*', 'X-Generator': '.*Drupal.*'},
        'js': ['Drupal'],
        'meta': ['generator.*Drupal']
    },
    'Joomla': {
        'html': [r'/components/com_', r'Joomla'],
        'headers': {},
        'js': ['Joomla'],
        'meta': ['generator.*Joomla']
    },
    
    'React': {
        'html': [r'react', r'_react', r'data-reactroot', r'data-reactid'],
        'headers': {},
        'js': ['React', '__REACT_DEVTOOLS_GLOBAL_HOOK__'],
        'meta': []
    },
    'Vue.js': {
        'html': [r'vue\.js', r'data-v-'],
        'headers': {},
        'js': ['Vue', '__VUE__'],
        'meta': []
    },
    'Angular': {
        'html': [r'ng-app', r'ng-controller', r'ng-version'],
        'headers': {},
        'js': ['angular', 'ng'],
        'meta': []
    },
    'Next.js': {
        'html': [r'__NEXT_DATA__', r'_next/static'],
        'headers': {'x-powered-by': '.*Next.js.*'},
        'js': ['__NEXT_DATA__'],
        'meta': []
    },
    'Nuxt.js': {
        'html': [r'__NUXT__', r'_nuxt/'],
        'headers': {},
        'js': ['__NUXT__'],
        'meta': []
    },
    
    'Bootstrap': {
        'html': [r'bootstrap\.css', r'bootstrap\.min\.css', r'class="[^"]*\b(container|row|col-)', r'cdn.*bootstrap'],
        'headers': {},
        'js': ['bootstrap'],
        'meta': []
    },
    'Tailwind CSS': {
        'html': [r'tailwindcss', r'cdn\.tailwindcss\.com'],
        'headers': {},
        'js': ['tailwind'],
        'meta': []
    },
    'Materialize': {
        'html': [r'materialize\.css', r'materialize\.min'],
        'headers': {},
        'js': ['Materialize'],
        'meta': []
    },
    
    'jQuery': {
        'html': [r'jquery\.js', r'jquery\.min\.js', r'code\.jquery\.com'],
        'headers': {},
        'js': ['jQuery', '$'],
        'meta': []
    },
    'Lodash': {
        'html': [r'lodash\.js', r'lodash\.min\.js'],
        'headers': {},
        'js': ['_'],
        'meta': []
    },
    
    'Cloudflare': {
        'html': [],
        'headers': {'server': '.*cloudflare.*', 'cf-ray': '.*'},
        'js': [],
        'meta': []
    },
    'AWS CloudFront': {
        'html': [],
        'headers': {'via': '.*CloudFront.*', 'x-amz-cf-id': '.*'},
        'js': [],
        'meta': []
    },
    
    'Google Analytics': {
        'html': [r'google-analytics\.com/analytics\.js', r'googletagmanager\.com/gtag', r'ga\('],
        'headers': {},
        'js': ['ga', 'gtag', '_gaq'],
        'meta': []
    },
    'Google Tag Manager': {
        'html': [r'googletagmanager\.com/gtm\.js'],
        'headers': {},
        'js': ['dataLayer'],
        'meta': []
    },
    'Hotjar': {
        'html': [r'static\.hotjar\.com'],
        'headers': {},
        'js': ['hj'],
        'meta': []
    },
    
    'Google Fonts': {
        'html': [r'fonts\.googleapis\.com', r'fonts\.gstatic\.com'],
        'headers': {},
        'js': [],
        'meta': []
    },
    'Font Awesome': {
        'html': [r'font-awesome', r'fontawesome', r'fa-'],
        'headers': {},
        'js': ['FontAwesome'],
        'meta': []
    },
    
    'Nginx': {
        'html': [],
        'headers': {'server': '.*nginx.*'},
        'js': [],
        'meta': []
    },
    'Apache': {
        'html': [],
        'headers': {'server': '.*Apache.*'},
        'js': [],
        'meta': []
    },
    'LiteSpeed': {
        'html': [],
        'headers': {'server': '.*LiteSpeed.*'},
        'js': [],
        'meta': []
    },
    'Microsoft IIS': {
        'html': [],
        'headers': {'server': '.*IIS.*'},
        'js': [],
        'meta': []
    },
    
    'PHP': {
        'html': [r'\.php'],
        'headers': {'x-powered-by': '.*PHP.*'},
        'js': [],
        'meta': []
    },
    'ASP.NET': {
        'html': [r'__VIEWSTATE', r'\.aspx'],
        'headers': {'x-powered-by': '.*ASP\.NET.*', 'x-aspnet-version': '.*'},
        'js': [],
        'meta': []
    }
}

def check_html_patterns(html, tech_name, signatures):
    """Check if HTML contains technology signatures"""
    for pattern in signatures.get('html', []):
        if re.search(pattern, html, re.IGNORECASE):
            return True
    return False

def check_meta_tags(html, tech_name, signatures):
    """Check meta tags for technology signatures"""
    for pattern in signatures.get('meta', []):
        if re.search(f'<meta[^>]*{pattern}[^>]*>', html, re.IGNORECASE):
            return True
    return False

def check_headers(headers, tech_name, signatures):
    """Check HTTP headers for technology signatures"""
    for header_name, pattern in signatures.get('headers', {}).items():
        header_value = headers.get(header_name, headers.get(header_name.lower(), ''))
        if header_value and re.search(pattern, header_value, re.IGNORECASE):
            return True
    return False

def check_javascript(js_globals, tech_name, signatures):
    """Check JavaScript global variables"""
    for js_var in signatures.get('js', []):
        if js_var in js_globals:
            return True
    return False

def extract_version(html, headers, js_versions, tech_name):
    """Extract version number for a specific technology"""
    version = None
    
    version_patterns = {
        'WordPress': [
            r'<meta name=["\']generator["\'] content=["\']WordPress ([\d.]+)',
            r'/wp-includes/.*?ver=([\d.]+)',
            r'wp-embed\.min\.js\?ver=([\d.]+)'
        ],
        'Drupal': [
            r'<meta name=["\']generator["\'] content=["\']Drupal ([\d.]+)',
            r'Drupal ([\d.]+)'
        ],
        'Joomla': [
            r'<meta name=["\']generator["\'] content=["\']Joomla! ([\d.]+)',
            r'Joomla! ([\d.]+)'
        ],
        'jQuery': [
            r'jquery[.-]([\d.]+)(?:\.min)?\.js',
            r'/\*! jQuery v([\d.]+)',
            r'jQuery JavaScript Library v([\d.]+)'
        ],
        'React': [
            r'react[.-]([\d.]+)(?:\.min)?\.js',
            r'React v([\d.]+)'
        ],
        'Vue.js': [
            r'vue[.-]([\d.]+)(?:\.min)?\.js',
            r'Vue\.js v([\d.]+)'
        ],
        'Angular': [
            r'angular[.-]([\d.]+)(?:\.min)?\.js',
            r'ng-version=["\']?([\d.]+)'
        ],
        'Bootstrap': [
            r'bootstrap[.-]([\d.]+)(?:\.min)?\.(?:js|css)',
            r'Bootstrap v([\d.]+)'
        ],
        'PHP': [
            r'PHP/([\d.]+)'
        ],
        'Nginx': [
            r'nginx/([\d.]+)'
        ],
        'Apache': [
            r'Apache/([\d.]+)'
        ]
    }
    
    if tech_name in js_versions:
        version = js_versions[tech_name]
        logger.info(f"[Tech Stack] Found {tech_name} version {version} via JavaScript")
        return version
    
    for header_name, header_value in headers.items():
        if tech_name in ['PHP', 'Nginx', 'Apache', 'Microsoft IIS']:
            patterns = version_patterns.get(tech_name, [])
            for pattern in patterns:
                match = re.search(pattern, header_value, re.IGNORECASE)
                if match:
                    version = match.group(1)
                    logger.info(f"[Tech Stack] Found {tech_name} version {version} via headers")
                    return version
    
    patterns = version_patterns.get(tech_name, [])
    for pattern in patterns:
        match = re.search(pattern, html, re.IGNORECASE)
        if match:
            version = match.group(1)
            logger.info(f"[Tech Stack] Found {tech_name} version {version} via HTML")
            return version
    
    return version

def run_scan(target_url, ip_address):
    """Detect technology stack of target website"""
    start_time = time.time()
    
    if not target_url.startswith(('http://', 'https://')):
        target_url = f'https://{target_url}'
    
    logger.info(f"[Tech Stack] Starting technology detection on {target_url}")
    
    detected_technologies = {}
    html_content = ''
    headers = {}
    js_globals = []
    js_versions = {}
    
    try:
        response = requests.get(target_url, timeout=10, verify=False, allow_redirects=True)
        html_content = response.text
        headers = dict(response.headers)
        logger.info(f"[Tech Stack] Retrieved HTML ({len(html_content)} bytes) and headers")
    except Exception as e:
        logger.error(f"[Tech Stack] Failed to retrieve page with requests: {e}")
    
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                ignore_https_errors=True
            )
            page = context.new_page()
            
            page.goto(target_url, wait_until='domcontentloaded', timeout=15000)
            page.wait_for_timeout(2000)
            
            js_data = page.evaluate("""
                () => {
                    const globals = [];
                    const versions = {};
                    
                    // Common framework/library checks
                    const checks = [
                        'React', 'Vue', 'angular', 'ng', 'jQuery', '$', 'bootstrap',
                        'Drupal', 'wp', 'Joomla', '_', 'ga', 'gtag', '_gaq', 'dataLayer',
                        'hj', 'Materialize', 'tailwind', '__NEXT_DATA__', '__NUXT__',
                        '__REACT_DEVTOOLS_GLOBAL_HOOK__', '__VUE__', 'FontAwesome'
                    ];
                    
                    for (const key of checks) {
                        if (typeof window[key] !== 'undefined') {
                            globals.push(key);
                        }
                    }
                    
                    // Extract versions
                    try {
                        if (window.React && window.React.version) {
                            versions['React'] = window.React.version;
                        }
                        if (window.Vue && window.Vue.version) {
                            versions['Vue.js'] = window.Vue.version;
                        }
                        if (window.angular && window.angular.version) {
                            versions['Angular'] = window.angular.version.full || window.angular.version;
                        }
                        if (window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery) {
                            versions['jQuery'] = window.jQuery.fn.jquery;
                        }
                        if (window.$ && window.$.fn && window.$.fn.jquery) {
                            versions['jQuery'] = window.$.fn.jquery;
                        }
                    } catch (e) {}
                    
                    return { globals, versions };
                }
            """)
            
            js_globals = js_data.get('globals', [])
            js_versions = js_data.get('versions', {})
            
            if not html_content:
                html_content = page.content()
            
            browser.close()
            logger.info(f"[Tech Stack] Detected JS globals: {js_globals}")
    except Exception as e:
        logger.error(f"[Tech Stack] Playwright detection failed: {e}")
    
    categories = {
        'cms': [],
        'frameworks': [],
        'libraries': [],
        'cdn': [],
        'analytics': [],
        'fonts': [],
        'servers': [],
        'languages': []
    }
    
    for tech_name, signatures in TECH_SIGNATURES.items():
        detected = False
        detection_methods = []
        
        if check_html_patterns(html_content, tech_name, signatures):
            detected = True
            detection_methods.append('HTML')
        
        if check_meta_tags(html_content, tech_name, signatures):
            detected = True
            detection_methods.append('Meta Tags')
        
        if check_headers(headers, tech_name, signatures):
            detected = True
            detection_methods.append('HTTP Headers')
        
        if check_javascript(js_globals, tech_name, signatures):
            detected = True
            detection_methods.append('JavaScript')
        
        if detected:
            category = 'libraries'
            if tech_name in ['WordPress', 'Drupal', 'Joomla']:
                category = 'cms'
            elif tech_name in ['React', 'Vue.js', 'Angular', 'Next.js', 'Nuxt.js']:
                category = 'frameworks'
            elif tech_name in ['Bootstrap', 'Tailwind CSS', 'Materialize', 'jQuery', 'Lodash']:
                category = 'libraries'
            elif tech_name in ['Cloudflare', 'AWS CloudFront']:
                category = 'cdn'
            elif tech_name in ['Google Analytics', 'Google Tag Manager', 'Hotjar']:
                category = 'analytics'
            elif tech_name in ['Google Fonts', 'Font Awesome']:
                category = 'fonts'
            elif tech_name in ['Nginx', 'Apache', 'LiteSpeed', 'Microsoft IIS']:
                category = 'servers'
            elif tech_name in ['PHP', 'ASP.NET']:
                category = 'languages'
            
            version = extract_version(html_content, headers, js_versions, tech_name)
            
            tech_data = {
                'name': tech_name,
                'methods': detection_methods
            }
            
            if version:
                tech_data['version'] = version
            
            categories[category].append(tech_data)
            
            detected_technologies[tech_name] = {
                'category': category,
                'detected_by': detection_methods,
                'version': version
            }
    
    logger.info(f"[Tech Stack] ⚠️ Starting CVE lookup for versioned technologies...")
    cve_product_mapping = {
        'WordPress': 'wordpress',
        'Drupal': 'drupal',
        'Joomla': 'joomla',
        'jQuery': 'jquery',
        'PHP': 'php',
        'Apache': 'apache',
        'Nginx': 'nginx',
        'React': 'react',
        'Angular': 'angular'
    }
    
    vulnerability_count = 0
    for tech_name, tech_data in detected_technologies.items():
        if tech_data.get('version') and tech_name in cve_product_mapping:
            product_name = cve_product_mapping[tech_name]
            version = tech_data['version']
            
            logger.info(f"[Tech Stack] 🔍 Checking CVEs for {tech_name} {version}...")
            cves = search_cve_by_product(product_name, version)
            
            if cves:
                logger.warning(f"[Tech Stack] ⚠️ FOUND {len(cves)} CVE(s) for {tech_name} {version}!")
                tech_data['vulnerabilities'] = cves
                tech_data['cve_count'] = len(cves)
                vulnerability_count += len(cves)
                
                for cve in cves:
                    logger.warning(f"[Tech Stack]   - {cve['cve']} ({cve['severity'].upper()}) CVSS: {cve['cvss']}")
                
                for cat_techs in categories.values():
                    for tech in cat_techs:
                        if tech['name'] == tech_name:
                            tech['vulnerabilities'] = cves
                            tech['cve_count'] = len(cves)
                            break
            else:
                logger.info(f"[Tech Stack] ✓ No CVEs found for {tech_name} {version}")
    
    duration = f"{time.time() - start_time:.2f}s"
    
    logger.info(f"[Tech Stack] Detection completed in {duration}")
    logger.info(f"[Tech Stack] Found {len(detected_technologies)} technologies")
    logger.info(f"[Tech Stack] Found {vulnerability_count} CVEs")
    
    return {
        'target': target_url,
        'technologies': detected_technologies,
        'categories': categories,
        'summary': {
            'total_detected': len(detected_technologies),
            'cms_count': len(categories['cms']),
            'framework_count': len(categories['frameworks']),
            'library_count': len(categories['libraries']),
            'vulnerability_count': vulnerability_count,
            'duration': duration
        }
    }

