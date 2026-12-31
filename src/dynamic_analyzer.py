"""
AmanQR - Dynamic Analyzer v2 (Enhanced)
"""
import os
import json
import ipaddress
import socket
import asyncio
import base64
import time
from urllib.parse import urlparse
from datetime import datetime
from collections import defaultdict

from playwright.async_api import async_playwright


QUARANTINE_DIR = '/kaggle/working/amanqr/quarantine'
os.makedirs(QUARANTINE_DIR, exist_ok=True)

_RATE_LIMIT = defaultdict(list)
RATE_LIMIT_MAX = 10
RATE_LIMIT_WINDOW = 60


def is_safe_url(url):
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https'):
            return False, f"Blocked scheme: {parsed.scheme}", None
        domain = parsed.hostname
        if not domain:
            return False, "No hostname", None
        if domain in ('localhost', '127.0.0.1', '0.0.0.0', '[::1]', '::1'):
            return False, f"Blocked hostname: {domain}", None
        try:
            ip = socket.gethostbyname(domain)
        except socket.gaierror:
            return False, f"Cannot resolve: {domain}", None
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private:
            return False, f"Private IP: {ip}", ip
        if ip_obj.is_loopback:
            return False, f"Loopback: {ip}", ip
        if ip_obj.is_link_local:
            return False, f"Link-local: {ip}", ip
        if ip_obj.is_reserved:
            return False, f"Reserved: {ip}", ip
        if ip_obj.is_multicast:
            return False, f"Multicast: {ip}", ip
        if ip in ('169.254.169.254', 'fd00:ec2::254'):
            return False, f"Cloud metadata: {ip}", ip
        return True, "OK", ip
    except Exception as e:
        return False, f"Error: {str(e)}", None


def check_rate_limit(client_id='default'):
    now = time.time()
    _RATE_LIMIT[client_id] = [t for t in _RATE_LIMIT[client_id] if now - t < RATE_LIMIT_WINDOW]
    if len(_RATE_LIMIT[client_id]) >= RATE_LIMIT_MAX:
        return False, f"Rate limit exceeded ({RATE_LIMIT_MAX}/{RATE_LIMIT_WINDOW}s)"
    _RATE_LIMIT[client_id].append(now)
    return True, "OK"


async def analyze_dynamic(url, timeout=30000, client_id='default'):
    result = {
        'url': url, 'timestamp': datetime.now().isoformat(),
        'is_safe_to_visit': False, 'ssrf_reason': '', 'ip': None,
        'rate_limit_ok': True, 'rate_limit_reason': '',
        'final_url': url, 'redirects': [], 'requests': [], 'domains': [],
        'forms': [], 'downloads': [], 'cookies': [], 'title': '',
        'screenshot_base64': None, 'screenshot_size': 0,
        'error': None, 'timed_out': False,
        'behavior_score': 0, 'behavior_indicators': [],
    }
    
    rl_ok, rl_reason = check_rate_limit(client_id)
    result['rate_limit_ok'] = rl_ok
    result['rate_limit_reason'] = rl_reason
    if not rl_ok:
        result['error'] = f"Rate limited: {rl_reason}"
        return result
    
    safe, reason, ip = is_safe_url(url)
    result['is_safe_to_visit'] = safe
    result['ssrf_reason'] = reason
    result['ip'] = ip
    
    if not safe:
        result['error'] = f"SSRF blocked: {reason}"
        result['behavior_score'] = 100
        result['behavior_indicators'].append(f"SSRF blocked: {reason}")
        return result
    
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=['--no-sandbox', '--disable-dev-shm-usage'])
            context = await browser.new_context(
                user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                viewport={'width': 1280, 'height': 720},
                ignore_https_errors=True,
            )
            page = await context.new_page()
            
            def on_response(response):
                try:
                    req = response.request
                    if req.resource_type in ('document', 'script', 'xhr', 'fetch'):
                        result['requests'].append({'url': req.url, 'method': req.method, 'status': response.status, 'type': req.resource_type})
                except Exception:
                    pass
            page.on('response', on_response)
            
            def on_download(download):
                try:
                    result['downloads'].append({'url': download.url, 'suggested_filename': download.suggested_filename})
                except Exception:
                    pass
            page.on('download', on_download)
            
            async def route_handler(route):
                req_url = route.request.url
                if req_url.startswith(('http://', 'https://')):
                    safe_req, reason_req, _ = is_safe_url(req_url)
                    if not safe_req:
                        result['behavior_indicators'].append(f"Blocked SSRF: {req_url[:80]}")
                        await route.abort()
                        return
                await route.continue_()
            await page.route('**/*', route_handler)
            
            try:
                response = await page.goto(url, timeout=timeout, wait_until='domcontentloaded')
                await page.wait_for_timeout(3000)
                result['final_url'] = page.url
                result['title'] = await page.title()
                
                if response:
                    req = response.request
                    chain = []
                    while req:
                        chain.append(req.url)
                        req = req.redirected_from
                    result['redirects'] = list(reversed(chain)) if len(chain) > 1 else []
                
                try:
                    forms = await page.evaluate("() => Array.from(document.forms).map(f => ({action: f.action || '', method: f.method || 'GET', inputs: Array.from(f.elements).map(e => ({type: e.type || '', name: e.name || '', placeholder: e.placeholder || ''}))}))")
                    result['forms'] = forms
                except Exception:
                    pass
                
                try:
                    cookies = await context.cookies()
                    result['cookies'] = [{'name': c['name'], 'domain': c['domain'], 'secure': c['secure']} for c in cookies[:20]]
                except Exception:
                    pass
                
                try:
                    screenshot_bytes = await page.screenshot(full_page=False, type='png')
                    result['screenshot_base64'] = base64.b64encode(screenshot_bytes).decode('utf-8')
                    result['screenshot_size'] = len(screenshot_bytes)
                except Exception:
                    pass
                
                domains = set()
                for req in result['requests']:
                    try:
                        d = urlparse(req['url']).hostname
                        if d:
                            domains.add(d)
                    except Exception:
                        pass
                result['domains'] = list(domains)[:30]
            
            except Exception as e:
                err_str = str(e)
                result['error'] = f"Navigation error: {err_str[:200]}"
                if 'Timeout' in err_str or 'timeout' in err_str:
                    result['timed_out'] = True
            
            await browser.close()
    except Exception as e:
        result['error'] = f"Browser error: {str(e)[:200]}"
    
    score = 0
    indicators = []
    if len(result['redirects']) > 3:
        score += 25
        indicators.append(f"Multiple redirects: {len(result['redirects'])}")
    elif len(result['redirects']) > 1:
        score += 10
        indicators.append(f"Redirects: {len(result['redirects'])}")
    if len(result['domains']) > 5:
        score += 15
        indicators.append(f"Many domains: {len(result['domains'])}")
    for form in result['forms']:
        if any(inp.get('type') == 'password' for inp in form.get('inputs', [])):
            score += 30
            indicators.append("Password form detected")
            break
    if len(result['downloads']) > 0:
        score += 40
        indicators.append(f"Downloads: {len(result['downloads'])}")
    title_lower = result['title'].lower()
    for brand in ['paypal', 'apple', 'microsoft', 'google', 'amazon', 'netflix', 'facebook']:
        if brand in title_lower:
            domain = urlparse(result['final_url']).hostname or ''
            if brand not in domain.lower():
                score += 35
                indicators.append(f"Brand '{brand}' in title but not in domain")
                break
    result['behavior_score'] = min(100, score)
    result['behavior_indicators'] = indicators
    return result


def analyze_dynamic_sync(url, timeout=30000, client_id='default'):
    try:
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor() as pool:
            future = pool.submit(asyncio.run, analyze_dynamic(url, timeout, client_id))
            return future.result()
    except Exception as e:
        return {'url': url, 'error': f"Sync wrapper error: {str(e)}", 'behavior_score': 0, 'behavior_indicators': []}
