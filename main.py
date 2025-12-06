#!/usr/bin/env python3
"""
VDP Scanner v2.0 - Enterprise Edition
Features:
 - Token-bucket rate limiting + concurrency
 - Playwright-based DOM XSS detection (headless browser)
 - Crawler + parameter discovery (forms + URL params)
 - Parallel XSS, SQLi (error + boolean), open-redirect probing with throttling
 - DNS + HTTP subdomain takeover detection (CNAME + provider signatures)
 - OpenAPI/Swagger detection and basic fuzzing
 - HTML report generation (optional PDF via pdfkit/wkhtmltopdf)
 - CLI flags to control modules and behavior
Author: Security Researcher (patched)
Version: 2.0
Note: Only run against targets you are authorized to test.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import traceback
from collections import defaultdict
from copy import deepcopy
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, parse_qs, urlencode

# External libs - optional
try:
    import requests
except Exception:
    print("Please install requests: pip install requests")
    raise SystemExit(1)

# Playwright (sync API)
try:
    from playwright.sync_api import sync_playwright, TimeoutError as PlaywrightTimeoutError
    PLAYWRIGHT_AVAILABLE = True
except Exception:
    PLAYWRIGHT_AVAILABLE = False

# DNS resolver (optional)
try:
    import dns.resolver
    DNSPY_AVAILABLE = True
except Exception:
    DNSPY_AVAILABLE = False

# PDF generation (optional)
try:
    import pdfkit
    PDFKIT_AVAILABLE = True
except Exception:
    PDFKIT_AVAILABLE = False

# Terminal colors
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

# Basic token bucket rate limiter
class TokenBucket:
    def __init__(self, rate: float, capacity: Optional[float] = None):
        self.rate = max(0.0001, float(rate))
        self.capacity = capacity if capacity is not None else self.rate
        self._tokens = self.capacity
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self):
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self._last
                self._last = now
                self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
                if self._tokens >= 1:
                    self._tokens -= 1
                    return
                needed = 1 - self._tokens
                wait = needed / self.rate
            time.sleep(wait)

# Utility functions
def safe_print(level: str, msg: str):
    ts = datetime.now().strftime("%H:%M:%S")
    color = Colors.OKBLUE
    if level == "INFO":
        color = Colors.OKBLUE
    elif level == "SUCCESS":
        color = Colors.OKGREEN
    elif level == "WARNING":
        color = Colors.WARNING
    elif level == "VULN":
        color = Colors.FAIL
    print(f"{color}[{ts}] [{level}]{Colors.ENDC} {msg}")

# Detection signatures for subdomain takeover providers (HTTP body evidence)
TAKEOVER_SIGNATURES = {
    'github': ("There isn't a GitHub Pages site here.",  "github.io"),
    'heroku': ("No such app", "herokuapp.com"),
    'aws_s3': ("NoSuchBucket", "s3.amazonaws.com"),
    'azure': ("The resource you are looking for has been removed", "azurewebsites.net"),
    'netlify': ("No such site", "netlify.app"),
    'fastly': ("Fastly error: unknown domain", "fastly.net"),
}

# XSS & SQLi payloads
XSS_PAYLOADS = [
    '<script>alert(1)</script>',
    '"><script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
]
SQL_ERROR_PAYLOADS = ["'", "\"", "' OR '1'='1", "1' OR '1'='1' --", "' UNION SELECT NULL--"]
SQL_BOOLEAN_TRUE = ["1 OR 1=1", "1' OR '1'='1"]
SQL_BOOLEAN_FALSE = ["1 AND 1=0", "1' AND '1'='0"]

# Core scanner class
class VDPScannerV2:
    def __init__(
        self,
        target: str,
        rate: int = 5,
        concurrency: int = 8,
        insecure: bool = False,
        output: Optional[str] = None,
        enable_dom: bool = True,
        enable_crawl: bool = True,
        enable_takeover_dns: bool = True,
        enable_api_fuzz: bool = True,
        enable_pdf: bool = False,
        only_tests: Optional[List[str]] = None
    ):
        self.target = target.rstrip('/')
        self.parsed = urlparse(self.target)
        self.rate = max(1, int(rate))
        self.concurrency = max(1, int(concurrency))
        self.insecure = bool(insecure)
        self.output = output or f"vdp_v2_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        self.enable_dom = enable_dom
        self.enable_crawl = enable_crawl
        self.enable_takeover_dns = enable_takeover_dns
        self.enable_api_fuzz = enable_api_fuzz
        self.enable_pdf = enable_pdf
        self.only_tests = only_tests or []

        # HTTP session
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'VDP-Scanner-v2/1.0 (Responsible Disclosure)'})
        self.session.verify = not self.insecure
        self.session.trust_env = False

        # Rate limiter
        self.bucket = TokenBucket(rate=self.rate, capacity=self.rate)

        # results
        self.results = {
            'target': self.target,
            'scan_started': datetime.now().isoformat(),
            'scan_finished': None,
            'vulnerabilities': [],
            'findings': [],
            'meta': {
                'rate': self.rate,
                'concurrency': self.concurrency,
                'insecure': self.insecure,
            }
        }
        self._lock = threading.Lock()

        # discovered data
        self.discovered_urls: Set[str] = set([self.target])
        self.discovered_params: Dict[str, Set[str]] = defaultdict(set)  # url -> param names
        self.crawled: Set[str] = set()

        # Playwright context will be set when DOM engine runs
        self.playwright = None
        self.browser = None

    # ------------------------- Logging -------------------------
    def log(self, level: str, msg: str):
        safe_print(level, msg)

    # ------------------------- Request wrapper -------------------------
    def rate_request(self, method: str, url: str, **kwargs):
        self.bucket.acquire()
        kwargs.setdefault('timeout', 12)
        kwargs.setdefault('verify', not self.insecure)
        try:
            resp = self.session.request(method, url, **kwargs)
            return resp
        except requests.exceptions.SSLError as e:
            self.log("WARNING", f"SSL error for {url}: {e}")
            return None
        except requests.exceptions.RequestException as e:
            self.log("ERROR", f"Request error {url}: {e}")
            return None
        except Exception as e:
            self.log("ERROR", f"Unexpected request error {url}: {e}")
            return None

    # ------------------------- Crawler & param discovery -------------------------
    def discover_links_and_params(self, base_url: str, max_depth: int = 2):
        """Simple BFS crawler - collects links and form input names"""
        self.log("INFO", f"Starting crawl from {base_url} (depth {max_depth})")
        q = [(base_url, 0)]
        while q:
            url, depth = q.pop(0)
            if url in self.crawled or depth > max_depth:
                continue
            self.crawled.add(url)
            try:
                resp = self.rate_request("GET", url)
                if not resp:
                    continue
                text = resp.text
                # extract anchors
                for m in re.findall(r'href=["\'](.*?)["\']', text, re.IGNORECASE):
                    full = urljoin(url, m.split('#')[0])
                    if full.startswith(self.parsed.scheme + '://' + self.parsed.netloc):
                        if full not in self.discovered_urls:
                            self.discovered_urls.add(full)
                            if depth + 1 <= max_depth:
                                q.append((full, depth + 1))
                # extract forms (basic)
                for form_html in re.findall(r'(<form.*?>.*?</form>)', text, re.IGNORECASE | re.DOTALL):
                    for name in re.findall(r'name=["\'](.*?)["\']', form_html, re.IGNORECASE):
                        self.discovered_params[url].add(name)
                # extract URL query params
                parsed_q = urlparse(url)
                if parsed_q.query:
                    for k in parse_qs(parsed_q.query).keys():
                        self.discovered_params[url].add(k)
            except Exception as e:
                self.log("ERROR", f"Crawl error for {url}: {e}")

        self.log("INFO", f"Discovery complete: {len(self.discovered_urls)} URLs, params on {len(self.discovered_params)} pages")

    # ------------------------- Playwright DOM XSS -------------------------
    def start_playwright(self):
        if not PLAYWRIGHT_AVAILABLE:
            self.log("ERROR", "Playwright not available. Install: pip install playwright && playwright install")
            return False
        self.playwright = sync_playwright().start()
        try:
            # launch Chromium headless
            self.browser = self.playwright.chromium.launch(headless=True, args=['--no-sandbox'])
            self.log("INFO", "Playwright browser launched")
            return True
        except Exception as e:
            self.log("ERROR", f"Failed to launch Playwright browser: {e}")
            return False

    def stop_playwright(self):
        try:
            if self.browser:
                self.browser.close()
            if self.playwright:
                self.playwright.stop()
            self.log("INFO", "Stopped Playwright")
        except Exception:
            pass

    def _dom_xss_instrumentation_js(self, payload: str) -> str:
        """
        JavaScript instrumentation injected into every page before scripts execute.
        Hooks DOM sinks + uses MutationObserver to detect payload injections.
        """
        # escape JS string safely
        payload_js = payload.replace("\\", "\\\\").replace("'", "\\'")
        encoded = payload.encode().hex()

        js_code = """
        (function() {
            const PAYLOAD = '%s';
            const PAYLOAD_HEX = '%s';

            function report(msg) {
                console.log("[DOMXSS] " + msg);
            }

            // --- Hook dangerous sinks ---

            const innerHTMLDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
            Object.defineProperty(Element.prototype, 'innerHTML', {
                set: function(value) {
                    try {
                        if (typeof value === 'string' && (value.includes(PAYLOAD) || value.includes(PAYLOAD_HEX))) {
                            report("innerHTML sink injection");
                        }
                    } catch(e) {}
                    return innerHTMLDesc.set.call(this, value);
                },
                get: function() { return innerHTMLDesc.get.call(this); }
            });

            const outerHTMLDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'outerHTML');
            Object.defineProperty(Element.prototype, 'outerHTML', {
                set: function(value) {
                    try {
                        if (typeof value === 'string' && (value.includes(PAYLOAD) || value.includes(PAYLOAD_HEX))) {
                            report("outerHTML sink injection");
                        }
                    } catch(e) {}
                    return outerHTMLDesc.set.call(this, value);
                },
                get: function() { return outerHTMLDesc.get.call(this); }
            });

            // insertAdjacentHTML
            const origInsertAdjacentHTML = Element.prototype.insertAdjacentHTML;
            Element.prototype.insertAdjacentHTML = function(pos, html) {
                try {
                    if (typeof html === 'string' && (html.includes(PAYLOAD) || html.includes(PAYLOAD_HEX))) {
                        report("insertAdjacentHTML injection");
                    }
                } catch(e) {}
                return origInsertAdjacentHTML.call(this, pos, html);
            };

            // document.write
            const origWrite = document.write;
            document.write = function(text) {
                try {
                    if (typeof text === 'string' && (text.includes(PAYLOAD) || text.includes(PAYLOAD_HEX))) {
                        report("document.write injection");
                    }
                } catch(e) {}
                return origWrite.apply(document, arguments);
            };

            // eval, Function constructor
            const origEval = window.eval;
            window.eval = function(str) {
                try {
                    if (typeof str === 'string' && str.includes(PAYLOAD)) {
                        report("eval() execution");
                    }
                } catch(e) {}
                return origEval(str);
            };

            const OrigFunction = Function;
            window.Function = function() {
                const args = Array.from(arguments);
                const body = args[args.length - 1];
                try {
                    if (typeof body === 'string' && body.includes(PAYLOAD)) {
                        report("Function constructor XSS");
                    }
                } catch(e) {}
                return OrigFunction.apply(this, arguments);
            }

            // MutationObserver to detect DOM insertions of payload
            const observer = new MutationObserver(mutations => {
                for (const m of mutations) {
                    if (m.addedNodes) {
                        m.addedNodes.forEach(node => {
                            try {
                                const html = node.outerHTML || node.textContent || "";
                                if (html.includes(PAYLOAD) || html.includes(PAYLOAD_HEX)) {
                                    report("DOM mutation payload injection");
                                }
                            } catch(e) {}
                        });
                    }
                }
            });
            observer.observe(document.documentElement, { childList: true, subtree: true });

            report("Instrumentation loaded");
        })();
        """
        return js_code % (payload_js, encoded)

    # def dom_xss_worker(self, url: str, param: str, payload: str, timeout: int = 6000) -> Optional[Dict]:
    # #     """Use Playwright to load URL with payload injected into param and observe DOM alert or JS errors"""
    # #     try:
    # #         page = self.browser.new_page()
    # #         attacked = False

    # #         # Prepare URL with parameter
    # #         parsed = urlparse(url)
    # #         qs = parse_qs(parsed.query)
    # #         qs[param] = [payload]
    # #         new_q = urlencode({k: v[0] for k, v in qs.items()}, doseq=False)
    # #         target_url = parsed._replace(query=new_q).geturl()

    # #         # Setup console / dialog listeners
    # #         detected = {'alert': False, 'console_errors': []}

    # #         def on_dialog(dialog):
    # #             detected['alert'] = True
    # #             try:
    # #                 dialog.dismiss()
    # #             except Exception:
    # #                 pass

    # #         page.on("dialog", lambda dialog: on_dialog(dialog))
    # #         page.on("console", lambda msg: detected['console_errors'].append(str(msg)))

    # #         page.goto(target_url, timeout=timeout)
    # #         # Wait a small time for onload/onerror triggers
    # #         page.wait_for_timeout(800)
    # #         page.close()

    # #         if detected['alert'] or any('error' in c.lower() for c in detected['console_errors']):
    # #             result = {
    # #                 'type': 'DOM XSS',
    # #                 'severity': 'High',
    # #                 'url': target_url,
    # #                 'param': param,
    # #                 'payload': payload,
    # #                 'evidence': {
    # #                     'alert': detected['alert'],
    # #                     'console': detected['console_errors'][:5]
    # #                 }
    # #             }
    # #             return result
    # #         return None
    # #     except PlaywrightTimeoutError:
    # #         self.log("INFO", f"Playwright timeout for {url} param {param}")
    # #         return None
    # #     except Exception as e:
    # #         self.log("ERROR", f"Playwright worker error: {e}")
    # #         return None
    #     def dom_xss_worker(self, url: str, param: str, payload: str, timeout: int = 8000) -> Optional[Dict]:
    #     """
    #     Enhanced DOM-XSS worker using:
    #     - Sink hooking
    #     - MutationObserver
    #     - Dialog interception
    #     - Console event detection
    #     """
    #     try:
    #         page = self.browser.new_page()

    #         # --- Inject instrumentation BEFORE any scripts run ---
    #         page.add_init_script(self._dom_xss_instrumentation_js(payload))

    #         detected = {
    #             'alert': False,
    #             'dom_sink': False,
    #             'console_hits': []
    #         }

    #         # detect alert()
    #         def on_dialog(dialog):
    #             detected['alert'] = True
    #             try:
    #                 dialog.dismiss()
    #             except:
    #                 pass

    #         page.on("dialog", on_dialog)

    #         # detect console logs from instrumentation
    #         def on_console(msg):
    #             text = msg.text()
    #             if "[DOMXSS]" in text:
    #                 detected['dom_sink'] = True
    #                 detected['console_hits'].append(text)

    #         page.on("console", on_console)

    #         # Build attack URL
    #         parsed = urlparse(url)
    #         qs = parse_qs(parsed.query)
    #         qs[param] = [payload]
    #         new_q = urlencode({k: v[0] for k, v in qs.items()}, doseq=False)
    #         attack_url = parsed._replace(query=new_q).geturl()

    #         # Navigate
    #         page.goto(attack_url, timeout=timeout)
    #         page.wait_for_load_state("domcontentloaded")
    #         page.wait_for_timeout(1500)  # allow JS to execute asynchronously

    #         page.close()

    #         # Evaluate results
    #         if detected['alert'] or detected['dom_sink']:
    #             return {
    #                 'type': 'DOM XSS',
    #                 'severity': 'High',
    #                 'url': attack_url,
    #                 'param': param,
    #                 'payload': payload,
    #                 'evidence': detected
    #             }

    #         return None

    #     except Exception as e:
    #         self.log("ERROR", f"DOM worker error: {e}")
    #         return None

    def run_dom_xss(self):
        if not PLAYWRIGHT_AVAILABLE:
            self.log("WARNING", "Playwright not installed — skipping DOM XSS")
            return
        started = self.start_playwright()
        if not started:
            return

        # Build a list of jobs: use discovered_urls + discovered_params; if none, use root and params
        jobs = []
        if self.discovered_params:
            for u, params in self.discovered_params.items():
                for p in params:
                    for payload in XSS_PAYLOADS:
                        jobs.append((u, p, payload))
        else:
            # try query params on root (if any)
            parsed = urlparse(self.target)
            if parsed.query:
                for k in parse_qs(parsed.query).keys():
                    for payload in XSS_PAYLOADS:
                        jobs.append((self.target, k, payload))

        if not jobs:
            self.log("INFO", "No discovered params to test for DOM XSS")
            self.stop_playwright()
            return

        self.log("INFO", f"Running DOM XSS jobs: {len(jobs)} (concurrency {self.concurrency})")

        # Use ThreadPoolExecutor (Playwright is thread-safe when new page per thread within same browser)
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            futures = [ex.submit(self.dom_xss_job_wrapper, j) for j in jobs]
            for f in concurrent.futures.as_completed(futures):
                res = f.result()
                if res:
                    results.append(res)
                    with self._lock:
                        self.results['vulnerabilities'].append(res)

        self.log("INFO", f"DOM XSS done: {len(results)} potential issues")
        self.stop_playwright()

    def dom_xss_job_wrapper(self, job):
        u, p, payload = job
        # ensure rate limiting per job
        self.bucket.acquire()
        return self.dom_xss_worker(u, p, payload)

    # ------------------------- Parallel probing for reflected XSS, SQLi, OpenRedirect -------------------------
    def parallel_reflected_xss(self):
        self.log("INFO", "Running parallel reflected XSS (non-DOM)")

        tasks = []
        for url in list(self.discovered_urls):
            # try discovered params for each URL
            parsed = urlparse(url)
            base_qs = parse_qs(parsed.query)
            for param in (list(base_qs.keys()) + list(self.discovered_params.get(url, []))):
                for payload in XSS_PAYLOADS:
                    tasks.append((url, param, payload))

        def worker(url, param, payload):
            # construct test url
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            qs[param] = [payload]
            new_q = urlencode({k: v[0] for k, v in qs.items()}, doseq=False)
            test_url = parsed._replace(query=new_q).geturl()
            self.bucket.acquire()
            resp = self.rate_request("GET", test_url)
            if resp and payload in resp.text:
                v = {
                    'type': 'Reflected XSS',
                    'severity': 'High',
                    'url': test_url,
                    'param': param,
                    'payload': payload
                }
                with self._lock:
                    self.results['vulnerabilities'].append(v)
                self.log("VULN", f"Reflected XSS -> {test_url}")
                return True
            return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            futures = [ex.submit(worker, u, p, payload) for (u, p, payload) in tasks]
            concurrent.futures.wait(futures)

    def parallel_sql_injection(self):
        self.log("INFO", "Running parallel SQLi probes")

        tasks = []
        for url in self.discovered_urls:
            parsed = urlparse(url)
            base_qs = parse_qs(parsed.query)
            for param in (list(base_qs.keys()) + list(self.discovered_params.get(url, []))):
                for payload in SQL_ERROR_PAYLOADS:
                    tasks.append((url, param, payload, "error"))
                # This check is very prone to false positives, consider refining or removing
                # for payload in SQL_BOOLEAN_TRUE + SQL_BOOLEAN_FALSE:
                #     tasks.append((url, param, payload, "boolean"))

        # baseline for boolean tests
        baseline_lengths = {}
        for url in list(self.discovered_urls)[:10]:
            self.bucket.acquire()
            resp = self.rate_request("GET", url)
            baseline_lengths[url] = len(resp.text) if resp else 0

        def worker(url, param, payload, mode):
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            qs[param] = [payload]
            new_q = urlencode({k: v[0] for k, v in qs.items()}, doseq=False)
            test_url = parsed._replace(query=new_q).geturl()
            self.bucket.acquire()
            resp = self.rate_request("GET", test_url)
            if not resp:
                return False
            text = resp.text.lower()
            if mode == "error":
                for pat in ['sql syntax', 'mysql', 'postgresql', 'ora-', 'sqlite', 'syntax error', 'unclosed', 'quoted string']:
                    if pat in text:
                        v = {'type': 'SQL Injection (error-based)', 'severity': 'Critical', 'url': test_url, 'param': param, 'payload': payload}
                        with self._lock:
                            self.results['vulnerabilities'].append(v)
                        self.log("VULN", f"SQLi error-based -> {test_url}")
                        return True
            else:  # boolean
                base = baseline_lengths.get(url, 0)
                if base == 0:
                    return False
                if abs(len(text) - base) > (base * 0.10):  # 10% diff heuristic
                    v = {'type': 'SQL Injection (boolean-based)', 'severity': 'High', 'url': test_url, 'param': param, 'payload': payload}
                    with self._lock:
                        self.results['vulnerabilities'].append(v)
                    self.log("VULN", f"SQLi boolean-based -> {test_url}")
                    return True
            return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            futures = [ex.submit(worker, u, p, payload, mode) for (u, p, payload, mode) in tasks]
            concurrent.futures.wait(futures)

    def parallel_open_redirect(self):
        self.log("INFO", "Running parallel open redirect probes")
        redirect_params = ['url', 'redirect', 'return', 'next', 'continue', 'dest', 'destination']
        payloads = ['https://evil.com', '//evil.com', '///evil.com']

        tasks = []
        for url in list(self.discovered_urls):
            for param in redirect_params:
                for payload in payloads:
                    tasks.append((url, param, payload))

        def worker(url, param, payload):
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            qs[param] = [payload]
            new_q = urlencode({k: v[0] for k, v in qs.items()}, doseq=False)
            test_url = parsed._replace(query=new_q).geturl()
            self.bucket.acquire()
            resp = self.rate_request("GET", test_url, allow_redirects=False)
            if resp and resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get('Location', '')
                if 'evil.com' in loc:
                    v = {'type': 'Open Redirect', 'severity': 'Medium', 'url': test_url, 'param': param, 'payload': payload, 'location': loc}
                    with self._lock:
                        self.results['vulnerabilities'].append(v)
                    self.log("VULN", f"Open Redirect -> {test_url}")
                    return True
            return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as ex:
            futures = [ex.submit(worker, u, p, payload) for (u, p, payload) in tasks]
            concurrent.futures.wait(futures)

    # ------------------------- Subdomain takeover (DNS + HTTP) -------------------------
    def dns_lookup(self, hostname: str) -> Dict:
        """Return A, CNAME records using dnspython if available, else socket.gethostbyname_ex for A"""
        res = {'a': [], 'cname': []}
        try:
            if DNSPY_AVAILABLE:
                answers = dns.resolver.resolve(hostname, 'A', raise_on_no_answer=False)
                if answers:
                    res['a'] = [str(r) for r in answers]
                try:
                    cn = dns.resolver.resolve(hostname, 'CNAME', raise_on_no_answer=False)
                    if cn:
                        res['cname'] = [str(r.target).rstrip('.') for r in cn]
                except Exception:
                    pass
            else:
                # fallback to socket
                try:
                    names = socket.gethostbyname_ex(hostname)
                    res['a'] = names[2]
                except Exception:
                    pass
        except Exception as e:
            self.log("ERROR", f"DNS lookup failed for {hostname}: {e}")
        return res

    def check_takeover_http(self, url: str):
        """Fetch URL and check body for known provider takeover signatures"""
        self.bucket.acquire()
        resp = self.rate_request("GET", url)
        if not resp:
            return None
        body = resp.text.lower()
        findings = []
        for name, (sig, domain_hint) in TAKEOVER_SIGNATURES.items():
            if sig.lower() in body:
                findings.append({'service': name, 'signature': sig, 'url': url})
        return findings

    def run_subdomain_takeover_checks(self):
        """Check main host and discovered URLs' hostnames"""
        self.log("INFO", "Running subdomain takeover checks (DNS + HTTP signatures)")
        hostnames = set()
        hostnames.add(self.parsed.netloc)
        for u in self.discovered_urls:
            hn = urlparse(u).netloc
            hostnames.add(hn)
        reported = []
        for hn in hostnames:
            dns_info = self.dns_lookup(hn)
            with self._lock:
                self.results['findings'].append({'type': 'dns_info', 'hostname': hn, 'dns': dns_info})
            # CNAME checks
            for cname in dns_info.get('cname', []):
                # fingerprint provider by cname content
                for name, (_, hint) in TAKEOVER_SIGNATURES.items():
                    if hint in cname:
                        self.log("WARNING", f"CNAME points to {cname} which may indicate {name} takeover risk")
                        with self._lock:
                            self.results['vulnerabilities'].append({'type': 'Potential Subdomain Takeover (CNAME)', 'severity': 'High', 'hostname': hn, 'cname': cname, 'provider': name})
                        reported.append(hn)
            # HTTP body signature check
            url = f"{self.parsed.scheme}://{hn}"
            findings = self.check_takeover_http(url)
            if findings:
                for f in findings:
                    with self._lock:
                        self.results['vulnerabilities'].append({'type': 'Subdomain Takeover (HTTP signature)', 'severity': 'High', 'hostname': hn, 'evidence': f})
                    reported.append(hn)
        self.log("INFO", f"Subdomain takeover checks done. Potential issues: {len(reported)}")

    # ------------------------- OpenAPI detection + basic fuzzing -------------------------
    def discover_openapi(self):
        """Try common swagger/openapi endpoints and content-type checks"""
        self.log("INFO", "Searching for OpenAPI/Swagger definitions")
        candidates = [
            "/swagger.json", "/v2/swagger.json", "/api-docs", "/openapi.json",
            "/swagger/v1/swagger.json", "/api/swagger.json", "/swagger.json?format=json"
        ]
        found = []
        for path in candidates:
            url = urljoin(self.target, path)
            self.bucket.acquire()
            resp = self.rate_request("GET", url)
            if resp and resp.status_code in (200,):
                ctype = resp.headers.get('Content-Type', '')
                if 'json' in ctype or resp.text.strip().startswith('{'):
                    try:
                        spec = resp.json()
                        found.append({'url': url, 'spec': spec})
                        self.log("SUCCESS", f"Found OpenAPI at {url}")
                    except Exception:
                        continue
        # Attempt to detect Swagger UI index pages linking to JSON
        for u in list(self.discovered_urls):
            self.bucket.acquire()
            resp = self.rate_request("GET", u)
            if not resp:
                continue
            for m in re.findall(r'(?i)(?:href|src)=["\']([^"\']*swagger[^"\']*\.json)["\']', resp.text):
                full = urljoin(u, m)
                self.bucket.acquire()
                r2 = self.rate_request("GET", full)
                try:
                    if r2 and r2.status_code == 200 and 'json' in r2.headers.get('Content-Type', ''):
                        found.append({'url': full, 'spec': r2.json()})
                        self.log("SUCCESS", f"Found OpenAPI at {full}")
                except Exception:
                    continue
        if found:
            with self._lock:
                self.results['findings'].append({'type': 'openapi_found', 'items': [f['url'] for f in found]})
        return found

    def basic_openapi_fuzz(self, spec: Dict):
        """Basic fuzz: for every path+method, send a small set of payloads to parameters with interesting values"""
        self.log("INFO", "Starting basic OpenAPI fuzzing (non-exhaustive)")
        paths = spec.get('paths', {})
        for path, methods in paths.items():
            for method, meta in methods.items():
                method_up = method.upper()
                # build path params & query params
                # This is intentionally shallow: replace {param} with '1' or 'test' and send a couple payloads
                sample_path = path
                for pname, pmeta in (meta.get('parameters') or []):
                    if pmeta.get('in') == 'path':
                        sample_path = sample_path.replace("{" + pname + "}", "1")
                url = urljoin(self.target, sample_path.lstrip('/'))
                # send a few requests with test payloads
                for payload in ["test", "<script>alert(1)</script>", "' OR '1'='1"]:
                    self.bucket.acquire()
                    try:
                        if method_up in ("GET", "DELETE"):
                            r = self.rate_request(method_up, url, params={'test': payload})
                        else:
                            r = self.rate_request(method_up, url, json={'test': payload})
                        if r and r.status_code >= 500:
                            with self._lock:
                                self.results['vulnerabilities'].append({'type': 'API Fuzz Crash', 'severity': 'High', 'path': path, 'method': method_up, 'payload': payload, 'status': r.status_code})
                            self.log("VULN", f"API crash -> {method_up} {url} (status {r.status_code})")
                    except Exception:
                        continue

    # ------------------------- Reporting -------------------------
    def generate_html_report(self, html_path: str):
        """Generate a single-file HTML report (basic)"""
        self.log("INFO", f"Generating HTML report: {html_path}")
        title = f"VDP Scanner v2 Report - {self.target}"
        vulnerabilities = deepcopy(self.results.get('vulnerabilities', []))
        findings = deepcopy(self.results.get('findings', []))
        meta = deepcopy(self.results.get('meta', {}))
        started = self.results.get('scan_started')
        finished = self.results.get('scan_finished') or datetime.now().isoformat()

        rows_vuln = ""
        for i, v in enumerate(vulnerabilities, 1):
            rows_vuln += f"<h4>{i}. {v.get('type')} [{v.get('severity')}]</h4><pre>{json.dumps(v, indent=2)}</pre>"

        rows_find = ""
        for i, f in enumerate(findings, 1):
            rows_find += f"<h4>{i}. {f.get('type')}</h4><pre>{json.dumps(f, indent=2)}</pre>"

        html = f"""
        <!doctype html>
        <html>
        <head>
          <meta charset="utf-8"/>
          <title>{title}</title>
          <style>
            body {{ font-family: Arial, sans-serif; margin: 20px; }}
            h1 {{ color: #2b6cb0; }}
            pre {{ background:#f6f8fa; padding:10px; border-radius:6px; overflow:auto; }}
            .meta {{ margin-bottom:20px; }}
          </style>
        </head>
        <body>
          <h1>{title}</h1>
          <div class="meta">
            <b>Target:</b> {self.target}<br/>
            <b>Scan Started:</b> {started}<br/>
            <b>Scan Finished:</b> {finished}<br/>
            <b>Meta:</b> <pre>{json.dumps(meta, indent=2)}</pre>
          </div>
          <h2>Vulnerabilities ({len(vulnerabilities)})</h2>
          {rows_vuln or '<p>No vulnerabilities found.</p>'}
          <h2>Findings ({len(findings)})</h2>
          {rows_find or '<p>No additional findings.</p>'}
        </body>
        </html>
        """
        with open(html_path, 'w', encoding='utf-8') as f:
            f.write(html)
        return html_path

    def convert_html_to_pdf(self, html_path: str, pdf_path: str):
        if not PDFKIT_AVAILABLE:
            self.log("WARNING", "pdfkit not available. Install pip install pdfkit and wkhtmltopdf in your system to enable PDF output.")
            return False
        try:
            pdfkit.from_file(html_path, pdf_path)
            self.log("SUCCESS", f"PDF report generated: {pdf_path}")
            return True
        except Exception as e:
            self.log("ERROR", f"Failed to generate PDF: {e}")
            return False

    # ------------------------- Orchestration -------------------------
    def run(self):
        self.log("INFO", f"Starting VDP Scanner v2 on {self.target}")
        # Validate scheme
        if self.parsed.scheme not in ('http', 'https'):
            self.log("ERROR", "Target URL must start with http:// or https://")
            return

        try:
            # 1. Crawl & discovery (unless skipped)
            if not self.only_tests or 'crawl' in self.only_tests or 'all' in self.only_tests:
                if self.enable_crawl:
                    self.discover_links_and_params(self.target, max_depth=2)
                else:
                    self.log("INFO", "Crawl disabled by flags")
            # 2. DOM XSS (Playwright)
            if self.enable_dom and (not self.only_tests or 'dom' in self.only_tests or 'all' in self.only_tests):
                try:
                    self.run_dom_xss()
                except Exception as e:
                    self.log("ERROR", f"DOM XSS run failed: {e}\n{traceback.format_exc()}")
            # 3. Parallel non-DOM tests (XSS, SQLi, Open Redirect)
            if not self.only_tests or 'xss' in self.only_tests or 'all' in self.only_tests:
                self.parallel_reflected_xss()
            if not self.only_tests or 'sqli' in self.only_tests or 'all' in self.only_tests:
                self.parallel_sql_injection()
            if not self.only_tests or 'redirect' in self.only_tests or 'all' in self.only_tests:
                self.parallel_open_redirect()
            # 4. Subdomain takeover checks
            if self.enable_takeover_dns and (not self.only_tests or 'takeover' in self.only_tests or 'all' in self.only_tests):
                self.run_subdomain_takeover_checks()
            # 5. OpenAPI discovery + basic fuzz
            if self.enable_api_fuzz and (not self.only_tests or 'api' in self.only_tests or 'all' in self.only_tests):
                specs = self.discover_openapi()
                for s in specs:
                    try:
                        self.basic_openapi_fuzz(s.get('spec', {}))
                    except Exception as e:
                        self.log("ERROR", f"OpenAPI fuzz failed for {s.get('url')}: {e}")
            # done
            self.results['scan_finished'] = datetime.now().isoformat()
            # Save JSON report
            try:
                with open(self.output, 'w', encoding='utf-8') as f:
                    json.dump(self.results, f, indent=2)
                self.log("SUCCESS", f"JSON report saved to {self.output}")
            except Exception as e:
                self.log("ERROR", f"Failed to write JSON report: {e}")

            # HTML + optional PDF
            html_path = self.output.rsplit('.', 1)[0] + '.html'
            self.generate_html_report(html_path)
            if self.enable_pdf:
                pdf_path = self.output.rsplit('.', 1)[0] + '.pdf'
                self.convert_html_to_pdf(html_path, pdf_path)

            self.log("SUCCESS", "Scan finished")
        finally:
            # cleanup Playwright if running
            try:
                self.stop_playwright()
            except Exception:
                pass

# ------------------------- CLI -------------------------
def parse_args():
    parser = argparse.ArgumentParser(description="VDP Scanner v2.0 - Playwright DOM XSS, crawler, takeover, OpenAPI fuzz")
    parser.add_argument('-u', '--url', required=True, help='Target URL (http/https)')
    parser.add_argument('-r', '--rate', type=int, default=5, help='Requests per second (token bucket rate)')
    parser.add_argument('-c', '--concurrency', type=int, default=8, help='Concurrency for worker pools')
    parser.add_argument('--insecure', action='store_true', help='Disable TLS verification (use only if authorized)')
    parser.add_argument('--no-dom', dest='dom', action='store_false', help='Disable Playwright DOM XSS module')
    parser.add_argument('--no-crawl', dest='crawl', action='store_false', help='Disable crawler/discovery')
    parser.add_argument('--no-takeover-dns', dest='takeover_dns', action='store_false', help='Disable DNS-based takeover checks')
    parser.add_argument('--no-api-fuzz', dest='api_fuzz', action='store_false', help='Disable OpenAPI discovery + fuzz')
    parser.add_argument('--pdf', action='store_true', help='Attempt to produce PDF report (requires pdfkit + wkhtmltopdf)')
    parser.add_argument('--output', type=str, default=None, help='Output JSON file path')
    parser.add_argument('--only', type=str, default=None, help='Comma-separated subset of tests to run: crawl,dom,xss,sqli,redirect,takeover,api,all')
    return parser.parse_args()

def main():
    args = parse_args()
    only_list = None
    if args.only:
        only_list = [s.strip().lower() for s in args.only.split(',') if s.strip()]
    scanner = VDPScannerV2(
        target=args.url,
        rate=args.rate,
        concurrency=args.concurrency,
        insecure=args.insecure,
        output=args.output,
        enable_dom=args.dom,
        enable_crawl=args.crawl,
        enable_takeover_dns=args.takeover_dns,
        enable_api_fuzz=args.api_fuzz,
        enable_pdf=args.pdf,
        only_tests=only_list
    )
    # Quick dependency checks & user guidance
    if scanner.enable_dom and not PLAYWRIGHT_AVAILABLE:
        print(Colors.WARNING + "Playwright not installed. Install with:\n  pip install playwright\n  playwright install" + Colors.ENDC)
        proceed = input("Continue without DOM module? (y/N): ").strip().lower()
        if proceed != 'y':
            sys.exit(0)
        scanner.enable_dom = False

    if scanner.enable_takeover_dns and not DNSPY_AVAILABLE:
        safe_print("WARNING", "dns.resolver (dnspython) not installed. DNS checks will fall back to socket where possible. Install dnspython for better checks: pip install dnspython")

    if scanner.enable_pdf and not PDFKIT_AVAILABLE:
        safe_print("WARNING", "pdfkit not installed or wkhtmltopdf missing. PDF export will be skipped or may fail. Install pdfkit and wkhtmltopdf if you need PDFs.")

    scanner.run()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted by user")
        sys.exit(0)
