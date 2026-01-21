import os
import re
import time
import hashlib
import math
import logging
import json
import base64
import yaml
import requests
import socket
import ssl
import whois
import tldextract
import numpy as np
import pandas as pd
import joblib
from datetime import datetime
from urllib.parse import urlparse
from bs4 import BeautifulSoup

# Try importing optional heavy libraries
try:
    import dns.resolver
    import checkdmarc
except ImportError:
    pass

try:
    from oletools.olevba import VBA_Parser
except ImportError:
    pass

from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer

# --- CONFIG LOADER ---
def load_config(config_path="config.yaml"):
    if os.path.exists(config_path):
        with open(config_path, "r") as f:
            return yaml.safe_load(f)
    return {}

CONFIG = load_config()

# --- CONSTANTS ---
MEGATRON_VERSION = "3.1.0"

# --- THREAT INTELLIGENCE ---
class ThreatIntel:
    def __init__(self):
        self.vt_key = CONFIG.get("api_keys", {}).get("virustotal")
        self.gsb_key = CONFIG.get("api_keys", {}).get("google_safe_browsing")
        self.phishtank_key = CONFIG.get("api_keys", {}).get("phishtank")
        
    def check_virustotal_url(self, url):
        if not self.vt_key or self.vt_key == "YOUR_VT_API_KEY":
            return None
        try:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            headers = {"x-apikey": self.vt_key}
            response = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
            if response.status_code == 200:
                stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return stats.get("malicious", 0)
        except Exception as e:
            logging.error(f"VT Check Error: {e}")
        return 0

    def check_phishtank(self, url):
        """
        Check URL against PhishTank API.
        Returns True if URL is flagged as phishing, False otherwise.
        Falls back to local database if API key is not configured.
        """
        # If API key is configured, use PhishTank API
        if self.phishtank_key and self.phishtank_key != "YOUR_PHISHTANK_API_KEY":
            try:
                # PhishTank API endpoint for URL checking
                endpoint = "https://checkurl.phishtank.com/checkurl/"
                params = {
                    "url": url,
                    "app_token": self.phishtank_key,
                    "format": "json"
                }
                response = requests.post(endpoint, data=params, timeout=10)
                if response.status_code == 200:
                    result = response.json()
                    # PhishTank returns in_database=1 if URL is phishing
                    if result.get("in_database") == 1:
                        return True
            except Exception as e:
                logging.warning(f"PhishTank API Check Error: {e}. Falling back to local database.")
        
        # Fallback: Check local database if API fails or no key configured
        db_path = CONFIG.get("blacklists", {}).get("phishtank_db", "phishtank_urls.txt")
        try:
            if not os.path.exists(db_path):
                return False
            with open(db_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line == url:
                        return True
        except Exception:
            return False
        return False

    def check_google_safe_browsing(self, url):
        """
        Check URL against Google Safe Browsing API v4.
        Returns True if URL is flagged as malicious, False otherwise.
        Gracefully handles missing API key or API errors.
        """
        # Validate API key
        if not self.gsb_key or self.gsb_key == "YOUR_GSB_API_KEY":
            return False
        
        try:
            # Google Safe Browsing API v4 endpoint
            endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
            
            # Prepare request headers
            headers = {
                "Content-Type": "application/json",
                "User-Agent": "MEGATRON/3.1.0"
            }
            
            # Prepare request payload
            payload = {
                "client": {
                    "clientId": "MEGATRON",
                    "clientVersion": "3.1.0"
                },
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "PHISHING",
                        "UNWANTED_SOFTWARE"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }
            
            # Make API request with timeout
            response = requests.post(
                f"{endpoint}?key={self.gsb_key}",
                json=payload,
                headers=headers,
                timeout=5
            )
            
            # Check response status
            if response.status_code == 200:
                data = response.json()
                # If there are matches, URL is flagged
                is_flagged = len(data.get("matches", [])) > 0
                if is_flagged:
                    logging.info(f"GSB flagged URL: {url}")
                return is_flagged
            
            elif response.status_code == 400:
                # Bad request - likely malformed URL
                logging.warning(f"GSB API: Bad request for URL {url}")
                return False
            
            elif response.status_code == 401:
                # Invalid API key
                logging.error("GSB API: Invalid API key provided")
                return False
            
            elif response.status_code == 403:
                # Forbidden - quota exceeded
                logging.warning("GSB API: Quota exceeded or forbidden")
                return False
            
            elif response.status_code == 429:
                # Rate limited
                logging.warning("GSB API: Rate limited, skipping check")
                return False
            
            else:
                # Other HTTP errors
                logging.warning(f"GSB API: HTTP {response.status_code}")
                return False
        
        except requests.exceptions.Timeout:
            # Timeout error - gracefully skip
            logging.warning("GSB API: Request timeout (5s), skipping check")
            return False
        
        except requests.exceptions.ConnectionError:
            # Network connectivity issue
            logging.warning("GSB API: Connection error, skipping check")
            return False
        
        except json.JSONDecodeError:
            # Invalid JSON response
            logging.error("GSB API: Invalid JSON response")
            return False
        
        except Exception as e:
            # Catch all other exceptions
            logging.error(f"GSB API Check Error: {str(e)}")
            return False

# --- UTILS ---
def calculate_entropy(text):
    if not text:
        return 0
    entropy = 0
    for x in range(256):
        p_x = float(text.count(chr(x))) / len(text)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

def get_file_hash(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

# --- ANALYSIS ENGINES ---

class EmailAnalyzer:
    def __init__(self):
        self.phishing_keywords = ["urgent", "verify", "account", "suspended", "password", "bank", "security alert", "login"]

    def analyze_headers(self, headers):
        results = {"spf": "Unknown", "dkim": "Unknown", "dmarc": "Unknown", "spoofing": False}
        
        # Simple Spoofing Check
        from_addr = headers.get("From", "")
        return_path = headers.get("Return-Path", "")
        if return_path and from_addr and return_path not in from_addr:
            results["spoofing"] = True
            
        # SPF/DMARC (Simplified via DNS)
        # Real implementation requires parsing the raw email source and IP
        return results

    def extract_urls(self, body):
        soup = BeautifulSoup(body, "html.parser")
        urls = [a['href'] for a in soup.find_all('a', href=True)]
        # Also regex for plain text
        text_urls = re.findall(r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+', body)
        return list(set(urls + text_urls))

    def check_keywords(self, text):
        score = 0
        found = []
        text_lower = text.lower()
        for kw in self.phishing_keywords:
            if kw in text_lower:
                score += 1
                found.append(kw)
        return score, found

class URLAnalyzer:
    def analyze(self, url):
        features = {}
        features['url'] = url
        features['length'] = len(url)
        features['entropy'] = calculate_entropy(url)
        
        parsed = urlparse(url)
        domain = parsed.netloc
        
        # 1. Domain Age
        try:
            w = whois.whois(domain)
            creation_date = w.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            if creation_date:
                age_days = (datetime.now() - creation_date).days
                features['domain_age_days'] = age_days
            else:
                features['domain_age_days'] = 0
        except:
            features['domain_age_days'] = -1 # Unknown

        # 2. IP Host
        try:
            socket.gethostbyname(domain)
            features['is_ip'] = False
        except:
             # Check if domain itself is IP
            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", domain):
                features['is_ip'] = True
            else:
                features['is_ip'] = False

        # 3. HTTPS
        features['https'] = parsed.scheme == 'https'
        
        return features

class AttachmentAnalyzer:
    def analyze(self, file_path):
        results = {}
        base_name = os.path.basename(file_path)
        results['filename'] = base_name
        results['hash'] = get_file_hash(file_path)
        
        ext = os.path.splitext(file_path)[1].lower()
        results['extension'] = ext
        
        # Dangerous Extensions
        dangerous_exts = ['.exe', '.js', '.vbs', '.bat', '.scr', '.jar']
        results['dangerous_ext'] = ext in dangerous_exts
        
        # Double Extension
        results['double_ext'] = base_name.count('.') >= 2
        
        # Macro Check
        results['has_macros'] = False
        if ext in ['.docm', '.xlsm', '.doc', '.xls']:
            try:
                vbaparser = VBA_Parser(file_path)
                if vbaparser.detect_vba_macros():
                    results['has_macros'] = True
                vbaparser.close()
            except:
                pass
                
        return results

# --- ML ENGINE ---
class MLEngine:
    def __init__(self):
        self.model = None
        self.vectorizer = None
        self.load_model()

    def load_model(self):
        try:
            self.model = joblib.load("megatron_ml.pkl")
        except:
            # Create a dummy model if not found (Skeleton Mode)
            self.model = RandomForestClassifier(n_estimators=10)
            # Train on dummy data to avoid errors
            X_dummy = [[10, 0, 1, 0], [50, 1, 0, 1]] # length, is_ip, entropy, has_macro
            y_dummy = [0, 1]
            self.model.fit(X_dummy, y_dummy)
            
    def predict(self, features):
        # features expected: [url_length, is_ip, entropy, has_macro, ...]
        # Map dict features to vector
        vec = [
            features.get('url_len', 0),
            1 if features.get('is_ip', False) else 0,
            features.get('entropy', 0),
            1 if features.get('has_macros', False) else 0
        ]
        return self.model.predict_proba([vec])[0][1]

def clamp_score(score):
    try:
        score = float(score)
    except Exception:
        return 0.0
    if score < 0.0:
        return 0.0
    if score > 1.0:
        return 1.0
    return score


def verdict_from_score(score):
    score = clamp_score(score)
    if score >= 0.90:
        return "CRITICAL"
    if score >= 0.60:
        return "HIGH"
    if score >= 0.35:
        return "MEDIUM"
    return "LOW"


def compute_mitre_mapping(target_type, indicators):
    mitre = set()
    if target_type == "attachment":
        mitre.add("T1566.001")
        mitre.add("T1204.002")
        if indicators.get("sandbox_js_obfuscation") or indicators.get("sandbox_pdf_js"):
            mitre.add("T1059")
        if indicators.get("sandbox_external_post") or indicators.get("sandbox_pdf_launch"):
            mitre.add("T1105")
        if indicators.get("sandbox_password_fields"):
            mitre.add("T1555")
    elif target_type == "url":
        phishing = any(
            indicators.get(k)
            for k in (
                "has_login_keywords",
                "brand_impersonation",
                "is_ip_url",
                "suspicious_tld",
                "no_https",
                "newly_registered",
                "generic_support_domain",
                "punycode",
                "sandbox_url_password_form",
                "sandbox_url_post_external",
                "sandbox_url_auto_download",
            )
        )
        if phishing:
            mitre.add("T1566.002")
        if indicators.get("sandbox_url_password_form"):
            mitre.add("T1555")
        if indicators.get("sandbox_url_auto_download") or indicators.get("sandbox_url_post_external"):
            mitre.add("T1105")
        if indicators.get("sandbox_url_redirects") >= 3:
            mitre.add("T1059")
    elif target_type == "email":
        if indicators.get("has_links"):
            mitre.add("T1566.002")
        mitre.add("T1566.001")
    elif target_type == "text":
        if indicators.get("has_links"):
            mitre.add("T1566.002")
    return sorted(mitre)


def compute_rule_score(indicators):
    score = 0.0

    if indicators.get("known_phish_url"):
        score = max(score, 1.0)
    if indicators.get("double_extension"):
        score = max(score, 0.95)
    if indicators.get("html_attachment"):
        score = max(score, 0.90)
    if indicators.get("dangerous_extension"):
        score = max(score, 0.85)
    if indicators.get("has_macros"):
        score = max(score, 0.85)
    if indicators.get("is_ip_url"):
        score = max(score, 0.40)
    if indicators.get("punycode"):
        score = max(score, 0.55)
    if indicators.get("no_https"):
        score = max(score, 0.25)
    if indicators.get("new_domain"):
        score = max(score, 0.20)
    if indicators.get("has_login_keywords"):
        score = max(score, 0.25)
    if indicators.get("brand_impersonation"):
        score = max(score, 0.45)
    if indicators.get("suspicious_tld"):
        score = max(score, 0.20)
    if indicators.get("generic_support_domain"):
        score = max(score, 0.20)
    if indicators.get("newly_registered"):
        score = max(score, 0.20)

    if indicators.get("no_https") and indicators.get("has_login_keywords") and not indicators.get("is_ip_url") and not indicators.get("brand_impersonation"):
        score = max(score, 0.50)

    keyword_hits = indicators.get("keyword_hits", [])
    if keyword_hits:
        score = max(score, min(0.15 * len(keyword_hits), 0.60))

    return clamp_score(score)


def apply_severity_overrides(indicators):
    target = (indicators.get("target") or "").lower()
    target_type = indicators.get("type")
    ext = (indicators.get("file_extension") or "").lower()
    keyword_hits = indicators.get("keyword_hits", [])

    if any(x in target for x in [".pdf.exe", ".doc.exe", ".html.exe"]):
        return {"score": 1.0, "verdict": "CRITICAL", "reasons": ["Hard override: double-extension executable"]}

    if target_type == "attachment" and ext == ".html":
        return {"score": 0.95, "verdict": "HIGH", "reasons": ["Hard override: HTML attachment"]}

    if indicators.get("dangerous_extension") and keyword_hits:
        return {"score": 1.0, "verdict": "CRITICAL", "reasons": ["Hard override: executable + phishing keywords"]}

    if indicators.get("has_macros") and indicators.get("dangerous_extension"):
        return {"score": 1.0, "verdict": "CRITICAL", "reasons": ["Hard override: macros + executable"]}

    if indicators.get("known_phish_url"):
        return {"score": 1.0, "verdict": "CRITICAL", "reasons": ["Hard override: known phishing URL"]}

    if target_type == "url" and indicators.get("is_ip_url") and indicators.get("login_path"):
        return {"score": 0.85, "verdict": "HIGH", "reasons": ["Hard override: IP-based URL with login path"]}

    if target_type == "url" and indicators.get("brand_impersonation") and indicators.get("has_login_keywords"):
        return {"score": 0.92, "verdict": "CRITICAL", "reasons": ["Hard override: brand impersonation + login keywords"]}

    if target_type == "url":
        if indicators.get("sandbox_url_password_form") and indicators.get("sandbox_url_post_external"):
            return {"score": 0.95, "verdict": "CRITICAL", "reasons": ["Hard override: password form + external POST"]}
        if indicators.get("sandbox_js_obfuscation") and indicators.get("sandbox_url_redirects", 0) >= 3:
            return {"score": 0.80, "verdict": "HIGH", "reasons": ["Hard override: JS obfuscation + redirect chain"]}
        if indicators.get("no_https") and indicators.get("has_login_keywords"):
            return {"score": 0.60, "verdict": "HIGH", "reasons": ["Hard override: login keywords without HTTPS"]}

    if target_type == "attachment":
        if indicators.get("sandbox_macro_autoexec") and indicators.get("sandbox_macro_shell"):
            return {"score": 0.95, "verdict": "CRITICAL", "reasons": ["Hard override: macro autoexec + shell"]}
        if indicators.get("html_attachment") and indicators.get("sandbox_html_forms"):
            return {"score": 0.80, "verdict": "HIGH", "reasons": ["Hard override: HTML attachment with form"]}
        if indicators.get("sandbox_external_post") and indicators.get("sandbox_password_fields"):
            return {"score": 0.95, "verdict": "CRITICAL", "reasons": ["Hard override: password field + external POST"]}

    return None


def extract_iocs(indicators):
    iocs = {
        "urls": [],
        "domains": [],
        "ip_addresses": [],
        "hashes_sha256": [],
        "file_names": [],
        "file_extensions": [],
        "phishing_keywords": [],
    }

    for u in indicators.get("urls", []) or []:
        if u and isinstance(u, str):
            iocs["urls"].append(u)
    for d in indicators.get("domains", []) or []:
        if d and isinstance(d, str):
            iocs["domains"].append(d)
    for ip in indicators.get("ip_addresses", []) or []:
        if ip and isinstance(ip, str):
            iocs["ip_addresses"].append(ip)

    sha256 = indicators.get("sha256")
    if sha256:
        iocs["hashes_sha256"].append(sha256)

    fname = indicators.get("file_name")
    if fname:
        iocs["file_names"].append(fname)

    fext = indicators.get("file_extension")
    if fext:
        iocs["file_extensions"].append(fext)

    for kw in indicators.get("keyword_hits", []) or []:
        if kw and isinstance(kw, str):
            iocs["phishing_keywords"].append(kw)

    for k in list(iocs.keys()):
        iocs[k] = sorted(set(iocs[k]))

    return iocs


def compute_summary(results):
    total = len(results)
    if total == 0:
        return {"total_scanned": 0, "high_risk": 0, "average_score": 0.0}
    high_risk = sum(1 for r in results if r.get("verdict") in ("HIGH", "CRITICAL"))
    avg = sum(float(r.get("score", 0.0) or 0.0) for r in results) / total
    return {"total_scanned": total, "high_risk": high_risk, "average_score": round(clamp_score(avg), 4)}


def generate_report(results, summary=None, report_format="json", output_dir="reports"):
    timestamp = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    payload = {
        "metadata": {"tool": "MEGATRON", "version": MEGATRON_VERSION, "timestamp": timestamp},
        "summary": summary or compute_summary(results),
        "results": results,
    }

    os.makedirs(output_dir, exist_ok=True)
    safe_ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    ext = "json" if report_format.lower() == "json" else "txt"
    out_path = os.path.join(output_dir, f"scan_report_{safe_ts}.{ext}")

    if ext == "json":
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
    else:
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(json.dumps(payload, indent=2, ensure_ascii=False))

    return out_path
