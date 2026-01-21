import argparse
import sys
import os
import time
import logging
import re
from urllib.parse import urlparse
from email import policy
from email.parser import BytesParser, Parser
import tldextract
from colorama import init, Fore, Style
from megatron_utils import (
    EmailAnalyzer, URLAnalyzer, AttachmentAnalyzer, MLEngine, ThreatIntel,
    load_config, generate_report, extract_iocs, apply_severity_overrides,
    compute_rule_score, compute_mitre_mapping, clamp_score, verdict_from_score,
    compute_summary
)
from sandbox_engine import StaticSandbox, URLSandbox

# Optional dependencies
try:
    import pyperclip
except ImportError:
    pyperclip = None

try:
    from tabulate import tabulate
except ImportError:
    tabulate = None

# Initialize colorama
init(autoreset=True)

# Load Config
CONFIG = load_config()

CONFIG.setdefault("thresholds", {})
CONFIG["thresholds"].setdefault("ml_weight", 0.6)
CONFIG["thresholds"].setdefault("rule_weight", 0.4)

# Logging
logging.basicConfig(filename="megatron_history.log", level=logging.INFO, 
                    format='%(asctime)s - %(levelname)s - %(message)s')

def print_banner():
    """Display the tool's banner."""
    banner = f"""
    {Fore.RED}███╗   ███╗███████╗ ██████╗  █████╗ ████████╗██████╗  ██████╗ ███╗   ██╗
    {Fore.RED}████╗ ████║██╔════╝██╔════╝ ██╔══██╗╚══██╔══╝██╔══██╗██╔═══██╗████╗  ██║
    {Fore.CYAN}██╔████╔██║█████╗  ██║  ███╗███████║   ██║   ██████╔╝██║   ██║██╔██╗ ██║
    {Fore.CYAN}██║╚██╔╝██║██╔══╝  ██║   ██║██╔══██║   ██║   ██╔══██╗██║   ██║██║╚██╗██║
    {Fore.YELLOW}██║ ╚═╝ ██║███████╗╚██████╔╝██║  ██║   ██║   ██║  ██║╚██████╔╝██║ ╚████║
    {Fore.YELLOW}╚═╝     ╚═╝╚══════╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝
    
{Fore.RED}                         ⣿⣿⣿⣿⣿⣿⣿⣿⠿⠿⠟⠛⠛⠛⠛⠛⠛⠻⠿⠿⢿⣿⣿⣿⣿⣿⣿⣿
{Fore.RED}                         ⠉⠉⠉⠉⢻⡏⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢹⡟⠋⠉⠉⠉
{Fore.RED}                         ⡆⠀⢀⠀⠈⣿⣀⠀⠀⠀⠙⠿⣿⣿⣿⣿⠿⠋⠀⠀⠀⣀⣿⠁⠀⡀⠀⢰
{Fore.RED}                         ⣧⠀⠈⠓⢦⣀⠙⠳⢦⣀⠀⠀⠈⠙⠋⠁⠀⠀⣀⡴⠞⠋⣀⡴⠚⠁⠀⣼
{Fore.RED}                         ⣿⡄⠀⠳⣤⡈⠳⢦⡀⠉⢳⣦⡀⠀⠀⣀⣴⡞⠉⢀⡴⠞⢉⣤⠞⠀⢠⣿
{Fore.CYAN}                         ⣿⣧⣀⠀⠀⠙⠳⣤⡁⠀⠸⣇⠈⠳⠞⠉⢸⠇⠀⢈⣤⠞⠋⠀⠀⣀⣼⣿
{Fore.CYAN}                         ⣿⣿⡟⠳⣄⡀⠀⠀⠙⠀⠀⣿⠀⠀⠀⠀⣿⠀⠀⠋⠀⠀⢀⣠⠞⢻⣿⣿
{Fore.CYAN}                         ⣿⣿⡇⠀⠈⣿⣿⣶⣶⣶⣤⣿⠀⠀⠀⠀⣿⣤⣶⣶⣶⣿⣿⠁⠀⢸⣿⣿
{Fore.CYAN}                         ⣿⣿⡇⠀⠀⠀⠙⣿⡟⠋⠁⢸⡇⠀⠀⠀⣿⠈⠙⢻⣿⠋⠀⠀⠀⢸⣿⣿
{Fore.CYAN}                         ⣿⣿⣿⠀⠀⠀⠀⣿⡇⠀⠀⢸⡇⠀⠀⠀⣿⠀⠀⢸⣿⠀⠀⠀⠀⣾⣿⣿
{Fore.YELLOW}                         ⣿⣿⣿⠀⠀⠀⠀⣿⡇⠀⠀⢸⡁⠀⠀⠀⣿⠀⠀⢸⣿⠀⠀⠀⠀⣿⣿⣿
{Fore.YELLOW}                         ⣿⣿⣿⣄⡀⠀⠀⣿⡇⠀⠀⠈⠉⠉⠉⠉⠉⠀⠀⢸⣿⠀⠀⠀⣠⣿⣿⣿
{Fore.YELLOW}                         ⣿⣿⣿⣿⣿⣦⡀⣿⡇⠀⠀⣴⠶⠶⠶⠶⣶⠀⠀⢸⣿⢀⣴⣿⣿⣿⣿⣿
{Fore.YELLOW}                         ⣿⣿⣿⣿⣿⣿⣿⣿⣇⠀⣼⠃⠀⠀⠀⠀⠘⣧⠀⣸⣿⣿⣿⣿⣿⣿⣿⣿
{Fore.YELLOW}                         ⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣧⣤⣤⣤⣤⣤⣤⣽⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿
    
    {Fore.WHITE}MEGATRON -> {Fore.CYAN}Real-World Phishing Detection & Risk Scoring
    {Fore.WHITE}Version: {Fore.YELLOW}3.1.0 (Enterprise)
    {Fore.WHITE}Author: {Fore.RED}☠︎ ☣ CUTEVIL ☣ ☠︎
    """
    print(banner)

def parse_args():
    parser = argparse.ArgumentParser(description="MEGATRON - Advanced Phishing Detection Tool")
    parser.add_argument("-e", "--email", help="Path to email file (.eml/.msg)", type=str)
    parser.add_argument("-u", "--url", help="URL to scan for phishing", type=str)
    parser.add_argument("-a", "--attachment", help="File path for attachment scanning", type=str)
    parser.add_argument("-f", "--folder", help="Path to folder for batch scanning", type=str)
    parser.add_argument("--clipboard", help="Scan content from clipboard", action="store_true")
    parser.add_argument("-i", "--interactive", help="Enter interactive mode", action="store_true")
    parser.add_argument("-r", "--report", help="Generate a report (JSON)", action="store_true")
    parser.add_argument("-v", "--verbose", help="Enable verbose output", action="store_true")
    return parser.parse_args()

# --- HELPER FUNCTIONS ---

def _is_probable_url(text):
    if not text or not isinstance(text, str):
        return False
    t = text.strip()
    if re.match(r"^(https?://)\S+$", t, flags=re.IGNORECASE):
        return True
    if re.match(r"^www\.\S+$", t, flags=re.IGNORECASE):
        return True
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?(/\S*)?$", t):
        return True
    if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?(/\S*)?$", t, flags=re.IGNORECASE):
        return True
    return False


def _normalize_url(text):
    t = text.strip()
    if t.lower().startswith("www."):
        return "http://" + t
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?(/\S*)?$", t) and not t.lower().startswith(("http://", "https://")):
        return "http://" + t
    if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?(/\S*)?$", t, flags=re.IGNORECASE) and not t.lower().startswith(("http://", "https://")):
        return "http://" + t
    return t


def _looks_like_raw_email(text):
    if not text or not isinstance(text, str):
        return False
    header_hits = 0
    for hdr in ("from:", "to:", "subject:", "date:", "message-id:", "received:", "reply-to:"):
        if re.search(rf"(?mi)^{re.escape(hdr)}\s*.+$", text):
            header_hits += 1
    return header_hits >= 2 and "\n" in text


def _extract_urls_from_text(text):
    if not text:
        return []
    candidates = re.findall(r"(?i)\b(?:https?://|www\.)\S+\b", text)
    cleaned = []
    for c in candidates:
        c = c.strip().strip(").,;\"'")
        if c:
            cleaned.append(_normalize_url(c))
    return sorted(set(cleaned))


def _extract_ip_addresses(text):
    if not text:
        return []
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    return sorted(set(ips))


def _extract_domains(urls):
    domains = []
    for u in urls:
        try:
            p = urlparse(u)
            if p.netloc:
                domains.append(p.netloc.lower())
        except Exception:
            continue
    return sorted(set(domains))


def scan_folder(path, verbose=False):
    """
     Recursively scan files in a folder.
     Returns (list of scan results, folder summary dict).
     """
    results = []
    summary = {
        "folder": path,
        "total_scanned": 0,
        "distribution": {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0},
        "highest_risk": {"target": None, "score": 0.0, "verdict": None},
        "average_score": 0.0,
    }

    if not os.path.exists(path):
        print(f"{Fore.RED}[!] Folder not found: {path}")
        return results, summary

    print(f"{Fore.CYAN}[*] Scanning folder: {path}")
    exclude_dirs = {".git", "__pycache__", ".venv", "venv", "node_modules", "dist", "build", "reports"}
    total_score = 0.0

    text_exts = {".txt", ".log", ".md", ".rst", ".cfg", ".conf", ".ini", ".json", ".csv", ".yaml", ".yml", ".py", ".ps1", ".sh"}

    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in exclude_dirs and not d.startswith(".")]
        for file in files:
            if file.startswith("."):
                continue
            file_path = os.path.join(root, file)
            summary["total_scanned"] += 1

            t_type = "attachment"
            lower = file.lower()
            if lower.endswith((".eml", ".msg")):
                t_type = "email"
            else:
                ext = os.path.splitext(lower)[1]
                if ext in text_exts:
                    t_type = "text"

            res = analyze_target(t_type, file_path, verbose=verbose)
            if res:
                results.append(res)
                total_score += float(res.get("score", 0.0) or 0.0)

                verdict = res.get("verdict", "LOW")
                if verdict not in summary["distribution"]:
                    verdict = "LOW"
                summary["distribution"][verdict] += 1

                if float(res.get("score", 0.0) or 0.0) >= float(summary["highest_risk"]["score"]):
                    summary["highest_risk"] = {"target": res.get("target"), "score": res.get("score"), "verdict": res.get("verdict")}

                color = Fore.GREEN
                if verdict in ("HIGH", "CRITICAL"):
                    color = Fore.RED
                elif verdict == "MEDIUM":
                    color = Fore.YELLOW
                print(f"[{color}{verdict}{Style.RESET_ALL}] {os.path.relpath(file_path, path)} - {res['score']:.2f}")

    if summary["total_scanned"] > 0:
        summary["average_score"] = round(clamp_score(total_score / max(len(results), 1)), 4)

    return results, summary

def analyze_clipboard_content(text, verbose=False):
    """
     Detects content type and routes to correct analyzer.
     """
    text = (text or "").strip()
    if not text:
        return None

    single_line = " " not in text and "\n" not in text and "\r" not in text

    if single_line and _is_probable_url(text):
        return analyze_target("url", _normalize_url(text), verbose=verbose)

    if _looks_like_raw_email(text):
        return analyze_target("email", text, verbose=verbose)

    urls = _extract_urls_from_text(text)
    if len(urls) == 1 and len(text) <= 2048:
        return analyze_target("url", urls[0], verbose=verbose)

    return analyze_target("text", text, verbose=verbose)


# --- ORCHESTRATOR ---

def analyze_target(target_type, target_value, verbose=False):
    """
    Orchestrates the analysis of a target using specific engines.
    """
    risk_factors = []
    indicators = {"target": target_value, "type": target_type}
    features = {}
    ml_engine = MLEngine()
    ml_score = 0.0

    if verbose:
        print(f"{Fore.CYAN}[*] Starting analysis on {target_type}: {target_value}")

    if target_type == "url":
        analyzer = URLAnalyzer()
        intel = ThreatIntel()

        url_value = _normalize_url(target_value) if isinstance(target_value, str) else target_value
        res = analyzer.analyze(url_value)

        urls = [url_value]
        domains = []
        ip_addresses = []
        try:
            parsed = urlparse(url_value)
            if parsed.netloc:
                domains.append(parsed.netloc.lower())
        except Exception:
            pass
        ip_addresses.extend(_extract_ip_addresses(url_value))

        netloc = ""
        path = ""
        try:
            p = urlparse(url_value)
            netloc = (p.netloc or "").lower()
            path = (p.path or "").lower()
        except Exception:
            netloc = ""
            path = ""

        login_keywords = ("login", "signin", "verify", "reset", "account", "secure")
        has_login_keywords = any(k in netloc or k in path for k in login_keywords)
        login_path = any(k in path for k in ("login", "signin", "verify", "reset", "account"))

        brands = ("paypal", "google", "microsoft", "outlook", "apple", "amazon", "facebook", "bank")
        ext = tldextract.extract(netloc)
        reg_domain = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
        def is_official_brand_domain(brand: str) -> bool:
            return ext.domain == brand
        brand_keyword_hit = None
        for b in brands:
            if b in netloc or b in path:
                brand_keyword_hit = b
                break
        brand_impersonation = False
        if brand_keyword_hit:
            if not is_official_brand_domain(brand_keyword_hit):
                brand_impersonation = True

        tld = ""
        try:
            host = netloc.split(":")[0]
            parts = host.split(".")
            tld = parts[-1] if len(parts) >= 2 else ""
        except Exception:
            tld = ""
        suspicious_tlds = {"xyz", "top", "tk", "cf", "gq", "ml"}
        suspicious_tld = tld in suspicious_tlds

        generic_words = ("support", "help", "service", "secure", "verify", "login")
        generic_support_domain = any(w in netloc for w in generic_words) and not brand_impersonation

        newly_registered = bool(res.get("domain_age_days", 9999) != -1 and res.get("domain_age_days", 9999) < 30)

        try:
            host = netloc.split(":")[0]
        except Exception:
            host = netloc
        import re as _re
        is_ip_host = bool(_re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))

        indicators.update(
            {
                "urls": urls,
                "domains": domains,
                "ip_addresses": ip_addresses,
                "no_https": not res.get("https", False),
                "new_domain": newly_registered,
                "is_ip_url": bool(res.get("is_ip", False) or is_ip_host),
                "punycode": "xn--" in (urlparse(url_value).netloc.lower() if urlparse(url_value).netloc else ""),
                "has_links": True,
                "has_login_keywords": has_login_keywords,
                "login_path": login_path,
                "brand_impersonation": brand_impersonation,
                "suspicious_tld": suspicious_tld,
                "generic_support_domain": generic_support_domain,
                "newly_registered": newly_registered,
            }
        )

        if indicators["no_https"]:
            risk_factors.append("No HTTPS")
        if indicators["new_domain"]:
            risk_factors.append("Newly Registered Domain (<30 days)")
        if indicators["is_ip_url"]:
            risk_factors.append("IP-based URL")
        if indicators["punycode"]:
            risk_factors.append("Punycode domain (possible homograph)")
        if indicators.get("has_login_keywords"):
            risk_factors.append("Login-related keywords in URL")
        if indicators.get("brand_impersonation"):
            bf = brand_keyword_hit.capitalize() if brand_keyword_hit else "Unknown"
            risk_factors.append(f"Brand impersonation: {bf}")
        if indicators.get("suspicious_tld"):
            risk_factors.append(f"Suspicious TLD: .{tld}")
        if indicators.get("generic_support_domain"):
            risk_factors.append("Suspicious generic support/login domain")

        try:
            url_sb = URLSandbox().analyze(url_value)
            url_sandbox = url_sb.get("url_sandbox", {})
            indicators["sandbox_url_redirects"] = int(url_sandbox.get("redirect_count", 0))
            indicators["sandbox_url_password_form"] = bool(url_sandbox.get("password_form", False))
            indicators["sandbox_url_post_external"] = bool(url_sandbox.get("post_target_external", False))
            indicators["sandbox_url_auto_download"] = bool(url_sandbox.get("auto_download", False))
            indicators["sandbox_url_confidence"] = float(url_sandbox.get("confidence", 0.0))
            if indicators["sandbox_url_password_form"]:
                risk_factors.append("Sandbox: Password form detected")
            if indicators["sandbox_url_post_external"]:
                risk_factors.append("Sandbox: POST target external")
            if indicators["sandbox_url_redirects"] >= 3:
                risk_factors.append(f"Sandbox: Redirect chain {indicators['sandbox_url_redirects']}")
        except Exception:
            pass

        vt_score = intel.check_virustotal_url(target_value)
        if vt_score and vt_score > 0:
            risk_factors.append(f"VirusTotal Detections: {vt_score}")
            indicators["known_phish_url"] = True
        else:
            indicators["known_phish_url"] = False

        # Check Google Safe Browsing API
        gsb_flagged = intel.check_google_safe_browsing(target_value)
        if gsb_flagged:
            risk_factors.append("Google Safe Browsing: URL flagged as malicious")
            indicators["gsb_flagged"] = True
        else:
            indicators["gsb_flagged"] = False

        features["url_len"] = res.get("length", 0)
        features["entropy"] = res.get("entropy", 0)
        features["is_ip"] = res.get("is_ip", False)

    elif target_type == "email":
        analyzer = EmailAnalyzer()

        content = ""
        parsed_headers = {}
        if isinstance(target_value, str) and os.path.exists(target_value):
            try:
                with open(target_value, "rb") as f:
                    raw_bytes = f.read()
                try:
                    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
                    parsed_headers = {k: str(v) for k, v in msg.items()}
                    content = msg.as_string()
                except Exception:
                    content = raw_bytes.decode("utf-8", errors="ignore")
                indicators["target"] = target_value
            except Exception as e:
                print(f"{Fore.RED}[!] Error reading file: {e}")
                return None
        else:
            content = target_value if isinstance(target_value, str) else str(target_value)
            indicators["target"] = "CLIPBOARD:EMAIL"
            try:
                msg = Parser(policy=policy.default).parsestr(content)
                parsed_headers = {k: str(v) for k, v in msg.items()}
            except Exception:
                parsed_headers = {}

        keyword_score, keyword_hits = analyzer.check_keywords(content)
        indicators["keyword_hits"] = keyword_hits
        if keyword_hits:
            risk_factors.append(f"Phishing Keywords: {', '.join(keyword_hits)}")

        urls = analyzer.extract_urls(content)
        urls = sorted(set([_normalize_url(u) for u in urls] + _extract_urls_from_text(content)))
        indicators["urls"] = urls
        indicators["domains"] = _extract_domains(urls)
        indicators["ip_addresses"] = _extract_ip_addresses(content)
        indicators["has_links"] = len(urls) > 0

        if urls:
            risk_factors.append(f"Embedded URLs: {len(urls)}")

        header_res = analyzer.analyze_headers(parsed_headers)
        if header_res.get("spoofing"):
            risk_factors.append("Header Spoofing Detected")

        features["entropy"] = 0.0
        features["url_len"] = 0
        features["is_ip"] = False

    elif target_type == "attachment":
        analyzer = AttachmentAnalyzer()
        if not (isinstance(target_value, str) and os.path.exists(target_value)):
            print(f"{Fore.RED}[!] Attachment not found: {target_value}")
            return None

        res = analyzer.analyze(target_value)
        file_name = os.path.basename(target_value)
        file_extension = os.path.splitext(target_value)[1].lower()

        indicators.update(
            {
                "file_name": file_name,
                "file_extension": file_extension,
                "sha256": res.get("hash"),
                "dangerous_extension": bool(res.get("dangerous_ext", False)),
                "double_extension": bool(res.get("double_ext", False)),
                "has_macros": bool(res.get("has_macros", False)),
                "html_attachment": bool(file_extension == ".html"),
                "has_links": False,
            }
        )

        if indicators["dangerous_extension"]:
            risk_factors.append("Dangerous File Extension")
        if indicators["double_extension"]:
            risk_factors.append("Double Extension Detected")
        if indicators["has_macros"]:
            risk_factors.append("VBA Macros Detected")
        if indicators["html_attachment"]:
            risk_factors.append("HTML Attachment")

        try:
            ssb = StaticSandbox().analyze(target_value)
            ssbx = ssb.get("static_sandbox", {})
            indicators["sandbox_html_forms"] = bool(ssbx.get("html_forms", False))
            indicators["sandbox_password_fields"] = bool(ssbx.get("password_fields", False))
            indicators["sandbox_external_post"] = bool(ssbx.get("external_post", False))
            indicators["sandbox_js_obfuscation"] = bool(ssbx.get("js_obfuscation", False))
            indicators["sandbox_macro_autoexec"] = bool(ssbx.get("macro_autoexec", False))
            indicators["sandbox_macro_shell"] = bool(ssbx.get("macro_shell", False))
            indicators["sandbox_pdf_js"] = bool(ssbx.get("pdf_js", False))
            indicators["sandbox_pdf_openaction"] = bool(ssbx.get("pdf_openaction", False))
            indicators["sandbox_pdf_launch"] = bool(ssbx.get("pdf_launch", False))
            indicators["sandbox_suspicious_strings"] = ssbx.get("suspicious_strings", [])
            indicators["sandbox_confidence"] = float(ssbx.get("confidence", 0.0))
            if indicators["sandbox_html_forms"]:
                risk_factors.append("Sandbox: HTML form present")
            if indicators["sandbox_password_fields"]:
                risk_factors.append("Sandbox: Password field present")
            if indicators["sandbox_external_post"]:
                risk_factors.append("Sandbox: External POST in HTML")
            if indicators["sandbox_js_obfuscation"]:
                risk_factors.append("Sandbox: JS obfuscation detected")
            if indicators["sandbox_macro_autoexec"]:
                risk_factors.append("Sandbox: Macro autoexec")
            if indicators["sandbox_macro_shell"]:
                risk_factors.append("Sandbox: Macro shell behavior")
            if indicators["sandbox_pdf_js"] or indicators["sandbox_pdf_openaction"] or indicators["sandbox_pdf_launch"]:
                risk_factors.append("Sandbox: Suspicious PDF actions")
        except Exception:
            pass

        features["has_macros"] = indicators["has_macros"]

        try:
            with open(target_value, "rb") as f:
                raw = f.read(4096)
            if raw:
                text_preview = raw.decode("utf-8", errors="ignore")
                analyzer_kw = EmailAnalyzer()
                _, keyword_hits = analyzer_kw.check_keywords(text_preview)
                if keyword_hits:
                    indicators["keyword_hits"] = keyword_hits
                    risk_factors.append(f"Phishing Keywords: {', '.join(keyword_hits)}")
                else:
                    indicators["keyword_hits"] = []
        except Exception:
            indicators["keyword_hits"] = []

    elif target_type == "text":
        content = ""
        if isinstance(target_value, str) and os.path.exists(target_value):
            try:
                with open(target_value, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except Exception as e:
                print(f"{Fore.RED}[!] Error reading file: {e}")
                return None
        else:
            content = target_value if isinstance(target_value, str) else str(target_value)
            indicators["target"] = "CLIPBOARD:TEXT"

        analyzer = EmailAnalyzer()
        _, keyword_hits = analyzer.check_keywords(content)
        indicators["keyword_hits"] = keyword_hits
        if keyword_hits:
            risk_factors.append(f"Phishing Keywords: {', '.join(keyword_hits)}")

        urls = _extract_urls_from_text(content)
        indicators["urls"] = urls
        indicators["domains"] = _extract_domains(urls)
        indicators["ip_addresses"] = _extract_ip_addresses(content)
        indicators["has_links"] = len(urls) > 0
        if urls:
            risk_factors.append(f"Embedded URLs: {len(urls)}")

    ml_score = float(ml_engine.predict(features) or 0.0)
    ml_score = clamp_score(ml_score)

    override = apply_severity_overrides(indicators)
    if override:
        final_score = clamp_score(override["score"])
        verdict = override["verdict"]
        for r in override.get("reasons", []):
            if r:
                risk_factors.append(r)
    else:
        rule_score = compute_rule_score(indicators)
        final_score = clamp_score(max(rule_score, ml_score * CONFIG["thresholds"]["ml_weight"]))
        if target_type == "url":
            phishing_flags = any(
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
                )
            )
            if not phishing_flags:
                final_score = min(final_score, 0.05)
        verdict = verdict_from_score(final_score)

    mitre = compute_mitre_mapping(target_type, indicators)
    iocs = extract_iocs(indicators)

    result = {
        "target": indicators.get("target"),
        "type": target_type,
        "score": final_score,
        "verdict": verdict,
        "risk_factors": risk_factors,
        "ml_score": ml_score,
        "iocs": iocs,
        "mitre": mitre,
    }
    if target_type == "url":
        try:
            result["url_sandbox"] = {
                "redirect_count": indicators.get("sandbox_url_redirects", 0),
                "final_domain": (urlparse(_normalize_url(target_value)).netloc.lower() if isinstance(target_value, str) else ""),
                "password_form": indicators.get("sandbox_url_password_form", False),
                "post_target_external": indicators.get("sandbox_url_post_external", False),
                "auto_download": indicators.get("sandbox_url_auto_download", False),
                "confidence": indicators.get("sandbox_url_confidence", 0.0),
            }
        except Exception:
            pass
    if target_type == "attachment":
        result["static_sandbox"] = {
            "html_forms": indicators.get("sandbox_html_forms", False),
            "password_fields": indicators.get("sandbox_password_fields", False),
            "external_post": indicators.get("sandbox_external_post", False),
            "js_obfuscation": indicators.get("sandbox_js_obfuscation", False),
            "macro_autoexec": indicators.get("sandbox_macro_autoexec", False),
            "macro_shell": indicators.get("sandbox_macro_shell", False),
            "pdf_js": indicators.get("sandbox_pdf_js", False),
            "pdf_openaction": indicators.get("sandbox_pdf_openaction", False),
            "pdf_launch": indicators.get("sandbox_pdf_launch", False),
            "suspicious_strings": indicators.get("sandbox_suspicious_strings", []),
            "confidence": indicators.get("sandbox_confidence", 0.0),
        }

    return result

def display_result(results, verbose=False, summary=None):
    if summary:
        print(f"\n{Style.BRIGHT}--- FOLDER SUMMARY ---{Style.RESET_ALL}")
        dist = summary.get("distribution", {})
        highest = summary.get("highest_risk", {})
        
        dist_str = ", ".join([f"{k}: {v}" for k, v in dist.items()])
        
        print(f"Total Files Scanned: {summary.get('total_scanned', 0)}")
        print(f"Risk Distribution: {dist_str}")
        print(f"Average Score: {summary.get('average_score', 0.0):.4f}")
        if highest.get("target"):
            print(f"Highest Risk File: {highest['target']} ({highest['verdict']} @ {highest['score']:.2f})")

    if tabulate and len(results) > 1:
        headers = ["Target", "Type", "Risk Score", "Verdict", "Factors"]
        table_data = []
        for r in results:
            score = r['score']
            verdict = r.get('verdict', "UNKNOWN")
            factors = ", ".join(r['risk_factors'][:2]) # Truncate for table
            table_data.append([r['target'], r['type'], f"{score:.2f}", verdict, factors])
        
        print("\n" + tabulate(table_data, headers=headers, tablefmt="grid"))
    else:
        for r in results:
            score = r['score']
            verdict = r.get('verdict', "UNKNOWN")
            
            if verdict == "SAFE" or verdict == "LOW":
                color = Fore.GREEN
            elif verdict == "MEDIUM":
                color = Fore.YELLOW
            else:
                color = Fore.RED
                
            print(f"\n{Style.BRIGHT}--- ANALYSIS RESULT: {r['target']} ---")
            print(f"Type: {r['type']}")
            if r['risk_factors']:
                print(f"{Fore.RED}Risk Factors: {', '.join(r['risk_factors'])}")
            if verbose:
                print(f"ML Confidence: {r.get('ml_score', 0):.2f}")
                if r.get('iocs'):
                    print(f"IOCs: {r['iocs']}")
                if r.get('mitre'):
                    print(f"MITRE ATT&CK: {', '.join(r['mitre'])}")
                    
            print(f"Risk Score: {color}{score:.2f}")
            print(f"Verdict: {color}{verdict}")
            print(f"{Style.RESET_ALL}")

def interactive_mode():
    print(f"{Fore.YELLOW}[*] Entering Interactive Mode (Ctrl+C to exit)")
    while True:
        try:
            inp = input(f"{Fore.WHITE}MEGATRON > ")
            if inp.lower() in ['exit', 'quit']: break
            if not inp.strip(): continue
            
            target_type = 'url' if inp.startswith(('http', 'www')) else 'attachment'
            if os.path.exists(inp):
                if inp.endswith(('.eml', '.msg')): target_type = 'email'
                else: target_type = 'attachment'
            elif target_type == 'attachment': # If not file and not url, assume url or error
                 target_type = 'url' # Fallback
                 
            res = analyze_target(target_type, inp, verbose=True)
            if res: display_result([res])
            
        except KeyboardInterrupt:
            break

def main():
    print_banner()
    args = parse_args()
    
    results = []
    report_summary = None

    if args.folder:
        folder_results, folder_summary = scan_folder(args.folder, verbose=args.verbose)
        results.extend(folder_results)
        report_summary = folder_summary
        display_result([], summary=folder_summary) # Display summary only first
    elif args.email:
        res = analyze_target("email", args.email, verbose=args.verbose)
        if res: results.append(res)
    elif args.url:
        res = analyze_target("url", args.url, verbose=args.verbose)
        if res: results.append(res)
    elif args.attachment:
        res = analyze_target("attachment", args.attachment, verbose=args.verbose)
        if res: results.append(res)
    elif args.clipboard:
        if not pyperclip:
            print(f"{Fore.RED}[!] 'pyperclip' module not installed. Cannot scan from clipboard.")
            sys.exit(1)
        try:
            clipboard_content = pyperclip.paste()
            res = analyze_clipboard_content(clipboard_content, verbose=args.verbose)
            if res: results.append(res)
        except Exception as e:
            print(f"{Fore.RED}[!] Could not read from clipboard: {e}")
    elif args.interactive:
        interactive_mode()
        sys.exit(0)
    else:
        print(f"{Fore.RED}[!] No target provided. Use -h for help.")
        sys.exit(1)

    if results:
        display_result(results, verbose=args.verbose)
        if args.report:
            final_summary = report_summary if report_summary else compute_summary(results)
            report_path = generate_report(results, summary=final_summary)
            print(f"\n{Fore.GREEN}[+] Report generated: {report_path}")

if __name__ == "__main__":
    main()
