import os
import re
import base64
from urllib.parse import urlparse
from typing import Dict, Any, List

try:
    from oletools.olevba import VBA_Parser
except Exception:
    VBA_Parser = None

try:
    from playwright.sync_api import sync_playwright
except Exception:
    sync_playwright = None


class StaticSandbox:
    def analyze(self, file_path: str) -> Dict[str, Any]:
        res = {
            "static_sandbox": {
                "html_forms": False,
                "password_fields": False,
                "external_post": False,
                "js_obfuscation": False,
                "macro_autoexec": False,
                "macro_shell": False,
                "pdf_js": False,
                "pdf_openaction": False,
                "pdf_launch": False,
                "suspicious_strings": [],
                "evidence": [],
                "confidence": 0.0,
            }
        }
        if not (isinstance(file_path, str) and os.path.exists(file_path)):
            return res

        ext = os.path.splitext(file_path)[1].lower()
        try:
            data = b""
            with open(file_path, "rb") as f:
                data = f.read()
        except Exception:
            return res

        text = ""
        try:
            text = data.decode("utf-8", errors="ignore")
        except Exception:
            text = ""

        conf = 0.0

        if ext in (".html", ".htm"):
            forms = bool(re.search(r"<form\b", text, flags=re.IGNORECASE))
            pwd = bool(re.search(r'input[^>]+type\s*=\s*["\']?password', text, flags=re.IGNORECASE))
            post = False
            for m in re.finditer(r'<form[^>]*>', text, flags=re.IGNORECASE):
                tag = m.group(0)
                meth = re.search(r'method\s*=\s*["\']?post', tag, flags=re.IGNORECASE)
                act = re.search(r'action\s*=\s*["\']([^"\']+)["\']', tag, flags=re.IGNORECASE)
                if meth and act:
                    target = act.group(1)
                    if re.match(r'^(?:https?://|//)', target, flags=re.IGNORECASE):
                        post = True
                        res["static_sandbox"]["evidence"].append(f"form_post_target={target}")
            hidden = bool(re.search(r'input[^>]+type\s*=\s*["\']?hidden', text, flags=re.IGNORECASE))
            inline_redirect = bool(re.search(r'(location\.replace|location\.href\s*=)', text, flags=re.IGNORECASE))
            b64_js = bool(re.search(r'\batob\s*\(|base64', text, flags=re.IGNORECASE))
            eval_js = bool(re.search(r'\beval\s*\(', text, flags=re.IGNORECASE))
            unescape_js = bool(re.search(r'\bunescape\s*\(', text, flags=re.IGNORECASE))

            res["static_sandbox"]["html_forms"] = forms
            res["static_sandbox"]["password_fields"] = pwd
            res["static_sandbox"]["external_post"] = post
            res["static_sandbox"]["js_obfuscation"] = any([b64_js, eval_js, unescape_js])
            if hidden:
                res["static_sandbox"]["evidence"].append("hidden_inputs")
            if inline_redirect:
                res["static_sandbox"]["evidence"].append("inline_js_redirect")

            if forms and pwd:
                conf = max(conf, 0.85)
            if post:
                conf = max(conf, 0.95)

        elif ext in (".js",):
            js_indicators = 0
            for pat in (r'\beval\s*\(', r'\batob\s*\(', r'\bunescape\s*\(', r'document\.location', r'window\.location\.replace', r'\bfetch\s*\(', r'XMLHttpRequest'):
                if re.search(pat, text, flags=re.IGNORECASE):
                    js_indicators += 1
                    res["static_sandbox"]["evidence"].append(f"js_indicator={pat}")
            high_entropy = False
            for s in re.findall(r'["\']([A-Za-z0-9+/=]{64,})["\']', text):
                if len(s) >= 64:
                    high_entropy = True
                    break
            long_vars = bool(re.search(r'\b[a-zA-Z]{20,}\b', text))
            res["static_sandbox"]["js_obfuscation"] = js_indicators >= 2 or high_entropy or long_vars
            if res["static_sandbox"]["js_obfuscation"]:
                conf = max(conf, 0.7)

        elif ext in (".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm", ".vba", ".bin", ".docx", ".xlsx", ".pptx"):
            if VBA_Parser is not None:
                try:
                    vbaparser = VBA_Parser(file_path)
                    if vbaparser.detect_vba_macros():
                        res["static_sandbox"]["macro_autoexec"] = False
                        for (_filename, _stream_path, vba_filename, vba_code) in vbaparser.extract_macros():
                            code = vba_code or ""
                            if re.search(r'(AutoOpen|Document_Open)', code, flags=re.IGNORECASE):
                                res["static_sandbox"]["macro_autoexec"] = True
                            if re.search(r'\bShell\s*\(|powershell|WScript', code, flags=re.IGNORECASE):
                                res["static_sandbox"]["macro_shell"] = True
                            for u in re.findall(r'(?i)\bhttps?://\S+', code):
                                res["static_sandbox"]["evidence"].append(f"macro_url={u}")
                        vbaparser.close()
                        conf = max(conf, 0.8 if res["static_sandbox"]["macro_autoexec"] else 0.6)
                        if res["static_sandbox"]["macro_shell"]:
                            conf = max(conf, 0.95)
                except Exception:
                    pass

        elif ext in (".pdf",):
            res["static_sandbox"]["pdf_js"] = bool(re.search(r'/JS\b', text))
            res["static_sandbox"]["pdf_openaction"] = bool(re.search(r'/OpenAction\b', text))
            res["static_sandbox"]["pdf_launch"] = bool(re.search(r'/Launch\b', text))
            for u in re.findall(r'(?i)\bhttps?://\S+', text):
                res["static_sandbox"]["evidence"].append(f"pdf_url={u}")
            if res["static_sandbox"]["pdf_js"] or res["static_sandbox"]["pdf_openaction"] or res["static_sandbox"]["pdf_launch"]:
                conf = max(conf, 0.7)

        susp = set()
        for pat in (r'(?i)\bhttps?://\S+', r'(?i)\blogin\b', r'(?i)\bverify\b', r'(?i)\bpassword\b', r'(?i)\bcmd\.exe\b', r'(?i)\bpowershell\b', r'(?i)\b\.exe\b'):
            for m in re.findall(pat, text):
                susp.add(m if len(m) <= 128 else m[:128])
        res["static_sandbox"]["suspicious_strings"] = sorted(susp)[:30]

        res["static_sandbox"]["confidence"] = round(min(max(conf, 0.0), 1.0), 2)
        return res


class URLSandbox:
    def analyze(self, url: str) -> Dict[str, Any]:
        out = {
            "url_sandbox": {
                "redirect_count": 0,
                "final_domain": "",
                "password_form": False,
                "post_target_external": False,
                "auto_download": False,
                "clipboard_access": False,
                "keylogging_indicators": False,
                "confidence": 0.0,
            }
        }
        if not url or not isinstance(url, str):
            return out
        parsed = urlparse(url)
        start_domain = parsed.netloc.lower()

        conf = 0.0

        if sync_playwright is None:
            out["url_sandbox"]["final_domain"] = start_domain
            out["url_sandbox"]["confidence"] = 0.0
            return out

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                context = browser.new_context(accept_downloads=True)
                redirect_chain: List[str] = []
                auto_download = False

                def on_response(resp):
                    try:
                        url_r = resp.url
                        redirect_chain.append(url_r)
                        hdr = resp.headers or {}
                        cd = hdr.get("content-disposition", "") or hdr.get("Content-Disposition", "")
                        if "attachment" in cd.lower():
                            nonlocal auto_download
                            auto_download = True
                    except Exception:
                        pass

                page = context.new_page()
                page.on("response", on_response)
                page.goto(url, wait_until="domcontentloaded", timeout=15000)
                html = page.content()
                final_url = page.url
                browser.close()

                final_domain = urlparse(final_url).netloc.lower()
                out["url_sandbox"]["final_domain"] = final_domain
                out["url_sandbox"]["redirect_count"] = max(0, len(self._unique_domains(redirect_chain)) - 1)
                out["url_sandbox"]["auto_download"] = auto_download

                pwd_form = bool(re.search(r'input[^>]+type\s*=\s*["\']?password', html, flags=re.IGNORECASE))
                post_external = False
                for m in re.finditer(r'<form[^>]*>', html, flags=re.IGNORECASE):
                    tag = m.group(0)
                    meth = re.search(r'method\s*=\s*["\']?post', tag, flags=re.IGNORECASE)
                    act = re.search(r'action\s*=\s*["\']([^"\']+)["\']', tag, flags=re.IGNORECASE)
                    if meth and act:
                        target = act.group(1)
                        if re.match(r'^(?:https?://|//)', target, flags=re.IGNORECASE):
                            td = urlparse(target).netloc.lower()
                            if td and td != final_domain:
                                post_external = True
                                break
                out["url_sandbox"]["password_form"] = pwd_form
                out["url_sandbox"]["post_target_external"] = post_external

                js_html = html
                clipboard_access = bool(re.search(r'(navigator\.clipboard|clipboardData)', js_html, flags=re.IGNORECASE))
                keylog = bool(re.search(r'addEventListener\s*\(\s*["\']?keypress|onkey', js_html, flags=re.IGNORECASE))
                out["url_sandbox"]["clipboard_access"] = clipboard_access
                out["url_sandbox"]["keylogging_indicators"] = keylog

                if out["url_sandbox"]["redirect_count"] >= 3:
                    conf = max(conf, 0.6)
                if pwd_form and post_external:
                    conf = max(conf, 0.95)
                if auto_download:
                    conf = max(conf, 0.9)

        except Exception:
            out["url_sandbox"]["final_domain"] = start_domain

        out["url_sandbox"]["confidence"] = round(min(max(conf, 0.0), 1.0), 2)
        return out

    def _unique_domains(self, urls: List[str]) -> List[str]:
        seen = []
        for u in urls:
            try:
                d = urlparse(u).netloc.lower()
            except Exception:
                d = ""
            if d and (not seen or seen[-1] != d):
                seen.append(d)
        return seen

