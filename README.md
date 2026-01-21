# MEGATRON: Static Malware & Phishing Detection Framework

A comprehensive static cybersecurity analysis framework for detecting phishing and malware across URLs, files, and emails. Works offline with optional API integrations (VirusTotal, Google Safe Browsing, PhishTank).

**Version**: 3.1.0 | **Python**: 3.8+ | **License**: MIT

---

## Quick Start

### Installation
```bash
python -m venv .venv
.venv\Scripts\activate  # Windows
pip install -r requirements.txt
```

### Usage

**CLI**:
```bash
python megatron.py -u "https://suspicious.com"        # Scan URL
python megatron.py -e email.eml                        # Scan email
python megatron.py -a file.pdf                         # Scan file
python megatron.py -f "folder" -r                      # Batch + report
python megatron.py -i                                  # Interactive
python megatron.py --clipboard                         # Clipboard
```

**GUI**:
```bash
python main_gui.py
```

---

## Key Features

- **URL Analysis**: Phishing keywords, brand impersonation, suspicious TLDs, domain age
- **File Analysis**: Macros, obfuscation, dangerous extensions, artifacts
- **Email Analysis**: Headers, keywords, attachments
- **APIs** (Optional): VirusTotal, Google Safe Browsing, PhishTank
- **IOC Extraction**: URLs, IPs, domains, hashes, keywords
- **ML Detection**: Scikit-learn trained models
- **MITRE Mapping**: ATT&CK techniques
- **Offline-First**: Works without APIs
- **Verdicts**: LOW, MEDIUM, HIGH, CRITICAL

---

## Configuration

Edit `config.yaml`:

```yaml
api_keys:
  virustotal: ""
  google_safe_browsing: ""
  phishtank: ""

thresholds:
  risk_medium: 0.40
  risk_high: 0.75
  ml_weight: 0.6
  rule_weight: 0.4
```

### APIs (Optional)

- **VirusTotal**: [virustotal.com](https://virustotal.com) → Settings → API
- **Google Safe Browsing**: [Google Cloud Console](https://console.cloud.google.com/)
- **PhishTank**: [phishtank.com/api_info.php](https://www.phishtank.com/api_info.php)

**Scoring Impact**:
- VirusTotal: +1.0 (if detected)
- Google Safe Browsing: +0.85 (if flagged)
- PhishTank: +0.95 (if flagged, with local DB fallback)

---

## Project Structure

```
MEGATRON/
├── megatron.py              # CLI
├── megatron_utils.py        # Analysis engines
├── sandbox_engine.py        # Sandbox
├── main_gui.py              # GUI
├── config.yaml              # Configuration
├── requirements.txt         # Dependencies
├── gui/                     # GUI components
├── reports/                 # Generated reports
├── themes/                  # GUI themes
├── test_scans/              # Test samples
└── README.md
```

---

## Test Samples

```bash
# Test critical email
python megatron.py -e "test_scans/Email_test/critical.eml"

# Test dangerous file
python megatron.py -a "test_scans/Attachments_test/invoice.pdf.exe"

# Full batch with report
python megatron.py -f "test_scans" -r
```

**Test Files**: critical.eml (CRITICAL), high.eml (HIGH), invoice.pdf.exe (CRITICAL), resume.docm (HIGH), invoice.html (HIGH)

---

## Detection Scoring

**URL Signals**:
- Login keywords: +0.25
- Brand impersonation: +0.45
- IP-based URL: +0.40
- Suspicious TLD: +0.20
- Punycode: +0.55
- No HTTPS: +0.25
- New domain: +0.20
- VirusTotal: +1.0
- Google Safe Browsing: +0.85
- PhishTank: +0.95

**File Signals**:
- HTML attachment: +0.90
- Double extension: +0.95
- Macros (auto-exec): +0.90
- Dangerous extension: +0.85
- PDF JavaScript: +0.75

**Final**: `(Rule × 0.4) + (ML × 0.6)`

**Verdicts**:
- **LOW**: 0.0 - 0.39
- **MEDIUM**: 0.40 - 0.74
- **HIGH**: 0.75 - 0.94
- **CRITICAL**: 0.95 - 1.0

---

## MITRE ATT&CK

- T1566.001 - Phishing: Email Attachment
- T1566.002 - Phishing: Link
- T1204.001 - User Execution: Malicious Link
- T1204.002 - User Execution: Malicious File
- T1598.003 - Phishing for Information

---

## Requirements

```
Python 3.8+
requests, PyYAML, numpy, pandas, scikit-learn, joblib
beautifulsoup4, tldextract, whois, dnspython
colorama, PySide6, oletools, imap-tools, checkdmarc
```

See `requirements.txt` for versions.

---

## Features

- ✅ Offline-first, APIs optional
- ✅ No code execution
- ✅ CLI + GUI
- ✅ JSON reporting
- ✅ MITRE mapping
- ✅ Machine learning
- ✅ IOC extraction
- ✅ Test samples

---

## Limitations

- Static analysis only
- API rate limits
- Obfuscation reduces detection
- Without APIs, limited reputation checks

---

## Security & Ethics

For **defensive, educational, and research purposes only**.

**Acceptable**: Security training, incident response, research, authorized assessments

**Prohibited**: Unauthorized testing, malware, offensive operations

---

## Output

**JSON Report**:
```json
{
  "metadata": {"tool": "MEGATRON", "version": "3.1.0"},
  "summary": {"total_scanned": 4, "average_score": 0.45},
  "results": [...]
}
```

Saved to: `reports/scan_report_TIMESTAMP.json`

---

## Support

- **Issues**: GitHub Issues
- **Questions**: Review README
- **Contributions**: Pull requests welcome

**Last Updated**: January 21, 2026
- `MLEngine`: ML model inference
- Scoring functions, MITRE mapping, IOC extraction

**sandbox_engine.py** - Sandboxing
- Static file sandbox (macros, scripts, obfuscation)
- URL sandbox (metadata, forms, redirects)
- Optional browser automation

**gui/** - GUI Components
- Modular views for each scan type
- Shared widgets and utilities
- Real-time progress and result display
- Report generation and viewing

---

## 13. Limitations & Caveats

- **Static Analysis Only**: No live execution; dynamic behavior inferred from patterns
- **API Dependency**: Rate limits on free-tier APIs (VirusTotal: 4 req/min)
- **Evasion**: Heavily obfuscated code may reduce detection confidence
- **False Positives**: Multi-signal corroboration helps but not 100% accurate
- **Offline Fallback**: Without APIs, reputation checks limited to local heuristics
- **File Types**: Some archive formats not fully supported

---

## 14. Future Enhancements

- **Dynamic Sandbox**: Safe, instrumented execution in isolated VMs
- **Browser Rendering**: Improved Playwright integration with anti-evasion
- **ML Improvements**: Supervised models trained on phishing/malware datasets
- **ATT&CK Coverage**: Extended technique mappings and sub-techniques
- **Threat Intel**: Additional providers (Shodan, URLhaus, abuse.ch) with caching
- **Reporting**: Interactive HTML reports, custom templates, export to SIEM
- **Cloud Integration**: AWS, Azure sandbox support
- **Performance**: Async API calls, parallel scanning, caching

---

## 15. Security & Ethics

### Safe Use Policy
MEGATRON is designed for **defensive, educational, and research purposes only**.

### Acceptable Uses
- ✅ Security awareness training
- ✅ Incident response and triage
- ✅ Security research and academic study
- ✅ Organizational security assessments (with permission)
- ✅ Blue-team defensive operations

### Prohibited Uses
- ❌ Offensive security assessments without explicit authorization
- ❌ Testing third-party systems without permission
- ❌ Malware distribution or creation
- ❌ Unauthorized scanning of production systems
- ❌ Circumventing security controls

### Data Privacy
- MEGATRON processes data locally (no external transmission by default)
- Optional APIs (VirusTotal, GSB, PhishTank) transmit URLs/hashes to vendors
- Review API terms of service and privacy policies before use
- No telemetry or analytics collection

---

## 16. Support & Contributing

### Reporting Issues
- GitHub Issues: [MEGATRON Issues](https://github.com/your-repo/issues)
- Include: Python version, OS, error logs, reproducible steps

### Contributing
- Fork the repository
- Create feature branch
- Submit pull request with tests
- Follow PEP 8 style guide

### Community
- Security researchers and students welcome
- Educational use encouraged
- Feedback and suggestions appreciated

---

## 17. License & Attribution

**License**: [MIT / GPL v3] (adjust as needed)

**Libraries**:
- scikit-learn: BSD license
- BeautifulSoup4: BSD license
- PySide6: LGPL license
- See `requirements.txt` for all dependencies

---

## Changelog

### v3.1.0 (Current)
- ✨ PhishTank API integration with local fallback
- ✨ Improved Google Safe Browsing API handling
- ✨ Enhanced risk factor display in reports
- 🐛 Fixed API timeout handling
- 📝 Comprehensive README with API setup guide

### v3.0.0
- Initial public release
- URL, email, file analysis
- GUI and CLI interfaces
- MITRE ATT&CK mapping

---

**Last Updated**: January 21, 2026
**Maintainer**: MEGATRON Development Team
**Support**: security@megatron.dev
- Responsible Handling: Validate findings; do not distribute malicious samples

## 15. License & Credits
- License: MIT License (recommended for open-source academic and research use)
- Credits: Contributors and maintainers of MEGATRON; acknowledgments for community libraries and research references
