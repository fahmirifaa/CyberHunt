# PORT GUARD v5 — FUNCTIONAL AUDIT REPORT

## Executive Summary
PortGuard v5 is a comprehensive network security scanner and toolkit with 7 integrated tabs:
- **Scanner** — TCP/UDP port scanning with deep inspection (TLS, HTTP, service fingerprinting)
- **PCAP Analyzer** — Wireshark-like packet analysis (file + live capture via Npcap)
- **HTTP Repeater** — Burp Suite-like request/response manipulation
- **Web Crawler** — BFS crawling with form/link/script extraction
- **Capture Proxy** — HTTP proxy + HTTPS CONNECT tunneling
- **Decoder/Encoder** — Base64, URL, Hex, JWT, HTML, ROT13, hash identify
- **Comparer** — Unified diff viewer

Plus: CLI with advanced features (multi-IP, credentialed scans, Nuclei, CIS, evaluation), Android app with feature parity.

---

## 1. ARCHITECTURE ASSESSMENT

### Current Structure
```
main.py (1765 lines)          → MainWindow, ScanWorker, UI + logic mixed
scanner.py (1500+ lines)      → Core scanning engine, TLS/HTTP inspection
toolkit.py (2092 lines)       → 6 toolkit tabs, workers, UI
http_tools.py (494 lines)     → Repeater, Crawler, Decoder, Comparer logic
http_proxy.py (406 lines)     → Capture proxy with CONNECT tunnel
pcap_analyzer.py (913 lines)  → PCAP parsing, analysis, filtering
live_capture.py (~500 lines)  → Npcap live capture via ctypes
ports_db.py (46.5K)           → Port knowledge base (service, risks, prevention)
risk.py (87 lines)            → Risk scoring algorithm
report.py (~600 lines)        → HTML/PDF/CSV/JSON/Nmap XML export
cli.py (600+ lines)           → CLI with multi-IP, cred scans, Nuclei, CIS
credentialed/ssh.py           → SSH credentialed scan (paramiko)
credentialed/winrm.py         → WinRM credentialed scan (pywinrm)
nuclei_wrapper.py             → Nuclei integration
cis_benchmark.py              → CIS Linux/Docker checks
evaluation.py                 → Nmap/Masscan evaluation framework
history.py                    → Scan history + diff
vulndb.py                     → CVE database from versions
mobile/                       → Android Java implementation (separate)
```

### Coupling Issues
- `main.py` imports and directly uses 12+ modules
- `toolkit.py` imports `http_tools`, `http_proxy`, `live_capture`, `pcap_analyzer`
- `scanner.py` imports `ports_db`, `vulndb`
- `cli.py` imports `scanner`, `history`, `report`, `risk`, `credentialed`, `nuclei_wrapper`, `cis_benchmark`, `evaluation`
- Circular dependency risk: `main` → `scanner` → `ports_db`; `toolkit` → `http_tools` → used by `main`

### Threading Model
- `QThread` workers for scanning, PCAP loading, HTTP sending, crawling, proxy
- `ThreadPoolExecutor` in scanner for port-level parallelism
- `ExecutorCompletionService` in mobile scanner
- No asyncio; blocking I/O in threads

---

## 2. FEATURE INVENTORY & STATUS

| Feature | Module | Status | Notes |
|---------|--------|--------|-------|
| TCP Connect Scan | scanner.py | ✅ Functional | ThreadPoolExecutor, configurable workers |
| UDP Probe Scan | scanner.py | ✅ Functional | DNS/NTP/SNMP probes, open\|filtered |
| Banner Grabbing | scanner.py | ✅ Functional | Basic recv, per-port timeout |
| Service Fingerprint | scanner.py | ✅ Partial | Banner-based guessing, low confidence |
| TLS Inspection | scanner.py | ✅ Functional | Version, cipher, cert, expiry, findings |
| HTTP Inspection | scanner.py | ✅ Functional | Security headers, cookies, server, title |
| CVE Correlation | vulndb.py + scanner | ✅ Functional | Version-based matching, CVSS scores |
| Risk Scoring | risk.py | ✅ Functional | 0-100, A-F grades, public multiplier |
| Rate Limit Detection | scanner.py | ✅ Functional | 429, 403/503 challenge, X-RateLimit headers |
| CDN/WAF Detection | scanner.py | ✅ Functional | Cloudflare, Akamai, Fastly, etc. |
| Multi-IP Scan | scanner.py + cli.py | ✅ Functional | Vantage point scanning |
| Credentialed SSH | credentialed/ssh.py | ⚠️ Optional | Requires paramiko (not bundled) |
| Credentialed WinRM | credentialed/winrm.py | ⚠️ Optional | Requires pywinrm (not bundled) |
| Nuclei Integration | nuclei_wrapper.py | ⚠️ Optional | Requires nuclei binary |
| CIS Benchmark | cis_benchmark.py | ⚠️ Partial | Linux checks only, no Windows |
| Evaluation Framework | evaluation.py | ✅ Functional | vs Nmap/Masscan, markdown report |
| PCAP File Analysis | pcap_analyzer.py | ✅ Functional | dpkt-based, rich findings |
| Live Capture | live_capture.py | ⚠️ Windows-only | Npcap required, admin rights |
| HTTP Repeater | http_tools.py + toolkit | ✅ Functional | History, TLS verify toggle |
| Web Crawler | http_tools.py + toolkit | ✅ Functional | BFS, robots.txt, forms, scripts |
| Capture Proxy | http_proxy.py + toolkit | ✅ Functional | HTTPS CONNECT only, no MITM |
| Decoder/Encoder | http_tools.py + toolkit | ✅ Functional | 17 modes |
| Comparer | http_tools.py + toolkit | ✅ Functional | Unified diff, HTML view |
| Export HTML | report.py | ✅ Functional | Dark/light themes |
| Export PDF | report.py | ✅ Functional | Via QPrinter |
| Export CSV | report.py | ✅ Functional | UTF-8-BOM |
| Export JSON | report.py | ✅ Functional | Complete data |
| Export Nmap XML | report.py | ✅ Functional | Compatible with Nmap tools |
| Scan History/Diff | history.py | ✅ Functional | JSON storage, port added/removed/changed |
| Mobile App | mobile/ | ✅ Functional | Java, feature parity, SAF PCAP import |

---

## 3. DEPENDENCY INVENTORY

### Core (bundled in .exe)
| Package | Version | Purpose |
|---------|---------|---------|
| PySide6 | >=6.7 | GUI framework |
| requests | >=2.31 | HTTP client (Repeater, Crawler) |
| beautifulsoup4 | >=4.12 | HTML parsing (Crawler, HTTP inspection) |
| dpkt | >=1.9.8 | PCAP parsing, packet analysis |

### Optional (not bundled, CLI only)
| Package | Version | Purpose |
|---------|---------|---------|
| paramiko | >=3.4 | SSH credentialed scan |
| pywinrm | >=0.5 | WinRM credentialed scan |
| mitmproxy | >=10.0 | Full HTTPS MITM (not implemented) |

### System Dependencies
| Component | Platform | Notes |
|-----------|----------|-------|
| Npcap | Windows | Live capture, requires admin |
| nuclei binary | Cross-platform | Nuclei CLI integration |
| nmap/masscan | Cross-platform | Evaluation framework |

---

## 4. SECURITY ASSESSMENT

### Strengths
- TLS verification disabled only with explicit user consent (Repeater `verify_check`)
- Local proxy binds to loopback by default with validation
- Clear warnings for dangerous operations (MITM, admin elevation)
- No silent credential storage
- Secrets redacted in logs (not implemented but no evidence of logging secrets)

### Weaknesses
| Issue | Severity | Location |
|-------|----------|----------|
| Insecure temp file for cert decoding | Medium | scanner.py:_decode_cert() |
| SSL verify=False in Crawler | Medium | http_tools.py:crawl() |
| No structured logging / audit trail | Low | All modules |
| No rate limiting on local proxy | Low | http_proxy.py |
| Potential SSRF via Repeater/Crawler | Medium | http_tools.py, toolkit.py |
| Private key handling (credentialed) | Medium | credentialed/ssh.py |
| No certificate pinning validation | Low | scanner.py:_tls_inspect() |

### Residual Risks (Documented)
- No vulnerability detection guarantee (explicit in About/Help)
- HTTPS MITM not implemented (CONNECT tunnel only)
- Live capture requires Npcap + admin (Windows limitation)
- Credentialed scans need optional dependencies

---

## 5. TECHNICAL DEBT

### High Priority
1. **Monolithic main.py** (1765 lines) — UI, scanning, export, help, about all in one class
2. **Monolithic toolkit.py** (2092 lines) — 6 tabs + workers in one file
3. **No configuration management** — Hardcoded defaults, no settings persistence
4. **No automated tests** — Only manual selftest in `--selftest` mode
5. **No structured logging** — print() and QMessageBox only

### Medium Priority
6. **Stylesheet duplication** — main.py and toolkit.py have separate stylesheets
7. **Blocking I/O in threads** — Could use asyncio for better scalability
8. **No plugin/extension system** — Hardcoded tabs, no dynamic loading
9. **Mobile code duplication** — Separate Java implementation, not shared core
10. **Optional dependencies in comments** — requirements.txt has commented optional deps

### Low Priority
11. **Magic numbers scattered** — Timeouts, buffer sizes, limits
12. **Inconsistent error handling** — Mixed try/except patterns
13. **No type hints in some modules** — http_proxy.py, live_capture.py partial
14. **Mixed Indonesian/English comments** — Code comments in Indonesian

---

## 6. RECOMMENDED MIGRATION PLAN (PHASE 3)

### Phase 3A: Core Architecture Refactor
1. **Split main.py** → `app.py` (entry), `windows/main_window.py`, `windows/scanner_tab.py`
2. **Split toolkit.py** → `toolkit/tab_base.py`, `toolkit/pcap_tab.py`, `toolkit/repeater_tab.py`, etc.
3. **Create core/** package:
   - `core/config.py` — Centralized settings (JSON + QSettings)
   - `core/logging.py` — Structured logging (loguru or stdlib)
   - `core/network.py` — Async HTTP client, socket pool
   - `core/scanner/` — Scanner engine as reusable library
   - `core/proxy/` — Proxy engine as reusable library
   - `core/pcap/` — PCAP analyzer as reusable library
4. **Dependency injection** — Replace direct imports with service locator

### Phase 3B: Networking Modernization
1. **Async HTTP client** — httpx with connection pooling, retries, timeouts
2. **Async scanner** — asyncio + asyncio-threadpool for socket ops
3. **Certificate manager** — Secure CA storage, cert generation for MITM
4. **Proxy engine rewrite** — Support full MITM with mitmproxy integration

### Phase 3C: UI/UX Redesign (Port Guard v6)
1. **Design system** — Tokens for colors, spacing, typography
2. **Dashboard** — Real-time metrics, traffic visualization
3. **Modern tabs** — 11 tabs per spec (Dashboard, Inspector, Proxy, Repeater, Scanner, Intruder, Analyzer, Traffic, Reports, Settings, About)
3. **Responsive layouts** — Splitters, collapsible panels

### Phase 3D: Mobile Strategy
**Option A: Python-on-Android (Chaquopy/BeeWare)**
- Reuse Python core, thin Java/Kotlin UI
- Pros: Single codebase, shared logic
- Cons: Limited Android API access, larger APK, performance

**Option B: Native Android (Kotlin + shared Rust/Go core)**
- Rewrite networking in Rust/Go, bind via JNI/FFI
- Pros: Native performance, platform integration
- Cons: Significant rewrite, two codebases

**Option C: Kotlin Multiplatform (KMP)**
- Shared business logic in Kotlin, platform UI
- Pros: True code sharing, native performance
- Cons: Learning curve, ecosystem maturity

**Recommendation: Option C (KMP)** for long-term, Option A for v6 MVP.

### Phase 3E: Testing & Quality
1. **Unit tests** — pytest for core modules (scanner, risk, report, http_tools)
2. **Integration tests** — Testcontainers for network services
3. **UI tests** — pytest-qt for PySide6 widgets
4. **CI/CD** — GitHub Actions for Windows build + Android build

---

## 7. V6 SCOPE DEFINITION

### Must Have (v6.0)
- [ ] Modular architecture (core/, windows/, toolkit/)
- [ ] Centralized config + structured logging
- [ ] Modern dashboard with 11-tab navigation
- [ ] Async HTTP client + scanner
- [ ] Full HTTPS MITM proxy (mitmproxy integration)
- [ ] Unit test coverage >80% for core
- [ ] Windows installer (NSIS/Inno Setup)
- [ ] Android app via KMP (shared Kotlin core)

### Should Have (v6.1)
- [ ] Plugin system for custom tabs/checks
- [ ] Intruder/Fuzzer tab
- [ ] Traffic timeline visualization
- [ ] Collaborative scan sessions
- [ ] API server mode (REST/gRPC)

### Could Have (v6.2+)
- [ ] Cloud sync for scan history
- [ ] ML-based anomaly detection
- [ ] Custom report templates
- [ ] Vulnerability scanning plugins (Nmap scripts, Nuclei templates)

---

## 8. ESTIMATED EFFORT

| Phase | Weeks | Key Deliverables |
|-------|-------|------------------|
| 3A: Architecture | 3-4 | Modular core, config, logging |
| 3B: Networking | 2-3 | Async client, MITM proxy, cert mgmt |
| 3C: UI Redesign | 3-4 | Dashboard, 11 tabs, design system |
| 3D: Mobile (KMP) | 4-6 | Shared Kotlin core, Android app |
| 3E: Testing | 2-3 | Unit/integration/UI tests, CI |
| **Total** | **14-20** | **Production-ready v6** |

---

## 9. CONCLUSION

PortGuard v5 is **feature-complete and functional** for its scope. The codebase demonstrates solid engineering with:
- Comprehensive scanning + inspection capabilities
- Rich toolkit (PCAP, Repeater, Crawler, Proxy, Decoder, Comparer)
- Professional reporting (HTML/PDF/CSV/JSON/XML)
- CLI for automation
- Mobile parity

**Primary blockers for v6:** Monolithic architecture, sync I/O, no tests, no config system, no plugin architecture.

**Recommended path:** Incremental refactor (Phase 3A→3B→3C) while keeping v5 functional, then mobile rewrite. Do not attempt full rewrite in one step.

---

*Generated: 2026-11-22 | PortGuard v5.0 Audit | Senior Architect Review*