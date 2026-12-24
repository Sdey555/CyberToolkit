![Python](https://img.shields.io/badge/Python-3.11-blue)
![Version](https://img.shields.io/badge/version-v1.7.0--dev-blue)
![Status](https://img.shields.io/badge/status-Active-success)
![Purpose](https://img.shields.io/badge/Purpose-Educational-orange)

# 🛡️ CyberToolkit

CyberToolkit is a modular cybersecurity toolkit written in Python. The project is built to learn networking, cybersecurity, and software engineering by developing practical security tools using Python libraries and native system utilities.

Each module is developed incrementally with a focus on clean architecture, object-oriented design, reusable components, and proper exception handling.

---

## ✨ Current Features

### 🔍 Port Scanner

A multithreaded TCP port scanner with service and banner detection capabilities.

Features:

- TCP Connect Scan
- Scan custom port ranges
- Scan common ports
- Hostname to IP resolution
- Multithreaded scanning using `ThreadPoolExecutor`
- Configurable timeout
- Configurable worker threads
- Common service labels based on port numbers (not verified service fingerprints)
- Generic TCP banner grabbing
- HTTP Server banner detection
- Port latency measurement
- Scan statistics
- Custom exception handling

---

### 🌐 DNS Lookup

Supports DNS enumeration for:

- A Records
- AAAA Records
- MX Records
- NS Records
- CNAME Records
- PTR (Reverse DNS) Records

Additional features:

- Custom DNS exception handling
- Reverse DNS lookup for resolved IPv4 addresses; IP literals (IPv4/IPv6) perform PTR-only lookup
- Object-oriented modular design

---

### 🌍 WHOIS Lookup

Retrieve WHOIS information for registered domains.

Features:

- Domain validation
- Registrar information
- Registrar URL
- WHOIS server
- Creation / Expiration / Updated dates
- Domain status
- Name servers
- Country
- Organization
- DNSSEC status
- Abuse / contact email extraction
- Lookup timing
- Custom exception handling

---

### 🔐 SSL Certificate Inspector

Inspect SSL/TLS certificates presented by HTTPS servers.

Features:

- HTTPS hostname and URL support
- Custom HTTPS port support
- Hostname validation
- IP address rejection
- TLS connection using SNI
- Certificate retrieval
- Certificate subject and issuer
- Certificate validity dates
- Days remaining until expiration
- Certificate serial number
- Certificate version
- Certificate signature algorithm
- Public key algorithm
- Subject Alternative Names (SAN)
- Inspection timing
- Custom exception handling

#### Supported Input Examples

```text
github.com
www.github.com
https://github.com
https://github.com/login
github.com:443
https://github.com:8443
```

The default HTTPS port `443` is used when no port is specified.

> **SSL Inspection Scope**
>
> The SSL Inspector currently retrieves and analyzes the leaf certificate presented by the HTTPS server. The connection uses Python’s default certificate verification; expired, untrusted or hostname-mismatched certificates may therefore fail before inspection. Full certificate-chain inspection and advanced trust-path reporting are outside the current scope.

---

### 🌐 HTTP Header Analyzer

Inspect HTTP responses and selected security-related headers.

Features:

- HTTP and HTTPS URL support (HTTPS by default)
- HTTP status code and response header inspection
- Security header presence and basic value checks
- HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy analysis
- Cookie security attributes: Secure, HttpOnly and SameSite
- Redirect history and final URL
- Response timing and custom exception handling

> Header checks are informational and do not constitute a comprehensive vulnerability assessment.

---

### 📡 Ping Utility

Measure IPv4 host reachability and round-trip latency using native system commands.

Features:

- Hostname resolution
- Configurable packet count and timeout
- Sent and received packet counts and packet loss
- Minimum, average and maximum round-trip latency
- Structured results and custom exception handling

---

### 🗺️ Traceroute Utility

Discover IPv4 network paths using native system traceroute commands.

Features:

- Hostname resolution
- Configurable maximum hops and probe timeout
- Per-hop router IP addresses and individual probe latencies
- Timed-out probe reporting
- Destination detection and total execution time
- Structured results and custom exception handling

> Missing hop responses do not necessarily indicate an offline destination. Windows sub-millisecond readings are represented by an approximate 0.5 ms value.

---

### 🔑 Hash Utility

- Generate text and file digests with SHA-256 (default), SHA-2, SHA-3, BLAKE2, MD5 and SHA-1.
- Verify text/file hashes using constant-time digest comparison.
- Read files in chunks; preserve text whitespace and support empty text.
- Reject invalid algorithms, digests and file paths.

MD5 and SHA-1 are provided only for legacy checksum compatibility. Fast hashes are not suitable for password storage.

### 📄 JSON Export

After any successful module operation, choose **9. Export last result (JSON)** and enter a new file path. Export includes the module name, toolkit version and structured result. Existing files are not overwritten. Reports can contain hostnames, file paths, network metadata, WHOIS data and HTTP headers; review before sharing. Plaintext hash input and HTTP cookie values are not included.

---

## 📂 Project Structure

```text
CyberToolkit/
│
├── core/
│   ├── controller.py
│   └── exceptions.py
│
├── cli/
│   ├── input.py
│   ├── output.py
│   └── user_menu.py
│
├── modules/
│   ├── port_scanner/
│   │   ├── scanner.py
│   │   ├── banner.py
│   │   ├── models.py
│   │   ├── services.py
│   │   └── exceptions.py
│   │
│   ├── dns_lookup/
│   │   ├── dns_lookup.py
│   │   ├── models.py
│   │   └── exceptions.py
│   │
│   ├── whois_lookup/
│   │   ├── whois_lookup.py
│   │   ├── models.py
│   │   └── exceptions.py
│   │
│   ├── ssl_inspect/
│   │   ├── ssl_inspector.py
│   │   ├── models.py
│   │   └── exceptions.py
│   │
│   ├── http_analyzer/
│   │   ├── http_analyzer.py
│   │   ├── security_header.py
│   │   ├── models.py
│   │   └── exceptions.py
│   │
│   ├── ping/
│   │   ├── ping.py
│   │   ├── models.py
│   │   └── exceptions.py
│   │
│   ├── traceroute/
│   │   ├── traceroute.py
│   │   ├── models.py
│   │   └── exceptions.py
│   └── hash_utility/
│       ├── hash_utility.py
│       ├── models.py
│       └── exceptions.py
│
├── tests/
│   └── test_modules.py
├── .github/workflows/tests.yml
├── assets/
│
├── main.py
├── requirements.txt
├── README.md
└── .gitignore
```

---

## Architecture

- `cli/`: collects input, converts numeric types and formats results.
- `core/controller.py`: dispatches operations through a menu registry and catches `CoreException`.
- `modules/`: independent logic, semantic validation, typed data models and module-specific errors derived from `CoreException`.
- `core/reporting.py`: optional JSON serialization without printing or network activity.

This separation keeps the backend reusable for a future GUI. Modules do not prompt for input or print results.

---

## 🚀 Getting Started

### Requirements

- Python 3.11+
- pip
- Internet connection for network-based tools

### Platform Support

- Windows: tested through v1.6.
- Linux: Ping and Traceroute implementations are included and parser tests cover representative Linux output; native runtime verification is pending. The `ping` and `traceroute` commands must be installed.
- macOS: not currently supported by the Ping and Traceroute modules.

On Fedora, install missing native utilities if necessary:

```bash
sudo dnf install iputils traceroute
```

### Clone the repository

```bash
git clone https://github.com/Sdey555/CyberToolkit.git
cd CyberToolkit
```

### Create a virtual environment

```bash
python -m venv .venv
```

Activate the virtual environment.

#### Windows

```powershell
.venv\Scripts\Activate.ps1
```

#### Linux

```bash
source .venv/bin/activate
```

### Install dependencies

```bash
pip install -r requirements.txt
```

### Run

```bash
python main.py
```

---

## Testing

Run the standard-library test suite after installing dependencies:

```bash
python -m unittest discover -v
```

Tests cover all eight modules, invalid input recovery, repeat scans, JSON export, and representative Windows/Linux parser fixtures. Network-dependent operations are mocked or tested on loopback; no third-party host is scanned by the tests. A GitHub Actions workflow is configured for Python 3.11 on Windows and Ubuntu. Native Windows/Fedora Ping and Traceroute checks remain manual.

---

## 📸 Example Output

### Main Menu

![Main Menu](assets/menu.png)

### Port Scanner

![Port Scanner](assets/port_scanner.png)

### DNS Lookup

![DNS Lookup](assets/dns_lookup.png)

### WHOIS Lookup

![WHOIS Lookup](assets/whoislookup1.png)

![](assets/whoislookup2.png)

### SSL Inspection

![SSL Inspection](assets/ssl_inspect1.png)
![](assets/ssl_inspect2.png)

### HTTP Header Analyzer, Ping and Traceroute

Existing screenshots are from earlier versions; updated screenshots for the newest modules will be added later.

---

## 🛠️ Technologies Used

- Python 3
- `socket`
- `ssl`
- `cryptography`
- `dnspython`
- `python-whois`
- `requests`
- `subprocess`
- `re`
- `ipaddress`
- `concurrent.futures`
- `dataclasses`
- `hashlib` and `hmac`
- `json` and `unittest`
- Object-Oriented Programming (OOP)
- Git & GitHub

---

## 🎯 Learning Objectives

This project is helping me learn:

- Network Programming
- Cybersecurity Fundamentals
- Python Software Engineering
- Object-Oriented Design
- Modular Application Design
- Exception Handling
- Multithreading
- DNS Protocol
- WHOIS Protocol
- TLS / SSL Fundamentals
- X.509 Certificates
- HTTP Security Headers and Cookie Attributes
- ICMP, Round-Trip Latency and TTL-based Route Discovery
- Cross-platform Command Execution
- Clean Code Practices
- Git Workflow & Versioning

---

## 🚧 Roadmap

### ✅ Completed

- Multithreaded TCP Port Scanner
- DNS Lookup Module
- WHOIS Lookup Module
- SSL Certificate Inspector
- HTTP Header Analyzer
- Ping Utility
- Traceroute Utility
- Hash Generation and Verification
- JSON Export
- Automated Regression Tests

### Planned

- 🔜 Password Generation and Strength Analysis
- 🔜 Unified Reconnaissance
- 🔜 Native Linux Runtime Verification
- 🔜 GUI
- 🔜 Custom Parallel Traceroute Engine (future release)

---

## ⚠️ Disclaimer

CyberToolkit is intended for educational and authorized security testing purposes only.

Only use this software on systems you own or have explicit permission to assess.

---

## 👨‍💻 Author

**Shuvadip Dey**

Computer Science & Engineering Student

Building CyberToolkit as a long-term learning project in networking, cybersecurity, and software engineering.
