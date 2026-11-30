<div align="center">

# ☠ THE PUNISHER

Defensive OSINT & Digital Forensics Toolkit for Authorized Investigators
Forensic Teams · OSINT Analysts · Legal Professionals

![Banner 1](assets/file_00000000d13c820bb2b55e84f020da72.png)

### SCAMMER HUNTING & TESTING TOOLKIT

<img src="https://img.shields.io/badge/THE--PUNISHER%20EDITION-111111?style=for-the-badge&logo=github&logoColor=white" alt="The Punisher">
<img src="https://img.shields.io/badge/SECURITY-RESEARCH-B91C1C?style=for-the-badge" alt="Security Research">
<img src="https://img.shields.io/badge/BUILD-ENGINEERED-374151?style=for-the-badge" alt="Build">

<br>

<img src="https://img.shields.io/github/stars/sylhetyhackvenger/THE-PUNISHER?style=for-the-badge&logo=github&color=E5E7EB" alt="GitHub Stars">
<img src="https://img.shields.io/github/forks/sylhetyhackvenger/THE-PUNISHER?style=for-the-badge&logo=github&color=991B1B" alt="GitHub Forks">
<img src="https://img.shields.io/github/issues/sylhetyhackvenger/THE-PUNISHER?style=for-the-badge&color=DC2626" alt="GitHub Issues">

<br>

<img src="https://img.shields.io/github/last-commit/sylhetyhackvenger/THE-PUNISHER?style=for-the-badge&color=6B7280" alt="Last Commit">
<img src="https://img.shields.io/github/repo-size/sylhetyhackvenger/THE-PUNISHER?style=for-the-badge&color=374151" alt="Repository Size">
<img src="https://img.shields.io/github/languages/count/sylhetyhackvenger/THE-PUNISHER?style=for-the-badge&color=991B1B" alt="Languages">

<br>

<img src="https://img.shields.io/github/languages/top/sylhetyhackvenger/THE-PUNISHER?style=for-the-badge&color=E5E7EB" alt="Primary Language">
<img src="https://img.shields.io/github/watchers/sylhetyhackvenger/THE-PUNISHER?style=for-the-badge&color=DC2626" alt="Watchers">

<br><br>

<strong>REPORTING • ENGINEERING • FRAUD & SCAMMER HUNTING • RESEARCH</strong>

<p>
Built for controlled security research, technical experimentation,
and authorized testing environments.
</p>

<br>

<sub>THE PUNISHER // SECURITY RESEARCH DIVISION</sub>

</div>

⚠️ RESTRICTED TOOL — NOT FOR GENERAL PUBLIC USE ⚠️

Designed exclusively for forensic investigators, OSINT analysts, and legal counsel operating under proper lawful authorization.

</div>

---

📖 Table of Contents

· Overview
· ⚠️ Critical Legal Notice
· Who This Tool Is For
· Who This Tool Is NOT For
· Key Features
· Architecture
· Installation
· Configuration
· Case Management System
· Command Reference
  · Link Investigation
  · Batch Link Scanning
  · IP Reconnaissance
  · Phone Number Analysis
  · Email Header Forensics
  · Document Metadata Extraction
  · Image EXIF Analysis
  · Batch EXIF Scanning
  · WhatsApp Chat Analysis
  · Instagram Data Analysis
  · Telegram Chat Analysis
  · Victim Support Resources
  · Reverse Engineering Module
· Multilingual Threat Detection
· Evidence Integrity & Chain of Custody
· Detailed Verdict Scoring
· Sample Workflows
· Report Structures
· Operational Security (OpSec)
· Limitations & Caveats
· Troubleshooting
· Contributing
· License & Disclaimer
· Acknowledgments

---

🔍 Overview

THE-PUNISHER is a self-contained, offline-first digital forensics and defensive OSINT toolkit built for professional investigators. It is engineered to assist forensic teams, OSINT analysts, and legal professionals in collecting, analyzing, and preserving evidence — safely, lawfully, and with chain-of-custody guarantees.

Unlike commercial forensic suites, THE-PUNISHER is:

· Self-powered — no external API keys, no telemetry, no third-party cloud dependencies.
· Tamper-evident — every action is recorded in a cryptographically chained timeline (SHA-256 hash-chain).
· Multilingual — native threat-detection pattern libraries for 25+ languages, including Bengali (and its Chittagong/Sylheti dialects), Hindi, Arabic, Chinese (Simplified & Traditional), Japanese, Tagalog, Cebuano, Javanese, Sundanese, Turkish, German, French, Russian, Tamil, Malayalam, Korean, Indonesian, Burmese, Vietnamese, Nepali, Urdu, Swedish, Spanish, and Portuguese.
· Evidence-grade — atomic JSON/CSV report writes with per-file SHA-256 fingerprints for every analyzed artifact.

The tool is delivered as a single Python file for maximum portability, auditability, and forensic reproducibility. Investigators can review the entire source in one sitting — a fundamental requirement for evidentiary software that may be challenged in court.

---

⚠️ Critical Legal Notice

READ THIS BEFORE USING THE TOOL

THE-PUNISHER is a restricted-use tool. It is designed for:

· Digital forensics examiners investigating their own laboratory cases
· OSINT analysts with explicit, documented authorization
· Legal counsel preparing cases involving digital evidence
· Victim support personnel assisting verified victims of harassment, fraud, or sextortion

The tool will refuse to run until the user acknowledges an on-screen Authorized-Use Acknowledgment. The acknowledgment is timestamped and stored in .authorized_use_ack with host fingerprint, user identity, and platform details.

What the Tool Will Refuse to Do

· Resolve or connect to private, loopback, or link-local IP addresses (SSRF mitigation)
· Follow redirects that would enter private networks
· Contact any external API that would exfiltrate case data
· Run without explicit acknowledgment

Your Legal Obligations as an Investigator

1. Written authorization must exist for every case (client engagement letter, court order, or self-authorization as a victim).
2. Preserve originals — never analyze evidence directly. Always work on forensic copies.
3. Log everything — the tool's timeline is your friend, but it is not a substitute for formal documentation.
4. Respect local law — stalking, harassment, data-protection, and computer-misuse laws vary by jurisdiction.
5. Hand off, don't confront — the tool collects evidence; it does not interact with subjects.

Misuse of this tool may violate the U.S. Computer Fraud and Abuse Act (18 U.S.C. § 1030), the U.K. Computer Misuse Act 1990, the EU Directive 2013/40/EU, India's IT Act 2000, Bangladesh's Cyber Security Act 2023, and equivalent legislation worldwide.

---

👥 Who This Tool Is For

Role Use Case
Digital Forensics Examiner Extract and hash metadata from image/APK/document artifacts in an evidential chain
OSINT Analyst Assess suspicious URLs, IPs, and phone numbers for scam/threat indicators
Legal Counsel Build a defensible timeline of harassment, fraud, or sextortion incidents
Victim Support Worker Guide verified victims through lawful reporting without re-traumatization
Threat Intelligence Analyst Profile mobile APKs and JWTs statically without execution
Academic Researcher Study multilingual scam patterns in a controlled, ethical environment

---

🚫 Who This Tool Is NOT For

THE-PUNISHER is deliberately not suitable for the general public. Do not use this tool if any of the following apply:

· ❌ You are curious about a link a friend sent you. — Use a plain browser sandbox instead.
· ❌ You want to "investigate" an ex-partner, coworker, or neighbor. — That is stalking and is illegal.
· ❌ You are a victim of ongoing, active violence. — Call emergency services immediately. Do not run forensic tooling before contacting police.
· ❌ You do not have written authorization to investigate the target.
· ❌ You cannot read a Python traceback and interpret what a "hash mismatch" means.
· ❌ You are under 18. — This tool is intended for professional investigators.
· ❌ You plan to confront or "expose" a subject. — Evidence collection is not confrontation.

The tool's jargon-heavy JSON output, forensic assumptions, and refusal to warn about false positives are intentional friction — they ensure only trained investigators can meaningfully interpret results.

---

✨ Key Features

🔒 Evidence Integrity

· SHA-256 hash-chain timeline — every case event links to the previous event's hash
· verify-chain command — mathematically proves the timeline has not been edited
· Per-artifact SHA-256 fingerprints on every report, snapshot, and evidence file
· Atomic writes — evidence files are written to a temp file, fsync'd, then atomically renamed (no partial evidence)
· Chain genesis — the first event references a fixed 64-zero genesis hash, making the chain root unambiguous

🌐 Link & URL Investigation

· Redirect chain analysis with per-hop blocking of private-network pivots
· TLS certificate forensics — full subject/issuer/SAN/fingerprint/expiry extraction
· DOM fingerprinting — form actions, iframes, meta-refresh, hidden inputs, script inventory
· Cloaking detection — compares browser-UA and bot-UA responses for divergence
· Brand-similarity scoring — Levenshtein + keyboard-adjacency lookalike detection against 100+ brands
· TLD risk scoring — 30+ suspicious TLDs (.tk, .ml, .zip, .top, etc.)
· Multilingual phishing keyword detection — 11 language dictionaries

📱 Mobile App Forensics

· APK static analysis — manifest permission extraction, dangerous-permission flagging, DEX string scanning, embedded URL/domain/email extraction, native-lib inventory
· No execution — the APK is never run; all analysis is on the ZIP bytes

🧬 Token & Credential Forensics

· JWT decoding — header/payload/claims analysis
· Algorithm-confusion warnings — alg=none, HMAC downgrade, jku/jwk abuse indicators
· Privilege-claim detection — admin, role=root, etc.
· Expiry analysis — flags long-lived tokens

🖼️ Media & Document Forensics

· EXIF extraction — camera make/model, timestamps, GPS decimal conversion
· Batch EXIF scanning — recursive directory walk with GPS clustering and CSV export
· PDF metadata — author/creator/producer, JavaScript detection, /OpenAction warnings
· OOXML metadata — core.xml and app.xml parsing, VBA macro detection, embedded-object detection

📨 Message Log Analysis

· WhatsApp chat export parser — handles iOS and Android formats, multi-line messages, sender frequency, red-flag extraction
· Instagram JSON export parser — mojibake auto-repair (common with non-Latin names), timestamp normalization
· Telegram JSON export parser — handles text-entity arrays, sender frequency

🌍 Multilingual Threat Detection

· 25+ languages including regional dialects (Sylheti, Chittagonian, Cebuano, Javanese, Sundanese)
· 14 threat categories — violence, stalking, sextortion, OTP theft, seed-phrase theft, crypto demands, romance bait, police impersonation, investment fraud, phishing bait
· Three sensitivity levels — high / medium / low — control false-positive rates

🧾 Victim Support Registry

· 6 country templates (BD, US, UK, EU, IN, AU) with verified reporting channels
· Legal framework references per jurisdiction
· Self-care and recovery-scam warnings — the tool actively warns victims against "recovery agent" scams

---

🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      THE-PUNISHER (single file)                 │
│                                                                 │
│  ┌────────────┐  ┌────────────┐  ┌──────────────┐  ┌─────────┐ │
│  │  Case      │  │  Evidence  │  │  Detection   │  │  Report │ │
│  │  Manager   │──│  Chain     │──│  Engine      │──│  Writer │ │
│  └────────────┘  └────────────┘  └──────────────┘  └─────────┘ │
│         │              │                │                │     │
│         ▼              ▼                ▼                ▼     │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │  punisher_cases/<case>/                                  │  │
│  │    ├── timeline.json          (hash-chained events)      │  │
│  │    ├── link_*.json            (URL analyses)             │  │
│  │    ├── link_*_snapshot.html   (DOM snapshots)            │  │
│  │    ├── batch_exif.csv         (GPS clusters)             │  │
│  │    ├── re_apk_*.json          (APK analysis)             │  │
│  │    └── ...                                               │  │
│  └──────────────────────────────────────────────────────────┘  │
│                                                                 │
│  No network calls to external APIs.                             │
│  No telemetry. No phone-home. No cloud.                        │
└─────────────────────────────────────────────────────────────────┘
```

Data Flow

1. Acknowledgment → user confirms authorized use → ack written
2. Case selection → case directory created → timeline initialized
3. Investigation → evidence collected → hashed → written atomically → appended to timeline
4. Reporting → JSON/CSV emitted → investigator forwards to legal/law enforcement

---

💾 Installation

Prerequisites

· Python 3.8 or higher
· Pillow (optional — required for EXIF/metadata analysis)
· whois command (optional — improves domain/IP WHOIS quality)
· dig command (optional — improves CNAME-chain discovery)

Quick Install

![Banner 2](assets/file_000000007218820bac451b7e91117e72.png)

```bash
# Clone or download
git clone https://github.com/<org>/the-punisher.git
cd the-punisher

# Make executable
chmod +x THE-PUNISHER.py

# Optional: install Pillow for EXIF
pip install Pillow

# Verify integrity BEFORE first use (forensic best practice)
sha256sum THE-PUNISHER.py > THE-PUNISHER.sha256
```

Verify Installation

```bash
./THE-PUNISHER.py --help
```

You should see the banner and subcommand list. If you see a traceback, ensure Python 3.8+ is on your PATH.

Forensic tip: For high-assurance evidence collection, freeze the tool's hash in your case file before running any analysis. If the tool is updated mid-case, re-acknowledge and record the new hash.

---

⚙️ Configuration

THE-PUNISHER is configured through constants at the top of the file. There is no external config file — this is intentional, so the entire configuration is captured in the tool's hash for evidentiary integrity.

Constant Default Purpose
CASE_DIR ./punisher_cases Root directory for all case files
CACHE_TTL_SECONDS 21600 (6h) Lifetime of cached lookups
MAX_REDIRECTS 10 Hop limit for redirect chain analysis
MAX_BODY_BYTES 3,000,000 Max response size captured per fetch
MAX_HTML_PREVIEW 4000 Bytes of HTML retained in reports
USER_AGENT Chrome 121 UA Default browser UA
SENSITIVITY high Default threat-detection sensitivity

To change defaults, edit the source and record the new file hash in your case file. Never patch a running investigation's tool.

---

🗂️ Case Management System

Case Lifecycle

```
       ┌─────────────────────────────────────────────────────────┐
       │  1. Acknowledge authorized use (one-time, per machine)   │
       └───────────────────────────┬─────────────────────────────┘
                                   ▼
       ┌─────────────────────────────────────────────────────────┐
       │  2. Select/create case → case dir + timeline initialized │
       └───────────────────────────┬─────────────────────────────┘
                                   ▼
       ┌─────────────────────────────────────────────────────────┐
       │  3. Run analyses → each writes a hashed artifact        │
       └───────────────────────────┬─────────────────────────────┘
                                   ▼
       ┌─────────────────────────────────────────────────────────┐
       │  4. Verify chain → mathematically prove integrity       │
       └───────────────────────────┬─────────────────────────────┘
                                   ▼
       ┌─────────────────────────────────────────────────────────┐
       │  5. Export case dir → hand off to legal/law enforcement  │
       └─────────────────────────────────────────────────────────┘
```

Directory Layout

```
punisher_cases/
├── .authorized_use_ack          ← signed acknowledgment record
├── .active_case                 ← currently active case name
├── .cache/                      ← 6-hour lookup cache (safe to delete)
├── .tools/                      ← reserved for bundled utilities
└── <case-name>/
    ├── .initialized             ← creation timestamp
    ├── timeline.json            ← hash-chained event log
    ├── link_20260115_143022.json
    ├── link_20260115_143022_snapshot.html
    ├── link_batch_20260115_1435.csv
    ├── batch_exif.json
    ├── batch_exif.csv
    ├── whatsapp_analysis.json
    ├── instagram_analysis.json
    ├── telegram_analysis.json
    ├── re_apk_<name>.json
    └── ...
```

Timeline Event Structure

Each event in timeline.json is:

```json
{
  "timestamp_utc": "2026-01-15T14:30:22.114+00:00",
  "type": "link_investigation",
  "details": {
    "url": "https://example.com/",
    "verdict": "SUSPICIOUS",
    "score": 62,
    "report": "punisher_cases/case-001/link_20260115_143022.json"
  },
  "prev_hash": "0000…0000",
  "self_hash": "9a7c3d4b…"
}
```

The self_hash is computed as SHA-256(JSON-canonical(timestamp_utc, type, details, prev_hash)). The next event's prev_hash must equal this event's self_hash. Any tampering with any field breaks the chain at the tampered event — detectable via verify-chain.

---

📚 Command Reference

Invocation Basics

```bash
./THE-PUNISHER.py <subcommand> [options]
```

Every subcommand accepts:

· --case <name> — attach analysis to a case (recommended for real work)
· --no-cache — bypass the 6-hour lookup cache

---

🔗 Link Investigation

```bash
./THE-PUNISHER.py link https://suspicious-site.example/path?token=xyz --case case-001 --deep
```

What it collects:

Category Fields
URL Scheme, hostname, path, query, length, user-info presence
DNS All A/AAAA records
TLS Version, cipher, bits, subject, issuer, SANs, expiry state, SHA-256 fingerprint of DER
Redirects Every hop (status, location), block reasons, loop detection
Feeds Reverse DNS, WHOIS (registrar, creation date, name servers, country)
Cloaking Browser-UA vs bot-UA body hashes, status codes, size divergence
HTML Title, generator, lang, forms (action/method/has-password/hidden-fields), iframes, external scripts, inline-JS byte count, img count, meta-refresh, base href, favicon
Lookalikes Levenshtein distance to 100+ brands, keyboard-swap variants, brand-embedding detection
Phishing keywords Multilingual matches from 11 dictionaries
Deep fingerprint /robots.txt, /sitemap.xml, /wp-login.php, /admin/, /.well-known/security.txt, /.git/HEAD

Output: JSON printed to stdout, optionally written to punisher_cases/<case>/link_<timestamp>.json plus a raw DOM snapshot link_<timestamp>_snapshot.html.

Verdict levels: LOW_RISK → CAUTION → SUSPICIOUS → HIGH_RISK

---

📦 Batch Link Scanning

```bash
./THE-PUNISHER.py link-batch urls.txt --case case-001
```

urls.txt is one URL per line, # for comments. Results are ranked by risk score and written to both JSON and CSV (perfect for counsel summaries and spreadsheet review).

CSV columns:

```
rank, url, hostname, verdict, score, confidence, top_reason, sha256_of_report
```

---

🌐 IP Reconnaissance

```bash
./THE-PUNISHER.py ip 203.0.113.42 --case case-001
```

What it collects:

· Reverse DNS (PTR)
· WHOIS (network name, org, country, CIDR, abuse contact)
· RIR registry data
· Caveats (geolocation ≠ physical location; VPN/Tor/CGNAT distort attribution)

Note: ip_recon cannot and will not attempt to determine a person's physical location from an IP address. The tool explicitly warns that geolocation is server/network registration, not live position. This is a deliberate anti-doxxing safeguard.

---

📞 Phone Number Analysis

```bash
./THE-PUNISHER.py phone "+8801712345678" --case case-001
```

What it produces:

· E.164 normalization
· Country + country code (via local prefix table)
· National format
· Subscriber digit count
· Action plan — country-specific reporting channels (BTRC for BD, PTA for PK, TRAI/cybercrime.gov.in for IN, 7726 for US/UK, Scamwatch for AU, etc.)

The tool never calls, messages, or probes the number. It only analyzes the digits you provide and generates a report-the-number action plan. This is a hard design constraint to prevent harassment.

---

📨 Email Header Forensics

```bash
./THE-PUNISHER.py eml suspicious.eml --case case-001
```

Accepts a saved .eml file (from Gmail "Download Original", Outlook "Save as", etc.) and parses:

· SHA-256 of the raw file (evidentiary fingerprint)
· All Received: headers with IP extraction
· Hop count and header-chain warnings (>8 hops = suspicious)
· SPF / DKIM / DMARC presence and result
· From vs Reply-To vs Return-Path domain divergence warning
· X-Originating-IP, X-Mailer, Message-ID

This tool does not send any emails, and does not contact the sender. It is pure header analysis.

---

📄 Document Metadata Extraction

```bash
./THE-PUNISHER.py doc-report evidence.pdf --case case-001
```

Supported formats:

Format What is extracted
PDF /Author, /Creator, /Producer, /Title, /CreationDate, /ModDate, /Subject, /Keywords; warnings for /JavaScript, /OpenAction, /EmbeddedFile
DOCX/XLSX/PPTX/ODT/ODS/ODP docProps/core.xml + docProps/app.xml fields; VBA macro detection; embedded-object detection
Everything else Filesystem metadata only

---

🖼️ Image EXIF Analysis

```bash
./THE-PUNISHER.py meta photo.jpg --geocode --case case-001
```

Extraction:

· Full EXIF block (camera Make/Model, LensModel, DateTime, Software, Orientation, etc.)
· GPS lat/lon in decimal
· Optional --geocode — reverse-lookup GPS via OpenStreetMap Nominatim (external service — use only if warranted)

Privacy warning: Reverse-geocoding an image is effectively determining where the photographer was standing. The tool will not automatically geocode; you must pass --geocode explicitly. Use only when authorized by your case scope.

---

📂 Batch EXIF Scanning

```bash
./THE-PUNISHER.py batch-exif ./photos/ --case case-001 --geocode
```

Recursively walks ./photos/, extracts EXIF from every .jpg/.jpeg/.png/.tif/.tiff/.heic/.webp, produces:

· Per-image JSON entries with SHA-256
· GPS clusters — images bucketed by rounded lat/lon, useful for "was this photo taken at location X?"
· CSV export with one row per image (for counsel review)
· Warning: "Missing GPS != safe" — absence of GPS metadata is not exculpatory

---

💬 WhatsApp Chat Analysis

```bash
./THE-PUNISHER.py whatsapp chat.txt --case case-001 --sensitivity high
```

Accepts the .txt export produced by WhatsApp's "Export Chat → Without Media". Handles:

· iOS format: [DD/MM/YY, HH:MM:SS] Sender: message
· Android format: DD/MM/YY, HH:MM Sender: message
· Multi-line messages (continuation lines)
· Unicode narrow no-break spaces (WhatsApp inserts these)

Produces:

· Message count, sender frequency
· Red-flag counts (labeled threats/fraud patterns)
· Locale distribution (which languages the threats appeared in)
· All flagged messages with match snippets
· First/last timestamp

---

📸 Instagram Data Analysis

```bash
./THE-PUNISHER.py insta messages.json --case case-001
```

Accepts the JSON export from Instagram "Download Your Information". Features:

· Mojibake auto-repair — Instagram's exports frequently produce garbled non-Latin names (e.g., à¦®à§‹à¦¹à¦¾à¦®à§à¦®à¦¦); the tool attempts latin-1 → utf-8 recovery
· Timestamp normalization (from ms epoch)
· Per-participant frequency
· Red-flag extraction with multilingual patterns

---

✈️ Telegram Chat Analysis

```bash
./THE-PUNISHER.py telegram result.json --case case-001
```

Accepts Telegram Desktop's "Export chat history → JSON". Handles the Telegram text-entity array format ({"type":"bold","text":"..."}) and normalizes it to plain text before scanning.

---

🛟 Victim Support Resources

```bash
./THE-PUNISHER.py victim-support --country bd --case case-001
```

Supported countries: bd, us, uk, eu, in, au

Produces a structured resource pack:

· Verified reporting channels (name, URL, phone) — no shady "recovery agent" links
· Legal framework for the jurisdiction (e.g., Bangladesh Cyber Security Act 2023, UK Computer Misuse Act 1990, US 18 U.S.C. §1030)
· Evidence tips (e.g., "Include a Bengali translation of foreign-language messages")
· Self-care checklist
· Recovery-scam warning — explicitly warns that any "recovery agent" asking for upfront fees is a second scam

This is the tool's most important feature for the victim-facing side of the work. It is designed to be printed out and handed to a victim, not to be silently consumed.

---

⚙️ Reverse Engineering Module

RE-1 — Domain Takeover Fingerprint

```bash
./THE-PUNISHER.py re-domain-takeover example.com --case case-001
```

Detects dangling CNAMEs to deprovisioned SaaS services — a common cause of subdomain takeover.

Detects 30+ services including:

· AWS S3 / CloudFront
· Heroku / Herokuapp
· GitHub Pages
· Azure Websites / Blob / TrafficManager
· Netlify / Vercel / Surge
· Pantheon / Fastly
· ReadTheDocs / Bitbucket
· Google Cloud Storage
· WPEngine / Shopify
· Zendesk / Statuspage / Desk / Freshdesk
· Unbounce / Tumblr / WordPress.com / Ghost / Substack

Verdicts: NO_OBVIOUS_TAKEOVER, REVIEW, LIKELY_TAKEOVER

---

RE-2 — JWT / Token Forensics

```bash
./THE-PUNISHER.py re-jwt "<jwt-token>" --case case-001
```

Decodes the header and payload (base64url), then runs a security heuristic battery:

Check Severity
alg=none CRITICAL
HMAC (HS256/384/512) signing INFO
Asymmetric (RS* / ES*) INFO
jku header present HIGH
jwk embedded HIGH
kid looks suspicious (.., /) HIGH
Expired token HIGH
iat in future MEDIUM
admin=true or role=root/superuser HIGH

No signature verification is attempted. The tool assumes the investigator has the signing key out-of-band if verification is required.

---

RE-3 — APK Static Analysis

```bash
./THE-PUNISHER.py re-apk suspicious.apk --case case-001
```

Pure static analysis — the APK is never executed.

Extracts:

· Manifest — package name, declared permissions
· Dangerous permissions — SMS read/send/receive, contacts, call log, audio record, camera, location, install-packages, accessibility service, device-admin
· DEX count — number of classes*.dex files
· Native libraries — all .so files
· Assets — top-level assets inventory
· URLs / domains / emails — regex-extracted from DEX, .so, and XML blobs
· Suspicious strings — powershell -enc, meterpreter, xmrig, keylog, ransomware, reverse shell, mimikatz, etc.

Verdicts: INFO, HIGH_RISK_PERMISSIONS, SUSPICIOUS_STRINGS_FOUND

---

🌍 Multilingual Threat Detection

THE-PUNISHER's threat-detection engine ships with pattern libraries for 25+ languages / dialects, developed in consultation with native speakers and informed by documented scam campaigns.

Supported Languages

Code Language / Dialect Threat Coverage
en English ✓ Full (all 14 categories)
bn Bengali ✓ Violence, money, sextortion, OTP
hi Hindi ✓ Violence, money, sextortion, OTP
ar Arabic ✓ Violence, money, sextortion, OTP
zh Chinese (Simplified) ✓ Violence, money, sextortion, OTP, crypto
zh-TW Chinese (Traditional) ✓ Same as Simplified
ja Japanese ✓ Violence, money, sextortion, OTP
tl Tagalog ✓ Violence, money, sextortion, OTP
ceb Cebuano ✓ Violence, money, sextortion, OTP
jv Javanese ✓ Violence, money, sextortion, OTP
su Sundanese ✓ Violence, money, sextortion, OTP
syl Sylheti (Bengali dialect) ✓ Violence, money, sextortion, OTP
ctg Chittagonian (Bengali dialect) ✓ Violence, money, sextortion, OTP
tr Turkish ✓ Violence, money, sextortion, OTP
de German ✓ Violence, money, sextortion, OTP
fr French ✓ Violence, money, sextortion, OTP
ru Russian ✓ Violence, money, sextortion, OTP
ta Tamil ✓ Violence, money, sextortion, OTP
ml Malayalam ✓ Violence, money, sextortion, OTP
ko Korean ✓ Violence, money, sextortion, OTP
id Indonesian ✓ Violence, money, sextortion, OTP
my Burmese ✓ Violence, money, sextortion, OTP
vi Vietnamese ✓ Violence, money, sextortion, OTP
ne Nepali ✓ Violence, money, sextortion, OTP
ur Urdu ✓ Violence, money, sextortion, OTP
sv Swedish ✓ Violence, money, sextortion, OTP
es Spanish ✓ Violence, money, sextortion, OTP
pt Portuguese ✓ Violence, money, sextortion, OTP

Threat Categories

Label Meaning
threat:violence Explicit physical harm threats
threat:stalking "I'll find you" style pursuit
threat:menace Menacing language short of direct violence
sextortion:leak-threat Threat to leak intimate images
fraud:money-ask Direct money demand
fraud:crypto-demanded Crypto-specific demand
fraud:gift-card-ask Gift-card scam
fraud:otp-request OTP/2FA theft
fraud:seed-request Seed-phrase/private-key theft
fraud:romance-bait Romance-to-money pivot
fraud:police-impersonation Fake-officer scam
fraud:investment Fake-investment pitch
phish:click-bait "Click here to verify" pattern
suspicious:shortened-url bit.ly, tinyurl, etc.

Sensitivity Levels

Level Behavior
high All categories. Most thorough. Highest false-positive rate. Use for initial triage.
medium Excludes soft patterns (gift-card-ask, otp-request, seed-request, shortened-URL). Use for high-volume triage.
low Only the highest-confidence categories (violence, stalking, leak-threat, crypto-demanded, police-impersonation). Use for counsel-facing reports where false positives are unacceptable.

Critical caveat: These are regex patterns. They will miss sarcasm, negation ("I would never hurt you"), hypotheticals, and quoted speech. All flagged matches must be human-reviewed before they are described as evidence.

---

🔐 Evidence Integrity & Chain of Custody

The Hash-Chain Protocol

THE-PUNISHER implements a linear hash chain for the case timeline. Each event's self_hash is:

```
self_hash = SHA-256( "{"timestamp_utc":"…","details":{…},"prev_hash":"…","type":"…"}" )
```

Where the JSON string is canonicalized (sorted keys, no whitespace) so hashes are reproducible across platforms and Python versions.

The first event's prev_hash is "0000...0000" (64 zeros) — the genesis.

Verifying a Case

```bash
./THE-PUNISHER.py verify-chain case-001
```

Output on success:

```json
{"ok": true, "events": 47, "head": "9a7c3d4b…"}
```

Output on failure:

```json
{"ok": false, "broken_at": 23, "reason": "self_hash mismatch"}
```

If you see broken_at: N, event N (zero-indexed) has been tampered with or corrupted. The entire chain from N onward must be treated as unreliable.

What the Chain Does NOT Prove

· ❌ It does not prove the tool itself was not tampered with. You must independently record the tool's SHA-256.
· ❌ It does not prove the evidence files (JSON, HTML, CSV) were not modified after the timeline entry was written. To close this gap, record the SHA-256 of every report file at the moment you write it (the tool does this in report["sha256"] and in the CSV sha256_of_report column).
· ❌ It does not prove the underlying web page, email, or APK was authentic at the time you captured it. For that, you need a trusted timestamping authority (e.g., a qualified TSA under eIDAS / RFC 3161).

Best-Practice Handoff Procedure

1. Run verify-chain <case> immediately before handing off. Screenshot the output.
2. Run sha256sum punisher_cases/<case>/*.json punisher_cases/<case>/*.csv punisher_cases/<case>/*.html > case_manifest.sha256.
3. Include case_manifest.sha256, the tool's SHA-256, and a copy of THE-PUNISHER.py in the handoff package.
4. Preserve the original case directory on write-once media (or hash a compressed tarball).

---

📊 Detailed Verdict Scoring

Link investigations produce a score out of 100+ with breakdown by category. Higher = more suspicious.

Category Weights

Category Max Contribution Examples
tls ~70 Expired cert (+30), verification failure (+20), weak cipher (+15), no SANs (+5)
infrastructure ~80 Raw IP hostname (+25), punycode (+20), long redirect (+8), blocked redirect (+15), long hostname (+8), deep subdomains (+6)
content ~45 Password field (+10), cross-host form action (+18), iframes (+4), many hidden inputs (+6), meta-refresh (+5)
pattern ~30 Suspicious TLD (+12), 5 per phishing keyword
lookalike ~66 22 per lookalike hit (Levenshtein / keyboard / embed)
reputation reserved Currently unused (self-powered mode)

Verdict Thresholds

Score Verdict Confidence
≥ 80 HIGH_RISK high
50–79 SUSPICIOUS medium
20–49 CAUTION low
0–19 LOW_RISK low

Thresholds are heuristics, not legal standards. A HIGH_RISK score is a triage signal, not a finding of fact. Never write "the tool proves this site is malicious" in a report. Write "the tool flagged this site as HIGH_RISK with score 87 due to [reasons]".

---

🧪 Sample Workflows

Workflow 1 — Investigating a Sextortion Email

```bash
# 1. Set up case
./THE-PUNISHER.py link https://example.com/ --case sextortion-2026-001

# 2. Analyze the email headers
./THE-PUNISHER.py eml scammer_email.eml --case sextortion-2026-001

# 3. Pull WHOIS / IP data from the email's sending IP
./THE-PUNISHER.py ip 203.0.113.42 --case sextortion-2026-001

# 4. Extract any URLs and batch-analyze them
./THE-PUNISHER.py link-batch urls_from_email.txt --case sextortion-2026-001

# 5. Get victim-support resources for the victim's country
./THE-PUNISHER.py victim-support --country bd --case sextortion-2026-001

# 6. Verify the evidence chain
./THE-PUNISHER.py verify-chain sextortion-2026-001

# 7. Hash the case for handoff
sha256sum punisher_cases/sextortion-2026-001/*.json > case_manifest.sha256
```

Workflow 2 — Analyzing a Suspicious Android App Sent to a Victim

```bash
# 1. Analyze the APK statically
./THE-PUNISHER.py re-apk whatsapp-plus.apk --case apk-triage-2026-014

# 2. Extract any C2 URLs it embeds — check them in a batch
grep -o 'https\?://[^"]*' punisher_cases/apk-triage-2026-014/re_apk_*.json \
  | sort -u > c2_candidates.txt
./THE-PUNISHER.py link-batch c2_candidates.txt --case apk-triage-2026-014

# 3. Verify and hash
./THE-PUNISHER.py verify-chain apk-triage-2026-014
```

Workflow 3 — Multi-Language Harassment Chat Review

```bash
# 1. Load the WhatsApp export
./THE-PUNISHER.py whatsapp chat_with_harasser.txt --case harassment-2026-022

# 2. Load the Instagram DM export
./THE-PUNISHER.py insta messages.json --case harassment-2026-022

# 3. Load Telegram export
./THE-PUNISHER.py telegram result.json --case harassment-2026-022

# 4. Use low-sensitivity for counsel-facing red flags
./THE-PUNISHER.py whatsapp chat.txt --case harassment-2026-022 --sensitivity low

# 5. Verify and hand off
./THE-PUNISHER.py verify-chain harassment-2026-022
```

Workflow 4 — Domain-Takeover Triage for a Client

```bash
./THE-PUNISHER.py re-domain-takeover client-site.example --case dt-check-2026-033
./THE-PUNISHER.py re-jwt "<captured_token>" --case dt-check-2026-033
```

---

📁 Report Structures

Every report type follows a stable JSON schema. A brief tour:

link_<timestamp>.json

```json
{
  "input": "…",
  "url": "…",
  "hostname": "…",
  "scheme": "https",
  "path": "…",
  "query": "…",
  "checked_utc": "2026-01-15T14:30:22+00:00",
  "verdict": "HIGH_RISK",
  "confidence": "high",
  "redirect_chain": [
    {"url": "…", "status": 301, "location": "…"}
  ],
  "tls": {
    "ok": true, "verified": true,
    "version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
    "subject": "CN=example.com", "issuer": "C=US, O=Let's Encrypt, CN=R3",
    "not_before": "Jan  1 00:00:00 2026 GMT",
    "not_after": "Apr  1 00:00:00 2026 GMT",
    "san": ["example.com", "www.example.com"],
    "sha256_fingerprint": "…"
  },
  "dns": {"addresses": ["…"]},
  "feed_lookups": {"whois_like": {"registrar": ["…"]}},
  "cloaking_detection": {"same_body": true, "generic_status": 200, "browser_status": 200},
  "html_signals": {
    "title": "…",
    "forms": [{"action": "https://evil.example/steal", "method": "post", "has_password": true, "hidden_fields": 4}],
    "iframes": ["…"],
    "scripts": ["…"],
    "external_scripts": 3,
    "password_field": true
  },
  "lookalikes": ["root domain 'paypa1' is one character from 'paypal'"],
  "phishing_keyword_hits": [{"locale": "en", "keyword": "verify"}],
  "url_heuristics": ["no HTTPS"],
  "score_breakdown": {
    "score": 87, "verdict": "HIGH_RISK", "confidence": "high",
    "categories": {"reputation": 0, "tls": 20, "infrastructure": 33, "content": 10, "pattern": 2, "lookalike": 22},
    "reasons": ["…"]
  }
}
```

batch_exif.csv

```
path,sha256,size_bytes,modified_utc,gps_lat,gps_lon,make,model,datetime
./photos/IMG_001.jpg,abc…,2048576,2026-01-10T12:00:00+00:00,23.8103,90.4125,Apple,iPhone 15,2026:01:09 18:42:11
```

whatsapp_analysis.json

```json
{
  "file": "…",
  "sha256": "…",
  "messages": 148,
  "sensitivity": "high",
  "senders": {"+8801712345678": 92, "You": 56},
  "red_flags": {
    "threat:violence": 3,
    "sextortion:leak-threat": 5,
    "fraud:otp-request": 1
  },
  "locales_detected": {"en": 4, "bn": 5},
  "flagged_messages": [
    {"timestamp": "2026-01-10T18:42:11", "sender": "+8801712345678",
     "text": "আমি ছবিটা ফাঁস করে দিব", "hits": [{"locale": "bn", "label": "sextortion:leak-threat", "match": "ছবিটা ফাঁস"}]}
  ],
  "first_timestamp": "…",
  "last_timestamp": "…"
}
```

---

🕶️ Operational Security (OpSec)

THE-PUNISHER is designed to be forensically safe, but OpSec depends on you.

What the Tool Does For You

· Refuses private-network targets (no SSRF)
· Blocks redirects that would enter private networks
· No external API calls (no data exfiltration)
· No telemetry
· No analytics
· No auto-updates
· Cache is local-only

What the Tool Does NOT Do For You

· ❌ You are still visible to target servers when you fetch a URL. Your IP is logged.
· ❌ Your DNS resolver sees every hostname you query.
· ❌ You cannot undo a server-side log by hashing your report.

Recommended OpSec Practice

Context Recommendation
Analyzing hostile sites Use an isolated VPN or Tor circuit; prefer a dedicated analysis VM
Analyzing hostile sites Run inside a hardened container or VM (never your daily-driver host)
Handling victim media Keep case directories on encrypted volumes (LUKS, FileVault, BitLocker)
Sharing reports Strip personal identifiers before sharing outside the case team
Long-term storage Write once, hash, and store the manifest on write-once media

The tool is one component of your OpSec. It is not a substitute for discipline.

---

⚠️ Limitations & Caveats

Detection Limitations

· Regex-based threat detection misses negation, sarcasm, quoted speech, hypotheticals, and culturally specific slang.
· Lookalike detection is heuristic — short brand names (<5 chars) are skipped to reduce noise.
· Cloaking detection is single-shot — servers that cloak on IP/geolocation/time won't be caught by one fetch.
· JWT analysis does not verify signatures — it can only surface structural red flags.
· APK analysis is purely static — obfuscated code, dynamically-loaded DEX, and encrypted string tables evade it.

Data Limitations

· IP WHOIS is approximate — RIR data reflects the ISP/hosting provider's allocation, not a device's live location.
· Phone prefix data is coarse — country only, not carrier-of-record.
· EXIF is easy to strip — missing GPS does not mean the photo is safe to post.
· WhatsApp/Instagram/Telegram parsers are format-fragile — app updates change export schemas.

Legal Limitations

· The tool is not a legal opinion. Verdicts like HIGH_RISK are heuristics, not evidentiary conclusions.
· The tool is not a substitute for proper chain of custody. Physical evidence handling, trained examiners, and a formal lab process are still required for court-grade work.
· The tool does not detect every threat. A clean report is not proof of safety.

Coverage Gaps

· No EXIF writing (intentional — the tool only reads)
· No .pcap network capture — if you need wire data, use tcpdump/Wireshark and import the hashes
· No mobile-device forensics (iOS/Android) — use Cellebrite, Magnet AXIOM, etc.
· No disk imaging — use dcfldd, ddrescue, or commercial imaging tools

---

🛠️ Troubleshooting

"ModuleNotFoundError: No module named 'PIL'"

EXIF analysis requires Pillow. Install with:

```bash
pip install Pillow
```

Without Pillow, the tool still runs; EXIF metadata is simply reported as "pillow": "not installed".

"whois data unavailable"

The tool tries whois(1) then falls back to a raw socket query to whois.iana.org. Corporate firewalls often block port 43. Use a VPN or analyze the domain from an unrestricted network.

"SSL: CERTIFICATE_VERIFY_FAILED"

The target's certificate cannot be validated. The tool reports this — it does not bypass it. A verification failed result is itself evidence of a problem.

"Refusing private/loopback host"

The tool will not investigate 127.0.0.1, 192.168.*, 10.*, 172.16-31.*, localhost, or *.local. This is a hard SSRF safeguard. Do not patch it out.

"self_hash mismatch" on verify-chain

The timeline file was edited externally. Treat every event from the break onward as unreliable. Restore from a hash-verified backup.

UnicodeEncodeError on Windows

Use UTF-8 mode:

```bash
set PYTHONUTF8=1
python THE-PUNISHER.py ...
```

Case directory permissions

The tool writes files to punisher_cases/<case>/. Ensure the directory is on a filesystem you control and that the case is encrypted at rest for victim-media cases.

---

🤝 Contributing

THE-PUNISHER is intended for professional investigators. Contributions are welcome but gated on the following:

1. Language packs. If you are a native speaker of a language not yet covered (or notice a bad pattern in an existing one), open an issue with [lang-pack] prefix. Please include test cases and negative examples (false-positive avoidance is more valuable than new hits).
2. Regulatory templates. Additional victim_support templates for jurisdictions not yet covered (e.g., NZ, ZA, CA, PH, NG, BR). Include verified URLs and current contact details.
3. Service-detection fingerprints. New dangling-CNAME service signatures for re_domain_takeover.
4. Bug reports. Reproducer case directory (sanitized) required.

What We Will NOT Accept

· Code that contacts external APIs
· Code that weakens the SSRF guard
· Code that removes the authorized-use acknowledgment
· Code that adds auto-updating
· Code that adds "active probing" of subjects (no port scans, no login attempts, no exploit checks)
· Detection patterns likely to generate mass false positives on innocent speech

Contribution Process

```bash
git checkout -b feature/my-contribution
# ... make changes ...
# Add a test case under test_cases/
# Update the language pack tests
git commit -s
git push origin feature/my-contribution
```

Please sign off your commits (git commit -s) affirming you have the right to submit the contribution under the project's license.

---

📜 License & Disclaimer

License

THE-PUNISHER is not released under an OSI-approved open-source license. It is released for authorized forensic and legal use only under the following terms:

Permission is granted to forensic examiners, OSINT analysts, and legal counsel to use, study, and modify this software for casework conducted under lawful authorization. Redistribution must preserve this notice. Any use that violates the Computer Fraud and Abuse Act, the Computer Misuse Act, or equivalent legislation in any jurisdiction is strictly prohibited.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT, OR OTHERWISE, ARISING FROM, OUT OF, OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Disclaimer

The authors of THE-PUNISHER:

· Are not your lawyers. No output constitutes legal advice.
· Are not responsible for your use of the tool. You are.
· Do not warrant that a LOW_RISK verdict means a site is safe, or that a HIGH_RISK verdict means it is malicious.
· Do not track, log, or transmit anything from your machine.

If you are a victim of active violence, contact emergency services immediately (911 in the US, 999 in the UK/Bangladesh, 112 in the EU, 100 in India, 000 in Australia). Do not run forensic tooling before ensuring your physical safety.

---

🙏 Acknowledgments

THE-PUNISHER stands on the shoulders of:

· The sans.org DFIR community for teaching chain-of-custody discipline
· The EFF for documenting sextortion and romance-scam tactics
· Project Honey Pot and PhishTank for phishing-triage methodology
· Native speaker contributors for the Sylheti, Chittagonian, Cebuano, Javanese, and Sundanese language packs
· Every investigator who filed a false-positive report — you made the tool better
· Public-interest cyber NGOs who work with victims of financial abuse in South Asia and West Africa, whose reporting-channel knowledge is embedded in the victim-support templates

The tool is deliberately named after a comic-book vigilante — and deliberately designed to be the opposite of one. Its purpose is to hand evidence to law enforcement, not to take matters into anyone's own hands.

---

<div align="center">

🛡️ Collect evidence. Preserve integrity. Hand off. Support victims. 🛡️

THE-PUNISHER — for those who do the difficult, lawful work.

```
"For the professional investigator, the tool is not the weapon.
 The discipline is the weapon. The tool is only the pen."
                                                  — investigator's notebook
```

</div>

---

📇 Quick Reference Card

```text
┌──────────────────────────────────────────────────────────────┐
│  THE-PUNISHER — Quick Reference                              │
├──────────────────────────────────────────────────────────────┤
│  link              Investigate a single URL                   │
│  link-batch        Batch-analyze a file of URLs               │
│  ip                IP recon (reverse DNS, WHOIS, registry)    │
│  phone             Phone number analysis + reporting plan     │
│  eml               Email header forensics                     │
│  doc-report        PDF/OOXML metadata extraction              │
│  meta              Single-image EXIF analysis                 │
│  batch-exif        Recursive directory EXIF scan + clustering │
│  whatsapp          Parse WhatsApp .txt export                 │
│  insta             Parse Instagram JSON export                │
│  telegram          Parse Telegram JSON export                 │
│  victim-support    Country-specific reporting resources       │
│  re-domain-takeover   Dangling-CNAME detection                │
│  re-jwt            JWT / token forensics                      │
│  re-apk            APK static analysis                        │
│  re-office-macro   Office macro static analysis               │
│  verify-chain      Prove timeline integrity                   │
├──────────────────────────────────────────────────────────────┤
│  Global flags:   --case <name>     --no-cache                 │
│  Sensitivity:    --sensitivity high|medium|low                │
│  Geocoding:      --geocode  (uses OpenStreetMap Nominatim)    │
├──────────────────────────────────────────────────────────────┤
│  Cases live in:   ./punisher_cases/<case-name>/               │
│  Chain-of-custody: ./punisher_cases/<case>/timeline.json      │
│  Acknowledgment:  ./punisher_cases/.authorized_use_ack        │
├──────────────────────────────────────────────────────────────┤
│  ⚠️  Authorized forensic use only.                            │
│  ⚠️  Not for the general public.                              │
│  ⚠️  Hand off evidence; do not confront.                      │
└──────────────────────────────────────────────────────────────┘
```

---

<div align="center">

⬆ Back to top

Made with discipline, law, and respect for victims.

</div>
