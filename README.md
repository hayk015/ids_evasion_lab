# IDS/IPS Evasion & Snort Signature Detection — Detection Engineering Lab

CEH Module 12 (Evading IDS, Firewalls, and Honeypots) — Advanced Standalone Lab.

> **Concepts:** Signature-based detection, Network-based IDS (NIDS), Obfuscation, Packet Fragmentation, Preprocessor Normalization, Stream Reassembly.

---

## What's in here

```
ids_evasion_lab/
├── README.md                      <- you are here
├── docker-compose.yml              <- 1-click 3-tier container lab (Victim + Snort 3 Sensor)
├── requirements.txt                <- scapy and requests for network scripts
├── engine/
│   ├── signature_engine.py         <- 3-stage evaluation engine (Baseline -> Evasion -> Remediation)
│   ├── preprocessors.py            <- Snort/Suricata preprocessors (http_inspect, stream_ip, etc.)
│   └── server.py                   <- Zero-dependency REST API + static web console
├── frontend/
│   └── index.html                  <- 3-column detection engineering web dashboard
├── snort_rules/
│   ├── custom.rules                <- Legacy rule export
│   ├── naive.rules                 <- Baseline rules vulnerable to syntactic evasion
│   ├── tuned.rules                 <- Hardened rules with rate filters & normalized buffers
│   └── snort.lua                   <- Snort 3 inspector configuration (http_inspect, stream_ip)
├── scripts/
│   ├── evasion_cli_demo.py         <- 3-stage CLI walkthrough with full detection metrics
│   ├── evasion_test_matrix.py      <- Live network attack suite (Kali -> Target)
│   ├── attack_syn_scan.py          <- Scapy: fires SYN packets to trip port-scan threshold
│   ├── attack_icmp_oversized.py    <- Scapy: sends oversized ICMP Echo Request (>64 bytes)
│   ├── attack_cleartext_strings.py <- Scapy: sends raw TCP payload with sensitive string
│   └── evasion_fragmentation.py    <- Scapy: fragments malicious payload across IP packets
└── docs/
    ├── LAB_SETUP.md                <- Real VM topology & Snort/Suricata installation guide
    └── DELIVERABLES.md             <- CEH Module 12 submission checklist & evaluation matrix
```

---

## The 3-Stage Detection Engineering Lifecycle

This lab directly addresses the CEH requirement:
> *"Tune IDS rules with preprocessors (HTTP inspect, stream reassembly) to decode obfuscated payloads before evaluation."*

```mermaid
flowchart LR
    A[1. Attack Baseline<br/>Plaintext Malicious Payload] -->|Sent as-is| B[Naive Rule Engine]
    B -->|MATCH| C1[🛡️ BLOCKED]

    D[2. Evasion Attempt<br/>Obfuscated / Fragmented Payload] -->|Bypasses raw string match| B
    B -->|MISSED| C2[⚠️ BYPASS SUCCESSFUL]

    D -->|Passed through Tuned IDS| E[Preprocessor Pipeline<br/>http_inspect / stream_reassembly]
    E -->|Normalizes to Canonical Form| F[Tuned Rule Engine]
    F -->|RE-DETECTED| C3[✅ REMEDIATED & CAUGHT]
```

---

## Quick Start

### 1. Interactive 3-Stage Web Console
```bash
python engine/server.py --port 8090
```
Open **`http://localhost:8090/`** in your browser.
* Run any preset payload or custom attack.
* Instantly view the 3-column breakdown: **Raw Attack vs. Naive IDS vs. Preprocessor Tuned IDS**.
* Inspect the decoded canonical payload produced by `http_inspect` and `stream_reassembly`.

---

### 2. Automated Terminal Walkthrough
```bash
python scripts/evasion_cli_demo.py
```
Dispatches all 63 test variations and prints detection rate metrics showing the evasion bypass rate against naive signatures and the remediation success rate after preprocessor normalization.

---

### 3. Live Network Lab (Ubuntu VM or Docker)

#### Option A: Docker Compose
```bash
docker compose up -d
```

#### Option B: Real Network Test from Kali Linux
```bash
python3 scripts/evasion_test_matrix.py --target <TARGET_IP> --port 80
```

---

## Evasion Techniques & Preprocessor Remediation Mapping

| Evasion Technique | Naive Rule Vulnerability | Preprocessor Remediation |
| :--- | :--- | :--- |
| **HTTP Percent Encoding** (`%2f%65%74%63...`) | Raw string `content:"/etc/passwd"` misses hex bytes | `http_inspect` recursive percent decoding |
| **Double URL Encoding** (`%252f...`) | Escapes single-pass web decoders | `http_inspect` multi-pass normalization |
| **Unicode Homoglyphs** (Cyrillic `а`, Greek `ο`) | Character set spoofing | `http_inspect` ASCII canonicalization |
| **Non-Standard Whitespace** (`%0a`, `%0c`, `\t`) | Keyword boundary obfuscation | `http_inspect` whitespace collapsing |
| **Packet Fragmentation** (IP & TCP) | Split payload across packet boundaries | `stream_ip` & `stream_tcp` reassembly |
| **SQL Inline Comments** (`UN/**/ION`) | Breaks token concatenation | `sql_normalizer` comment stripper |
| **Scientific Numerics** (`1e0=1e0`) | Tautology variation | `sql_normalizer` numeric reducer |
| **Shell Variable Concat** (`cat$u /etc/passwd`) | Shell interpreter trick | `shell_deobfuscator` variable resolver |
| **Base64 Pipe Execution** (`echo ... \| sh`) | Encoded execution payload | `shell_deobfuscator` base64 decoder |
