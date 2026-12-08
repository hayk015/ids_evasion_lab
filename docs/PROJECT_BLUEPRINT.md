# Advanced IDS/IPS Evasion & Snort Detection Engineering Lab

This document defines the detection engineering architecture that elevates CEH Module 12 requirements into a production-style Blue Team / Detection Engineering showcase.

---

## 1. Architecture Overview

This project pairs two complementary testbeds:

1. **Interactive Detection Engineering Workbench (`server.ts`, `src/`, `frontend/index.html`)**: A Node.js 22 + TypeScript Express workbench with a multi-pass fixed-point preprocessor pipeline (`stream_reassembly`, `http_inspect`, `sql_normalizer`, `shell_deobfuscator`, `pcre_wildcard`), 14 stackable evasion techniques, a 98-cell live coverage matrix with benign false-positive verification, interactive fragmentation & SYN rate simulators, and a Snort/PCRE rule workbench.
2. **Live Network Lab (`docker-compose.yml`, `snort_rules/`)**: Optional Docker Compose or Ubuntu VM topology separating Kali Linux (Attacker), Snort 3 / Suricata (Sensor), and Target Web Server (Victim).

```mermaid
flowchart LR
    subgraph Offensive Zone
        Kali["Kali Linux / Workbench Chain Builder<br/>14 Evasion Techniques + Multi-Layer Chains"]
    end

    subgraph Inspection & Defense Sensor
        Inspectors["Snort 3 Inspectors (Toggleable):<br/>- stream_ip / stream_tcp (Defrag & Reassembly)<br/>- http_inspect (Chunked, Multi-Pass URL, Path, Unicode)<br/>- sql_normalizer & shell_deobfuscator"]
        RulesEngine["Signature + PCRE + Threshold Engine"]
        Alerts["Audit History & Coverage Matrix"]
    end

    subgraph Target
        Target["Victim Web / App Server"]
    end

    Kali -->|Raw & Evasive Traffic| Inspectors
    Inspectors --> RulesEngine
    RulesEngine -->|Alert / Drop| Alerts
    RulesEngine -->|Forward Inspected Traffic| Target
```

---

## 2. Why Bare-Bones Labs Fall Short (And How This Workbench Solves It)

| Aspect | Typical Bare-Bones Lab | This Detection Engineering Workbench |
| :--- | :--- | :--- |
| **Evasion Depth** | Single static obfuscation at a time | **14 evasion techniques + 1–5 layer chained attacks** |
| **Preprocessors** | Black-box string matching | **Fixed-point multi-pass pipeline** with per-stage trace, hex view, and toggleable Snort 3 inspectors |
| **Rules Quality** | Fragile literal `content` rules | **Literal `content` + `pcre` regex + `dsize` anomaly + `detection_filter` rate rules** + raw Snort rule import/export |
| **Validation** | Manual console checking | **Automated 98-cell coverage matrix + 5-sample benign false-positive corpus + `npm test` CI suite** |
| **Network Layer** | Requires separate VM scripts to visualize | Built-in **IP/TCP Fragmentation Simulator** and **SYN Scan Rate-Filter Simulator** (`-T4`, `-T3`, `-T1`) |

---

## 3. Baseline vs. Remediated Snort 3 Rules

### 3.1 TCP SYN Scan Detection

- **Naive (`snort_rules/naive.rules`)**: `flags:S` alerts on every single SYN packet, creating massive alert fatigue on normal traffic.
- **Tuned (`snort_rules/tuned.rules`)**: Uses `detection_filter:track by_src, count 20, seconds 5;` to suppress normal single-SYN noise and isolate high-rate port scans.

### 3.2 Oversized / Tunneled ICMP Payloads

- **Naive**: Static `dsize:>64` check on raw unreassembled packets (evaded by IP fragmentation).
- **Tuned**: Combines `stream_ip` defragmentation with `dsize:>64` and non-zero payload inspection.

### 3.3 LFI & Command Injection (`/etc/passwd`, `cmd.exe`, SQLi)

- **Naive**: Scans raw TCP payloads for literal `/etc/passwd` or `cmd.exe` (trivially bypassed by `%2F`, `%252F`, `/./`, chunked transfer, or base64 pipes).
- **Tuned**: Evaluates normalized buffers (`http_uri:path`, `http_client_body`) populated by `http_inspect` and `stream_tcp`, plus PCRE patterns where syntax varies.

---

## 4. Automated Verification (`npm test`)

Run the automated TypeScript unit and Express API test suite locally or in CI:

```bash
npm install
npm run build
npm test
```

`tests/engine.test.ts` verifies:
- Every preprocessor stage (stream reassembly, double URL decode, chunked body reassembly, URI-safe path canonicalization, Unicode homoglyphs, SQL comments/scientific notation, hex escapes, null bytes, base64 pipes, shell variable concatenation without breaking `${jndi:...}` lookups).
- All **98/98** coverage matrix cells remediated with **0 blind spots** and **0% false positives** across the benign corpus.
- Blind-spot detection when inspectors are toggled off.
- 3-layer chained evasion peeling, SYN scan threshold windows, PCRE Snort rule import/delete, and live Express HTTP endpoints.
