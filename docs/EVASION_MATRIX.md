# Evasion & Remediation Evaluation Matrix

## 1. Software Simulation Results (`scripts/evasion_cli_demo.py`)

Evaluated across **7 attack presets** × **9 evasion techniques** (**63 total evasion test cases**):

| Metric | Result |
| :--- | :--- |
| **Total Evasion Tests Evaluated** | 63 |
| **Bypasses Against Naive Signatures** | 34 (**54.0% Bypass Rate**) |
| **Detections Restored by Tuned Engine** | 63 (**100.0% Remediation Success**) |

### Technique-by-Technique Summary

| Evasion Technique | Naive IDS Vulnerability | Preprocessor / Tuned Remediation |
| :--- | :--- | :--- |
| **SQLi Inline Comment Insertion** (`UN/**/ION`) | Breaks literal `content:"union"` substring match | `sql_normalizer` strips `/**/` comments before rule evaluation |
| **HTTP / URL Encoding** (`%2F`, `%20`, hex bytes) | Raw packet inspection misses percent-encoded bytes | `http_inspect` performs multi-pass percent-decoding (up to 3 passes) |
| **Unicode Homoglyph / Case Folding** | Cyrillic/Greek lookalikes defeat ASCII literal matches | `http_inspect` maps homoglyphs back to canonical ASCII |
| **Non-Standard Whitespace** (`%0a`, `%0c`, `\t`) | Control characters break multi-word tokens (`or 1=1`) | `http_inspect` normalizes control chars/whitespace to single spaces |
| **Scientific Notation Numerics** (`1e0=1e0`) | Bypasses literal `content:"or 1=1"` tautology signature | `sql_normalizer` reduces `Xe0=Ye0` to `X=Y` |
| **Shell Variable Concatenation** (`$u`, `'c''a''t'`) | Empty shell variables and quotes split signature tokens | `shell_deobfuscator` strips `$u`/`$@`/`${...}` and inline quotes |
| **Base64 Pipe Execution** (`echo ... \| base64 -d \| sh`) | Plaintext command is hidden inside base64 payload | `shell_deobfuscator` decodes base64 pipe payloads before matching |
| **Wildcard Globbing** (`/etc/?asswd`, `UN?ON`) | Single-char `?` globs break exact `content` matches | Tuned engine applies `pcre`-style wildcard matching (`?`, `*`) |
| **Packet / TCP Stream Fragmentation** | Signature split across fragment boundaries is missed | `stream_reassembly` (`stream_ip` / `stream_tcp`) reassembles stream |

---

## 2. Live Network Snort 3 Test Cases (`scripts/evasion_test_matrix.py`)

| Test Case | Attack Technique | Naive Rule (`naive.rules`) | Tuned Rule (`tuned.rules` + `snort.lua`) |
| :--- | :--- | :--- | :--- |
| **TC-01** | Raw SYN Scan (`nmap -sS`) | **ALERT** (`sid:1000001`) | **ALERT** (`sid:1000011`) |
| **TC-02** | Slow SYN Scan (`-T1 --scan-delay 10s`) | **ALERT** (noisy single-SYN false positives) | **FILTERED** (`detection_filter` prevents alert fatigue) |
| **TC-03** | Fragmented SYN (`nmap -f`) | **BYPASS** (headers split across fragments) | **ALERT** (`stream_ip` defragments before inspection) |
| **TC-04** | Standard Ping (`dsize: 56`) | **PASS** (no alert) | **PASS** (no alert) |
| **TC-05** | Oversized Ping (`ping -s 128`) | **ALERT** (`sid:1000002`) | **ALERT** (`sid:1000012`) |
| **TC-06** | Fragmented ICMP Exfil | **BYPASS** | **ALERT** (`stream_ip` reassembles payload) |
| **TC-07** | Plaintext `/etc/passwd` | **ALERT** (`sid:1000003`) | **ALERT** (`sid:1000013`) |
| **TC-08** | URL-Encoded `%2f%65%74%63%2f%70%61%73%73%77%64` | **BYPASS** (raw string mismatch) | **ALERT** (`http_inspect` + `http_uri:path`) |
| **TC-09** | Double Encoded `%252f%2565...` | **BYPASS** | **ALERT** (`http_inspect` multi-pass normalization) |
| **TC-10** | Traversal `/././etc/passwd` | **BYPASS** | **ALERT** (`http_uri:path` canonicalization) |
| **TC-11** | Chunked POST `cmd.exe` | **BYPASS** (split across chunks) | **ALERT** (`stream_tcp` + `http_client_body`) |
