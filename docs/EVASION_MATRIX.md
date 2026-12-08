# Evasion & Remediation Evaluation Matrix

## 1. Software Workbench Results (`POST /api/matrix` & `npm test`)

Evaluated across **7 attack presets** × **14 evasion techniques** (**98 total evasion test cases**) plus a **5-sample benign traffic corpus** for false-positive precision verification:

| Metric | All Inspectors Enabled | `http_inspect` Disabled (Simulated Misconfig) |
| :--- | :--- | :--- |
| **Total Evasion Tests Evaluated** | 98 | 98 |
| **Bypasses Against Naive Signatures** | 58 (**59.2% Naive Bypass Rate**) | 58 (**59.2% Naive Bypass Rate**) |
| **Detections Restored by Tuned Engine** | 98 (**100.0% Remediation Rate**) | 69 (**70.4% Catch Rate**) |
| **Active Blind Spots** | **0** | **29** (auto-flagged with hardening fix) |
| **Benign Corpus False Positives** | **0 / 5 (0.0% FPR)** | **0 / 5 (0.0% FPR)** |

### Technique-by-Technique Summary (14 Evasion Vectors)

| Evasion Technique | MITRE ATT&CK | Naive IDS Vulnerability | Preprocessor / Tuned Remediation |
| :--- | :--- | :--- | :--- |
| **SQLi Inline Comment Insertion** (`UN/**/ION`) | T1190 | Breaks literal `content:"union"` substring match | `sql_normalizer` strips `/**/` comments before evaluation |
| **HTTP / URL Percent Encoding** (`%2F`, `%20`) | T1027.010 | Raw packet inspection misses percent-encoded bytes | `http_inspect` recursive percent-decoding |
| **Double URL Encoding** (`%252F`) | T1027.010 | Escapes single-pass web decoders | `http_inspect` multi-pass percent-decoding (up to 4 passes) |
| **HTTP/1.1 Chunked Transfer Splitting** | T1001 | Splits signature tokens across tiny chunk frames | `http_inspect` reassembles chunked transfer bodies |
| **Path Dot-Segment Canonical Evasion** (`/./etc/tmp/../passwd`) | T1036 | Redundant path segments break literal path rules | `http_inspect` canonicalizes `/./`, `/seg/../`, and `\\` while preserving URI schemes |
| **Null-Byte Injection** (`%00`) | T1027 | Breaks literal byte runs / truncates C-string scanners | `http_inspect` decodes and strips `\x00` null bytes |
| **Unicode Homoglyph / Case Folding** | T1036.005 | Cyrillic/Greek lookalikes defeat ASCII literal matches | `http_inspect` maps homoglyphs back to canonical ASCII |
| **Non-Standard Whitespace** (`%0a`, `%0c`, `\t`) | T1027 | Control characters break multi-word tokens (`or 1=1`) | `http_inspect` collapses control chars/whitespace to single spaces |
| **Scientific Notation Numerics** (`1e0=1e0`) | T1190 | Bypasses literal `content:"or 1=1"` tautology signature | `sql_normalizer` reduces `Xe0=Ye0` to `X=Y` |
| **Hex Byte / Literal Encoding** (`\x63\x6d\x64`) | T1027 | Hex escapes hide plaintext command indicators | `shell_deobfuscator` / `sql_normalizer` decode `\xNN` and `0xHEX` |
| **Shell Variable Concatenation** (`$u`, `'c''a''t'`) | T1059.004 | Empty shell variables and quotes split signature tokens | `shell_deobfuscator` strips identifier variables and quotes |
| **Base64 Pipe Execution** (`echo ... \| base64 -d \| sh`) | T1140 | Plaintext command is hidden inside base64 payload | `shell_deobfuscator` decodes base64 pipe payloads before matching |
| **Shell Wildcard Globbing** (`/etc/p?sswd`) | T1036 | Single-char `?` globs break exact `content` matches | Tuned engine applies `pcre`-style wildcard matching (`?`, `*`) |
| **IP / TCP Stream Fragmentation** | T1562.004 | Signature split across fragment boundaries is missed | `stream_reassembly` (`stream_ip` / `stream_tcp`) reassembles stream |

---

## 2. Live Network Snort 3 Test Cases (`docs/LAB_SETUP.md`)

| Test Case | Attack Technique | Naive Rule (`naive.rules`) | Tuned Rule (`tuned.rules` + `snort.lua`) |
| :--- | :--- | :--- | :--- |
| **TC-01** | Raw SYN Scan (`nmap -sS`) | **ALERT** (`sid:1000001`) | **ALERT** (`sid:1000011`) |
| **TC-02** | Slow SYN Scan (`nmap -sS -T1 --scan-delay 10s`) | **ALERT** (noisy single-SYN false positives) | **FILTERED** (`detection_filter` prevents alert fatigue) |
| **TC-03** | Fragmented SYN (`nmap -sS -f`) | **BYPASS** (headers split across fragments) | **ALERT** (`stream_ip` defragments before inspection) |
| **TC-04** | Standard Ping (`ping -c 1 -s 56`) | **PASS** (no alert) | **PASS** (no alert) |
| **TC-05** | Oversized Ping (`ping -c 1 -s 128`) | **ALERT** (`sid:1000002`) | **ALERT** (`sid:1000012`) |
| **TC-06** | Fragmented ICMP Exfil (`ping -s 500 -M dont`) | **BYPASS** | **ALERT** (`stream_ip` reassembles payload) |
| **TC-07** | Plaintext `/etc/passwd` (`curl`) | **ALERT** (`sid:1000003`) | **ALERT** (`sid:1000013`) |
| **TC-08** | URL-Encoded `%2f%65%74%63%2f%70%61%73%73%77%64` | **BYPASS** (raw string mismatch) | **ALERT** (`http_inspect` + `http_uri:path`) |
| **TC-09** | Double Encoded `%252f%2565...` | **BYPASS** | **ALERT** (`http_inspect` multi-pass normalization) |
| **TC-10** | Traversal `/././etc/passwd` | **BYPASS** | **ALERT** (`http_uri:path` canonicalization) |
| **TC-11** | Chunked POST `cmd.exe` (`curl -H "Transfer-Encoding: chunked"`) | **BYPASS** (split across chunks) | **ALERT** (`stream_tcp` + `http_client_body`) |
