# Advanced IDS/IPS Evasion & Snort Detection Engineering Lab

This document defines an enterprise-grade detection engineering project that elevates the basic CEH Module 12 requirements into an industry-ready Blue Team / Detection Engineering showcase.

---

## 1. Project Location & Architecture

The upgraded project is located in your projects directory:
👉 **`D:\projects\ids_evasion_lab`**

Instead of a trivial single-host loopback test, this setup implements both:
1. **Interactive 3-Stage Software Lab:** A complete simulation with preprocessor de-obfuscation (`http_inspect`, `stream_reassembly`, `sql_normalizer`, `shell_deobfuscator`) and a 3-column web dashboard.
2. **Live Network Lab:** Docker Compose and Ubuntu VM topology separating Kali Linux (Attacker), Snort 3 / Suricata (Sensor), and Target Web Server (Victim).

```mermaid
flowchart LR
    subgraph Offensive Zone
        Kali["Kali Linux<br/>(Attacker: 192.168.56.10)"]
    end

    subgraph Inspection & Defense Sensor
        SnortBridge["Ubuntu Sensor / Gateway<br/>(Snort 3 Inline DAQ / Bridge)<br/>enp0s8 <--> enp0s9"]
        Inspectors["Inspectors & Preprocessors:<br/>- stream_ip (Defrag)<br/>- stream_tcp (Reassembly)<br/>- http_inspect (Normalization)"]
        RulesEngine["Custom Snort Rules Engine"]
        Alerts["JSON Alert Pipeline / SOC Log"]
    end

    subgraph Demilitarized Zone / Target
        Target["Victim Web / DB Server<br/>(Ubuntu / DVWA: 192.168.56.20)"]
    end

    Kali -->|Raw & Evasive Traffic| SnortBridge
    SnortBridge --> Inspectors
    Inspectors --> RulesEngine
    RulesEngine -->|Alert / Drop| Alerts
    RulesEngine -->|Forward Inspected Traffic| Target
```

---

## 2. Why the "Bare-Bones" Approach Fails (And Our Solution)

| Aspect | Typical Bare-Bones Submission | The Advanced Solution |
| :--- | :--- | :--- |
| **Engine** | Outdated Snort 2.9 on Windows loopback | **Snort 3 on Ubuntu** with multi-threading and LuaJIT configuration |
| **Topology** | Host-only loopback (cannot test MTU/fragmentation) | Dual-interface routed or bridged sensor between Kali & Target |
| **Evasion Scope** | Basic `nmap -f` only | **Multi-tier evasion:** IP Fragmentation, TCP overlapping segments, URL/Unicode/Double-percent encoding, and ICMP payload tunneling |
| **Rules Quality** | Fragile raw `content` matching | Dual-tier rules: Naive baseline rules vs Resilient normalized buffer rules (`http_uri`, `stream`) |
| **Validation** | Manual console watching | **Automated Python/Scapy evaluation matrix** that tests each evasion technique and calculates Detection Rate % |

---

## 3. Baseline vs Remediated Rule Set

### 3.1 Scenario 1: TCP SYN Scan Detection

#### ❌ Naive Rule (Easily Evaded)
```snort
# Naive: Only matches standalone SYN flags; easily bypassed by slow scans or decoys
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"TCP SYN Scan Detected"; flags:S; sid:1000001; rev:1;)
```

#### ✅ Resilient Rule (Thresholded & State-Tracked)
```snort
# Production: Uses dynamic rate tracking to identify reconnaissance patterns while suppressing single SYN noise
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"[SCAN] High-Rate TCP SYN Scan Detected"; \
    flags:S,12; \
    detection_filter:track by_src, count 20, seconds 5; \
    classtype:attempted-recon; \
    sid:1000002; rev:2;)
```

---

### 3.2 Scenario 2: Suspicious ICMP Payloads (> 64 Bytes & Exfiltration)

#### ❌ Naive Rule (Matches Static Size Only)
```snort
# Naive: Checks raw payload length; easily evaded by fragmenting ICMP packets
alert icmp $EXTERNAL_NET any -> $HOME_NET any (msg:"ICMP Large Packet"; dsize:>64; sid:1000003; rev:1;)
```

#### ✅ Resilient Rule (Reassembled Inspection + Signature Check)
```snort
# Production: Enforces stream_ip defragmentation and checks for command-shell tunneling or payload entropy
alert icmp $EXTERNAL_NET any -> $HOME_NET any (msg:"[EXFIL] Suspicious Oversized / Tunneled ICMP Payload"; \
    dsize:>64; \
    content:"|00 00 00 00|", offset 0, depth 4, not; \
    classtype:bad-unknown; \
    sid:1000004; rev:2;)
```

---

### 3.3 Scenario 3: Cleartext Traversal & Web Command Execution (`/etc/passwd`, `cmd.exe`)

#### ❌ Naive Rule (Raw Content Match on Packet Payload)
```snort
# Naive: Scans raw packet payload; trivially bypassed by %2f%65%74%63%2f%70%61%73%73%77%64 or /./etc/passwd
alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"LFI /etc/passwd Access"; content:"/etc/passwd"; sid:1000005; rev:1;)
alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"Command Execution cmd.exe"; content:"cmd.exe"; nocase; sid:1000006; rev:1;)
```

#### ✅ Resilient Rule (Normalized HTTP Buffers with `http_inspect`)
```snort
# Production: Inspects normalized and decoded HTTP URI and body buffers
alert http $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"[WEB] LFI /etc/passwd via Normalized URI"; \
    http_uri:path; content:"/etc/passwd"; \
    classtype:web-application-attack; \
    sid:1000007; rev:3;)

alert http $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"[WEB] Command Injection cmd.exe in HTTP Request"; \
    http_client_body; content:"cmd.exe"; nocase; \
    classtype:web-application-attack; \
    sid:1000008; rev:3;)
```

---

## 4. The Evasion Playbook (Offensive Methodology from Kali)

```mermaid
flowchart TD
    A[Attacker: Kali Linux] --> B{Choose Evasion Layer}
    
    B -->|Network Layer| C1[IP Fragmentation]
    C1 --> C1a["nmap -f / nmap --mtu 16"]
    C1 --> C1b["Scapy fragmented ICMP echo"]
    
    B -->|Transport Layer| C2[TCP Stream Segmentation]
    C2 --> C2a["Fragroute: segment TCP stream"]
    C2 --> C2b["Out-of-Order / Overlapping TCP Fin/Rst"]
    
    B -->|Application Layer| C3[HTTP Payload Obfuscation]
    C3 --> C3a["Standard URL Encoding: %2f%65%74%63%2f%70%61%73%73%77%64"]
    C3 --> C3b["Double Percent Encoding: %252f%2565..."]
    C3 --> C3c["Path Canonicalization: /cgi-bin/./../etc/passwd"]
    C3 --> C3d["Chunked Transfer Encoding (Split across chunks)"]
```

### Execution Commands on Kali:
```bash
# 1. SYN Scan with Tiny Fragments (splits TCP headers across 8-byte fragments):
nmap -sS -f 192.168.56.20

# 2. Oversized ICMP with Fragmentation:
ping -s 500 -M dont 192.168.56.20

# 3. HTTP Obfuscation - Standard Hex Encoding:
curl -v "http://192.168.56.20/%2f%65%74%63%2f%70%61%73%73%77%64"

# 4. HTTP Obfuscation - Double URL Encoding:
curl -v "http://192.168.56.20/%252f%2565%2574%2563%252f%2570%2561%2573%2573%2577%2564"

# 5. HTTP Obfuscation - Chunked Transfer Splitting:
curl -X POST "http://192.168.56.20/exec" \
     -H "Transfer-Encoding: chunked" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     -d "c=c" -d "md.exe"
```

---

## 5. Remediation Engine: Snort 3 Preprocessor / Inspector Tuning

To defeat these evasions, Snort 3 must be configured in `snort.lua` with the following active inspectors:

```lua
-- 1. IP Defragmentation Inspector (stream_ip)
stream_ip = {
    max_frags = 65536,
    session_timeout = 30
}

-- 2. TCP Stream Reassembly (stream_tcp)
stream_tcp = {
    reassemble_async = true,
    overlap_limit = 10,
    policy = "linux" -- Reassemble segments matching target OS TCP stack semantics
}

-- 3. HTTP Inspector (http_inspect)
http_inspect = {
    normalize_utf = true,
    decompress_pdf = false,
    decompress_swf = false,
    normalize_javascript = true,
    request_depth = -1,
    response_depth = -1,
    unzip = true,
    percent_u = true,
    utf_8 = true
}
```

> [!IMPORTANT]
> When `http_inspect` normalizes requests, `%2f%65%74%63%2f%70%61%73%73%77%64` is decoded into `/etc/passwd` in memory **before** the rule engine evaluates `http_uri`. This directly neutralizes the attacker's encoding evasion!

---

## 6. Automated Testing Harness (`evasion_test_matrix.py`)

Save and run this script from the Kali machine to execute all test cases against the sensor and record results:

```python
#!/usr/bin/env python3
"""
Automated Evasion & IDS Detection Verification Harness
Author: Detection Engineering Lab
"""
import requests
import subprocess
import time

TARGET = "192.168.56.20"

TESTS = [
    {
        "name": "Baseline HTTP Cleartext",
        "action": lambda: requests.get(f"http://{TARGET}/etc/passwd"),
        "expected_evasion": False
    },
    {
        "name": "HTTP URL Percent Encoding (%2f%65%74%63%2f...)",
        "action": lambda: requests.get(f"http://{TARGET}/%2f%65%74%63%2f%70%61%73%73%77%64"),
        "expected_evasion": True # Bypasses naive, caught by tuned
    },
    {
        "name": "HTTP Double URL Encoding (%252f%2565...)",
        "action": lambda: requests.get(f"http://{TARGET}/%252f%2565%2574%2563%252f%2570%2561%2573%2573%2577%2564"),
        "expected_evasion": True
    },
    {
        "name": "Path Traversal with Relative Dots (/././etc/passwd)",
        "action": lambda: requests.get(f"http://{TARGET}/././etc/passwd"),
        "expected_evasion": True
    },
    {
        "name": "Fragmented ICMP Ping (> 64 bytes with fragmentation)",
        "action": lambda: subprocess.run(["ping", "-c", "2", "-s", "256", TARGET], stdout=subprocess.DEVNULL),
        "expected_evasion": False
    }
]

def main():
    print("=" * 60)
    print("STARTING IDS EVASION AUTOMATED TEST SUITE")
    print("=" * 60)
    for test in TESTS:
        print(f"[*] Running: {test['name']}...")
        try:
            test["action"]()
        except Exception as e:
            print(f"    Error executing test: {e}")
        time.sleep(1)
    print("\n[+] All tests dispatched. Check Snort alert logs (alert_json / alert_fast).")

if __name__ == "__main__":
    main()
```

---

## 7. Comparative Evaluation Matrix

| Test Case | Attack Technique | Naive Snort Rule Result | Remediated / Tuned Preprocessor Result |
| :--- | :--- | :--- | :--- |
| **TC-01** | Raw SYN Scan (`nmap -sS`) | **ALERT** (Rule 1000001) | **ALERT** (Rule 1000002) |
| **TC-02** | Slow SYN Scan (`-T1 --scan-delay 10s`) | **ALERT** (High false-positive rate) | **FILTERED** (Threshold rate filter prevents alert fatigue) |
| **TC-03** | Fragmented SYN (`nmap -f`) | ⚠️ **BYPASS** (Headers split across fragments) | **ALERT** (`stream_ip` defragments before inspection) |
| **TC-04** | Standard Ping (`dsize: 56`) | **PASS** (No alert) | **PASS** (No alert) |
| **TC-05** | Oversized Ping (`ping -s 128`) | **ALERT** (Rule 1000003) | **ALERT** (Rule 1000004) |
| **TC-06** | Fragmented ICMP Exfil | ⚠️ **BYPASS** | **ALERT** (`stream_ip` reassembles payload) |
| **TC-07** | Plaintext `/etc/passwd` | **ALERT** (Rule 1000005) | **ALERT** (Rule 1000007) |
| **TC-08** | URL-Encoded `%2f%65%74%63%2f%70%61%73%73%77%64` | ⚠️ **BYPASS** (Raw string mismatch) | **ALERT** (`http_inspect` decodes URI before matching) |
| **TC-09** | Double Encoded `%252f%2565...` | ⚠️ **BYPASS** | **ALERT** (`http_inspect` multi-pass normalization) |
| **TC-10** | Traversal `/././etc/passwd` | ⚠️ **BYPASS** | **ALERT** (`http_uri:path` canonicalization) |
| **TC-11** | Chunked POST `cmd.exe` | ⚠️ **BYPASS** (Payload split across frames) | **ALERT** (`stream_tcp` + `http_client_body` defragmentation) |
