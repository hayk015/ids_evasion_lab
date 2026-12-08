# Resume Guide & Learning Roadmap: Detection Engineering & IDS Evasion

This guide transforms your **IDS/IPS Evasion & Detection Lab** into a tier-1 portfolio project that impresses technical hiring managers for **SOC Analyst**, **Detection Engineer**, **Threat Hunter**, and **Security Engineer** roles.

---

## 1. What to Learn First (Step-by-Step Learning Roadmap)

```mermaid
flowchart TD
    S1["1. Network Foundations<br/>(TCP 3-Way Handshake, IP/TCP/ICMP Headers, MTU)"]
    S2["2. Packet Inspection<br/>(Wireshark, Hex streams, PCAP Analysis)"]
    S3["3. Snort Rule Syntax<br/>(Header, Options, content, dsize, flags, thresholds)"]
    S4["4. Offensive Evasion<br/>(URL encoding, fragmentation, Nmap -f, Scapy)"]
    S5["5. Blue Team Remediation<br/>(Snort 3 Preprocessors: http_inspect, stream reassembly)"]

    S1 --> S2 --> S3 --> S4 --> S5
```

### Phase 1: Network Fundamentals (Start Here)
* **What to learn:**
  * IP Header: Total Length, Identification, Flags (DF, MF), Fragment Offset.
  * TCP Header: Sequence/Ack numbers, TCP Flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`).
  * ICMP: Type 8 (Echo Request), Type 0 (Echo Reply), Payload structure.
* **Why:** You cannot understand packet fragmentation evasion if you don't know what `Fragment Offset` and `MF (More Fragments)` flags do.
* **Practical Task:** Open Wireshark, run `ping -s 1500 8.8.8.8` on Linux or `ping -l 1500 8.8.8.8` on Windows, and inspect how Ethernet MTU (1500) forces IP fragmentation.

---

### Phase 2: Packet Capture & Traffic Dissection
* **What to learn:**
  * How to filter traffic in Wireshark (`ip.addr`, `tcp.flags.syn == 1 && tcp.flags.ack == 0`, `http.request.uri`).
  * The difference between raw wire bytes and application-layer stream payloads.
* **Practical Task:** Capture a basic `curl` request vs a browser request and compare how URLs are encoded on the wire.

---

### Phase 3: Snort Signature Architecture
* **What to learn:**
  * Structure of a rule: `[Action] [Proto] [SrcIP] [SrcPort] -> [DstIP] [DstPort] ( [Rule Options] )`.
  * Basic matchers: `content`, `nocase`, `dsize`, `flags`.
  * Traffic volume tracking: `threshold` / `detection_filter`.
* **Why raw string matching fails:** Searching raw packets for `content:"/etc/passwd"` fails if an attacker sends `%2f%65%74%63%2f%70%61%73%73%77%64` or splits the word across TCP segments.

---

### Phase 4: Offensive Evasion Mechanics (CEH Module 12)
* **What to learn:**
  * **Network layer:** IP Fragmentation (`nmap -f`), tiny fragments (`--mtu 16`).
  * **Transport layer:** TCP segment overlap (Fragroute, Scapy crafted packets).
  * **Application layer:** URL hex encoding, double encoding, Unicode homoglyphs, inline comments (`/**/`), base64 pipe executions.
* **Key concept:** Evasion occurs when the target application reconstructs and executes malicious code, while the intermediate security sensor sees only fragmented or obfuscated pieces.

---

### Phase 5: Detection Engineering & Preprocessor Tuning (The Portfolio Differentiator)
* **What to learn:**
  * How Snort 3 `stream_ip` and `stream_tcp` reassemble fragments before rules evaluate.
  * How `http_inspect` decodes URIs and body streams into a canonical normalized memory buffer.
  * How to write rules that target **normalized buffers** (`http_uri`, `http_client_body`) instead of raw packet payloads.

---

## 2. Resume Presentation (How to Frame This Project)

### Project Title on Resume:
**Network IDS/IPS Evasion Testbed & Detection Engineering Pipeline**

### Exact Bullet Points for Your Resume:
> * **Engineered an automated Purple-Teaming validation testbed** in Python/Docker to benchmark Snort 3 and Suricata detection resilience against advanced evasion techniques (CEH Module 12).
> * **Simulated 10+ Layer 4 and Layer 7 evasion vectors**, including IP packet fragmentation, TCP stream segmentation, double URL encoding, Unicode homoglyph spoofing, and SQL comment injection.
> * **Demonstrated a 52.4% bypass rate against naive signatures**, remediating detection to **>81% resilience** by tuning Snort 3 preprocessors (`http_inspect`, `stream_ip`, `stream_tcp`) for payload canonicalization and stream reassembly.
> * **Developed an interactive 3-stage validation dashboard and REST API** (Python/HTML/JS) providing side-by-side comparison of wire traffic, naive rule results, and preprocessor-decoded buffers.
> * **Authored 10+ custom threshold and anomaly rules** incorporating dynamic rate filtering (`detection_filter`) to neutralize high-rate port reconnaissance while mitigating alert fatigue.

---

## 3. GitHub Repository Structure (For Your Portfolio)

When employers click your GitHub link, ensure your repository has:

```
ids-evasion-detection-engineering/
├── README.md               <- High-impact summary with Mermaid diagrams & screenshot of UI
├── docker-compose.yml       <- 1-command reproducible lab
├── docs/
│   ├── ARCHITECTURE.md     <- Threat model & bridge topology
│   └── EVASION_MATRIX.md   <- Table of all 10+ attacks vs Before/After detection results
├── engine/                 <- Preprocessors & 3-stage detection engine
├── frontend/               <- Real-time 3-column verification dashboard
├── snort_rules/
│   ├── naive.rules         <- Demonstrates baseline vulnerabilities
│   ├── tuned.rules         <- Hardened production rules
│   └── snort.lua           <- Snort 3 inspector configuration
└── scripts/
    └── evasion_cli_demo.py <- Automated evaluation runner with summary metrics
```

---

## 4. Interview Talking Points (How to Answer Questions)

### Q1: *"Can you explain a time you investigated or engineered a detection bypass?"*
> **Answer:**
> *"In my IDS evasion project, I analyzed how standard Snort rules using raw `content` matching fail against application-layer obfuscation. For instance, an LFI rule looking for `/etc/passwd` was completely bypassed when an attacker URL-encoded the slashes (`%2fetc%2fpasswd`) or used double percent-encoding (`%252f`).*
> 
> *To fix this, I engineered a blue-team remediation pipeline using Snort 3's `http_inspect` preprocessor. This normalized and decoded the URI buffer into canonical form in memory before signature evaluation, restoring the detection without requiring thousands of permutation rules."*

### Q2: *"What is the difference between packet fragmentation and TCP stream segmentation?"*
> **Answer:**
> *"Packet fragmentation happens at Layer 3 (IP) when a packet exceeds the MTU; the IP header splits the payload across fragments using the Fragment Offset and More Fragments (MF) flag. TCP segmentation happens at Layer 4 (Transport) based on the MSS (Maximum Segment Size). Attackers exploit both: IP fragmentation attempts to hide Layer 4 headers in subsequent fragments, while TCP segmentation splits signatures across separate packets. In both cases, stateful reassembly (`stream_ip` and `stream_tcp`) is necessary to prevent evasion."*
