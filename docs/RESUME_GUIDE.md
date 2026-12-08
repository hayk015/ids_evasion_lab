# Resume Guide & Learning Roadmap: Detection Engineering & IDS Evasion

This guide helps frame your **IDS/IPS Evasion & Snort Signature Detection Workbench** as a strong portfolio project for **SOC Analyst**, **Detection Engineer**, **Threat Hunter**, and **Security Engineer** roles.

---

## 1. Learning Roadmap

```mermaid
flowchart TD
    S1["1. Network Foundations<br/>(TCP 3-Way Handshake, IP/TCP/ICMP Headers, MTU)"]
    S2["2. Packet Inspection<br/>(Hex Dumps, Wire Bytes vs. Reassembled Streams)"]
    S3["3. Snort 3 Rule Syntax<br/>(content, pcre, dsize, flags, detection_filter)"]
    S4["4. Offensive Evasion<br/>(Chained L4/L7 Obfuscation, Fragmentation, Chunked HTTP)"]
    S5["5. Blue Team Remediation<br/>(Snort 3 Preprocessors, Recall vs. False-Positive Precision)"]

    S1 --> S2 --> S3 --> S4 --> S5
```

1. **Network Fundamentals**: Understand IP Fragment Offset / More Fragments (MF) flags, TCP flags (`SYN`, `ACK`), and ICMP payload sizes.
2. **Wire Bytes vs. Normalized Buffers**: Compare raw hex streams against reassembled application buffers inside the workbench's **Test Console** and **Stream & Rate Lab**.
3. **Snort 3 Signature Authoring**: Practice writing `content`, `pcre`, `dsize`, and `detection_filter` rules in the **Rule Workbench** and exporting `tuned.rules` + `snort.lua`.
4. **Chained Evasion Mechanics**: Stack 2–5 transforms (e.g., `inline_comment -> double_url_encode -> fragmentation`) to see how multi-layer obfuscation breaks naive rules.
5. **Detection Precision & Recall**: Use the **Coverage Matrix** to measure both **Tuned Catch Rate** and **Benign Corpus False Positive Rate**, and toggle inspectors off to verify how misconfigurations create blind spots.

---

## 2. Resume Presentation

### Project Title
**IDS/IPS Evasion & Snort 3 Detection Engineering Workbench**

### Impact-Driven Resume Bullets
> * **Engineered a full-stack Detection Engineering workbench** (Node.js, TypeScript, Express, Docker) simulating Snort 3 inspection pipelines and multi-layer L4/L7 evasion vectors (CEH Module 12).
> * **Modeled 14 stackable evasion techniques**—including IP/TCP fragmentation, HTTP/1.1 chunked splitting, double URL encoding, path dot-segment traversal, Unicode homoglyphs, SQL inline comments, hex escapes, and Base64 shell pipes—plus arbitrary multi-layer evasion chains.
> * **Demonstrated a 59.2% bypass rate against naive literal signatures across 98 automated test cases**, restoring **100% detection recall with 0% false positives** on a benign traffic corpus via a multi-pass fixed-point preprocessor pipeline (`stream_ip`/`stream_tcp`, `http_inspect`, `sql_normalizer`, `shell_deobfuscator`, and PCRE matching).
> * **Built interactive network-layer simulators and rule-authoring tooling** for out-of-order IP/TCP fragmentation reassembly, SYN scan `detection_filter` rate tuning (`-T4` to `-T1`), live Snort/Suricata rule syntax import, and automated `tuned.rules` + `snort.lua` export backed by an automated unit and API test suite (`npm test`).

---

## 3. Repository Structure

```
.
├── README.md                  <- Overview, architecture, and API reference
├── package.json               <- Node.js scripts (dev, build, lint, test)
├── server.ts                  <- Express REST API + workbench server (port 3000)
├── src/
│   ├── preprocessors.ts       <- Multi-pass fixed-point Snort 3 inspector pipeline
│   └── signatureEngine.ts     <- Signature/PCRE engine, 14 evasions, matrix & simulators
├── frontend/
│   └── index.html             <- 6-view Detection Engineering Workbench UI
├── tests/
│   └── engine.test.ts         <- Automated Node.js unit & Express API test suite
├── snort_rules/
│   ├── naive.rules            <- Baseline rules vulnerable to evasion
│   ├── tuned.rules            <- Hardened production rules
│   └── snort.lua              <- Snort 3 inspector configuration
├── docs/
│   ├── ARCHITECTURE.md        <- Threat model & pipeline architecture
│   ├── EVASION_MATRIX.md      <- 98-test matrix & technique mapping
│   ├── DELIVERABLES.md        <- CEH Module 12 checklist & write-ups
│   └── LAB_SETUP.md           <- Docker & Kali/Ubuntu VM setup guide
└── docker-compose.yml         <- Optional Victim + Snort 3 container lab
```

---

## 4. Interview Talking Points

### Q1: *"How do you handle multi-layer evasion chains without writing brittle permutation rules?"*
> *"Instead of writing hundreds of regex permutations for every encoding combination, I implemented a bounded fixed-point preprocessor pipeline modeled on Snort 3's `stream_ip`, `stream_tcp`, and `http_inspect`. It iteratively reassembles fragmented or chunked payloads, recursively percent-decodes URL layers, canonicalizes relative paths while preserving URI schemes, normalizes homoglyphs and SQL comments, and evaluates rules against the canonical buffer—restoring 100% recall across 98 attack variations while maintaining a 0% false-positive rate on benign traffic."*

### Q2: *"How do you prevent alert fatigue on TCP SYN scan detection without missing reconnaissance?"*
> *"A naive `flags:S` rule fires on every single legitimate TCP handshake. Replacing it with a stateful `detection_filter` sliding window (`track by_src, count N, seconds W`) suppresses routine single-SYN traffic while reliably alerting on aggressive scans, and exposes the explicit trade-off against low-and-slow `-T1` scans."*
