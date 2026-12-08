# IDS/IPS Evasion & Snort Signature Detection — Detection Engineering Workbench

CEH Module 12 (Evading IDS, Firewalls, and Honeypots) — Interactive Detection Engineering Lab.

> **Concepts:** Multi-Layer Chained Evasion, Fixed-Point Preprocessor Normalization, Snort 3 Inspectors (`stream_ip`, `stream_tcp`, `http_inspect`), PCRE Detection, Coverage & False-Positive Precision Matrices, Packet Fragmentation, and SYN Rate Filtering.

---

## What Makes This Workbench Different

Traditional IDS labs only test one static obfuscation at a time against black-box rules. This workbench provides a full detection-engineering workflow in one browser console:

1. **Multi-Layer Chained Evasions (14 Techniques)**: Stack up to 5 transforms in sequence (e.g., `SQLi Inline Comments -> Double URL Encoding -> IP/TCP Fragmentation`) to mirror real red-team payloads.
2. **Fixed-Point Multi-Pass Preprocessor & Stage-by-Stage Trace**: Inspect every normalization pass (`stream_reassembly`, `http_inspect`, `sql_normalizer`, `shell_deobfuscator`, `pcre_wildcard`), toggle individual Snort 3 inspectors on/off to expose misconfiguration blind spots, and switch between highlighted text and wire hex dumps.
3. **Live Coverage Matrix + Benign False-Positive Corpus**: Run all 7 attack presets × 14 evasion techniques (98 tests) plus a 5-sample benign traffic corpus in one click to measure Naive Bypass Rate, Tuned Catch Rate, Active Blind Spots, and False Positive Rate.
4. **Interactive Stream Fragmentation & SYN Rate-Filter Lab**: Visualize MTU-sized out-of-order IP/TCP fragments vs. `stream_ip` reassembly, and compare noisy single-SYN alerts (`flags:S`) against Snort 3 `detection_filter` windows across `-T4`, `-T3`, and `-T1` scan speeds.
5. **Snort 3 & PCRE Rule Workbench**: Author literal + PCRE regex rules, import raw Snort/Suricata `alert` rule lines directly, and export synchronized `tuned.rules` + `snort.lua` bundles.

---

## Architecture

```
.
├── server.ts                  <- Express REST API + static workbench server (port 3000)
├── src/
│   ├── preprocessors.ts       <- Multi-pass fixed-point Snort 3 inspector pipeline
│   └── signatureEngine.ts     <- Signature/PCRE engine, 14 evasions, matrix & simulators
├── frontend/
│   └── index.html             <- 5-view Detection Engineering Workbench UI
├── tests/
│   └── engine.test.ts         <- Automated Node.js unit & Express API test suite
├── scripts/
│   └── live-lab-runner.mjs    <- CLI workbench audit & live HTTP probe runner
├── snort_rules/               <- Reference Snort 3 naive/tuned rules & snort.lua
├── docs/                      <- Architecture, evaluation matrix, deliverables & VM guides
├── logs/                      <- Persistent test history & custom rules store
├── Dockerfile                 <- Node 22 container image for the workbench
└── docker-compose.yml         <- Optional Workbench + Victim + Snort 3 sensor topology
```

---

## Quick Start

Requires **Node.js >= 22.18.0** (for native TypeScript execution with `npm start`).

```bash
npm install
npm run dev      # or: npm start
```

Open **`http://localhost:3000/`**.

### Verification, CLI Runner & Docker

```bash
npm run build                                            # TypeScript check (tsc --noEmit)
npm test                                                 # Run 22 unit & Express API tests
node scripts/live-lab-runner.mjs --workbench http://localhost:3000
docker compose up -d                                     # Start workbench + victim + Snort 3 sensor
```

### REST API Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Detection Engineering Workbench UI |
| `GET` | `/api/health` | Service health status and active rule count |
| `GET` | `/api/rules` | List active built-in and custom rules with hit counts |
| `GET` | `/api/rules/export` | Export active rules in Snort 3 syntax + `snort.lua` |
| `POST` | `/api/rules/export-bundle` | Export `tuned.rules` + `snort.lua` synced with inspector toggles |
| `POST` | `/api/rules/add` | Create custom content / PCRE / anomaly rule |
| `POST` | `/api/rules/import` | Parse & import raw Snort/Suricata rule lines |
| `POST` | `/api/rules/delete` | Delete a custom rule by `sid` |
| `GET` | `/api/techniques` | List all 14 evasion techniques + MITRE ATT&CK mapping |
| `GET` | `/api/presets` | List attack presets and benign precision corpus |
| `POST` | `/api/test` | Run single or chained evasion test with trace & inspector config |
| `POST` | `/api/matrix` | Run full 98-cell coverage matrix + benign false-positive check |
| `POST` | `/api/simulate/fragments` | Simulate IP/TCP fragmentation & stream reassembly |
| `POST` | `/api/simulate/syn-scan` | Simulate TCP SYN scan rate vs. `detection_filter` |
| `GET` | `/api/log?limit=60` | Retrieve recent audit history |
