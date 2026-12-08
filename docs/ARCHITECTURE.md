# Architecture & Threat Model

This lab implements a dual-mode Detection Engineering testbed for **CEH Module 12 (Evading IDS, Firewalls, and Honeypots)**:

1. **Detection Engineering Workbench (`server.ts`, `src/`, `frontend/index.html`)**: Node.js 22 + TypeScript Express server and 6-view web console for chained multi-layer evasion testing, toggleable Snort 3 inspector analysis, 98-cell coverage matrices, benign false-positive verification, stream/SYN simulators, PCRE/Snort rule authoring, and live Snort alert tailing.
2. **Live Network Topology (`docker-compose.yml`, `snort_rules/`)**: Optional containerized or VM-based inline Snort 3 / Suricata sensor inspecting traffic between an attacker host (Kali Linux) and a victim web server.

---

## 1. Multi-Pass 3-Stage Detection Pipeline

```mermaid
flowchart LR
    Payload[Raw Attack Payload] --> Baseline[Stage 1: Naive Signature Engine]
    Payload --> Chain[Multi-Layer Evasion Chain<br/>1 to 5 Stacked Techniques]
    Chain -->|Obfuscated / Fragmented Wire Traffic| Naive[Stage 2: Naive Signature Engine]
    Chain -->|Obfuscated / Fragmented Wire Traffic| Preproc[Fixed-Point Preprocessor Loop<br/>Up to 4 Passes]
    Preproc --> Tuned[Stage 3: Tuned Engine + PCRE]
```

### Fixed-Point Preprocessor Execution Order (`src/preprocessors.ts`)

Preprocessors run in a bounded fixed-point loop (up to 4 passes, recording every stage delta) **before** signature evaluation so chained/nested evasions peel cleanly into a canonical buffer:

1. **`stream_reassembly` (`stream_ip` / `stream_tcp`)**: Reassembles fragmented IP packets and segmented TCP streams (`[FRAGMENT BOUNDARY]`) into a contiguous payload.
2. **`shell_deobfuscator`**:
   - Decodes `echo <b64> | base64 -d | sh` pipes to recover the underlying command.
   - Strips empty/identifier shell variable concatenations (`$u`, `$@`, `${var}`) and inline quote-splitting (`'c''a''t'`) without corrupting template/JNDI payloads (`${jndi:...}`).
   - Decodes `\xNN` byte escapes and `0xHEX` literals.
3. **`http_inspect`**:
   - Reassembles HTTP/1.1 `Transfer-Encoding: chunked` request bodies.
   - Multi-pass recursive URL percent-decoding (handles single `%2F`, double `%252F`, and triple encoding up to 4 passes).
   - Strips null-byte terminator injections (`%00` / `\x00`).
   - Normalizes Unicode homoglyphs (Cyrillic/Greek lookalikes) to canonical ASCII.
   - Normalizes control characters and alternate whitespace (`\r`, `\n`, `\t`, `\x0c`, `\x0b` -> space).
   - Canonicalizes relative path traversals (`/./`, `/seg/../`, `\\`, duplicate slashes) while preserving URI schemes (`http://`, `https://`, `ldap://`).
4. **`sql_normalizer`**:
   - Strips inline SQL comments (`UN/**/ION` -> `UNION`).
   - Normalizes scientific-notation tautologies (`1e0=1e0` -> `1=1`).
   - Decodes SQL `0xHEX` string literals.
5. **Tuned Rule Engine (`src/signatureEngine.ts`)**:
   - Evaluates normalized buffers with literal `content`, `pcre` regex, `dsize` anomaly, `detection_filter` rate thresholds, and wildcard/glob matching (`?`, `*`).

---

## 2. Live Network Sensor Topology

```mermaid
flowchart LR
    Attacker["Kali Linux / Standard Tools<br/>nmap, ping, curl, fragroute"] -->|Raw & Evasive Traffic| Sensor["Snort 3 / Suricata Sensor<br/>snort_rules/snort.lua + tuned.rules"]
    Sensor -->|Normalized & Inspected| Target["Victim Web Server<br/>httpd:alpine / DVWA"]
    Sensor -->|Alerts| Logs["fast.log / alert_json"]
```

- **`snort_rules/naive.rules`**: Baseline raw `content`, `flags:S`, and `dsize:>64` rules vulnerable to encoding, fragmentation, and rate manipulation.
- **`snort_rules/tuned.rules`**: Hardened rules using `detection_filter`, `http_uri:path`, `http_client_body`, and `stream_ip` defragmentation.
- **`snort_rules/snort.lua`**: Snort 3 inspector configuration enabling `stream_ip`, `stream_tcp`, and `http_inspect`.
- **`scripts/live-lab-runner.mjs`**: Zero-dependency Node.js CLI for auditing the Workbench API (`--workbench`) or dispatching HTTP probes against the live sensor (`--target`).

---

## 3. REST API (`server.ts`)

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the 6-view Detection Engineering Workbench (`frontend/index.html`) |
| `GET` | `/api/health` | Returns service health and active rule count |
| `GET` | `/api/rules` | Lists active built-in and custom rules with hit counts |
| `GET` | `/api/rules/export` | Exports active rules in Snort 3 syntax and default `snort.lua` |
| `POST` | `/api/rules/export-bundle` | Exports `tuned.rules` + `snort.lua` synced with active inspector toggles |
| `POST` | `/api/rules/add` | Adds a custom content / PCRE / anomaly signature rule |
| `POST` | `/api/rules/import` | Parses and imports raw Snort / Suricata `alert` rule lines |
| `POST` | `/api/rules/delete` | Deletes a custom rule by `sid` |
| `GET` | `/api/techniques` | Lists all 14 evasion techniques (+ baseline) with MITRE ATT&CK IDs |
| `GET` | `/api/presets` | Lists built-in attack presets and the 5-sample benign precision corpus |
| `GET` | `/api/log?limit=60` | Returns recent test history from `logs/test_history.json` |
| `GET` | `/api/snort-alerts?limit=100` | Tails and parses live Snort `alert_fast` / `fast.log` output from `./logs` |
| `POST` | `/api/test` | Executes 3-stage evaluation for single or chained evasions + pipeline trace |
| `POST` | `/api/matrix` | Runs full 98-cell coverage matrix + benign false-positive precision check |
| `POST` | `/api/simulate/fragments` | Simulates IP/TCP packet fragmentation and `stream_ip` reassembly |
| `POST` | `/api/simulate/syn-scan` | Simulates SYN scan rate profiles vs. `detection_filter` thresholds |
