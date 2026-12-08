# Architecture & Threat Model

This lab implements a dual-mode Detection Engineering testbed for **CEH Module 12 (Evading IDS, Firewalls, and Honeypots)**:

1. **Software Simulation Engine (`engine/`)**: Zero-dependency Python 3 engine + REST API + 3-column web console (`frontend/index.html`) for rapid rule authoring, evasion testing, and preprocessor validation.
2. **Live Network Topology (`docker-compose.yml`, `snort_rules/`, `scripts/`)**: Containerized / VM-based inline Snort 3 / Suricata sensor inspecting traffic between an attacker (Kali Linux) and a victim web server.

---

## 1. 3-Stage Detection Pipeline

```mermaid
flowchart LR
    Payload[Raw Attack Payload] --> Baseline[Stage 1: Naive Signature Engine]
    Payload --> Mutator[Evasion Mutator]
    Mutator -->|Obfuscated / Fragmented Wire Traffic| Naive[Stage 2: Naive Signature Engine]
    Mutator -->|Obfuscated / Fragmented Wire Traffic| Preproc[Preprocessor Pipeline]
    Preproc --> Tuned[Stage 3: Tuned Engine + PCRE]
```

### Preprocessor Execution Order (`engine/preprocessors.py`)

Preprocessors run **before** signature evaluation so syntactic obfuscation is stripped into a canonical buffer:

1. **`stream_reassembly` (`stream_ip` / `stream_tcp`)**: Reassembles fragmented IP packets and segmented TCP streams (`[FRAGMENT BOUNDARY]`) into a contiguous payload.
2. **`shell_deobfuscator`**:
   - Decodes `echo <b64> | base64 -d | sh` pipes to recover the underlying command.
   - Strips empty shell variable concatenations (`$u`, `$@`, `${...}`) and inline quote-splitting (`'c''a''t'`) without consuming adjacent payload characters.
3. **`http_inspect`**:
   - Multi-pass recursive URL percent-decoding (handles single `%2F` and double `%252F` encoding up to 3 passes).
   - Unicode homoglyph canonicalization to ASCII (e.g., Cyrillic `а`, `е`, `о`, `і`, `р`).
   - Control-character and whitespace normalization (`\r`, `\n`, `\t`, `\x0c` -> space).
   - Relative path canonicalization (`/././etc/passwd` -> `/etc/passwd`).
4. **`sql_normalizer`**:
   - Strips inline SQL comments (`UN/**/ION` -> `UNION`).
   - Normalizes scientific-notation tautologies (`1e0=1e0` -> `1=1`).
5. **Tuned Rule Engine (`pcre`-style wildcard matching)**:
   - Evaluates normalized buffers and applies single/multi-character glob matching (`?`, `*`) to catch shell wildcard evasions (`/etc/?asswd`, `UN?ON`).

---

## 2. Live Network Sensor Topology

```mermaid
flowchart LR
    Attacker["Kali Linux / Test Runner<br/>scripts/evasion_test_matrix.py"] -->|Raw & Evasive Traffic| Sensor["Snort 3 / Suricata Sensor<br/>snort_rules/snort.lua + tuned.rules"]
    Sensor -->|Normalized & Inspected| Target["Victim Web Server<br/>httpd:alpine / DVWA"]
    Sensor -->|Alerts| Logs["fast.log / alert_json"]
```

- **`snort_rules/naive.rules`**: Baseline raw `content`, `flags:S`, and `dsize:>64` rules vulnerable to encoding, fragmentation, and rate manipulation.
- **`snort_rules/tuned.rules`**: Hardened rules using `detection_filter`, `http_uri:path`, `http_client_body`, and `stream_ip` defragmentation.
- **`snort_rules/snort.lua`**: Snort 3 inspector configuration enabling `stream_ip`, `stream_tcp`, and `http_inspect`.

---

## 3. REST API (`engine/server.py`)

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the 3-column web console (`frontend/index.html`) |
| `GET` | `/api/rules` | Lists active built-in and custom rules with hit counts |
| `GET` | `/api/rules/export` | Exports active rules in Snort/Suricata syntax |
| `GET` | `/api/techniques` | Lists all cataloged evasion techniques |
| `GET` | `/api/presets` | Lists built-in attack payload presets |
| `GET` | `/api/log?limit=50` | Returns recent test history from `logs/test_history.json` |
| `POST` | `/api/test` | Executes 3-stage evaluation (Baseline -> Naive -> Tuned) |
| `POST` | `/api/rules/add` | Adds a custom signature rule |
| `POST` | `/api/rules/delete` | Deletes a custom rule by `sid` |
