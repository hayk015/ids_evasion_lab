# Deliverables Checklist

Mapped directly to the CEH project brief for *IDS/IPS Evasion & Snort Signature Detection*.

- [x] Custom Snort/Suricata rule files (`snort_rules/custom.rules`, `snort_rules/naive.rules`, `snort_rules/tuned.rules`, `snort_rules/snort.lua`) authored and ready to load on the sensor VM
- [ ] Live-VM capture evidence that baseline attacks are **detected** (run `docs/LAB_SETUP.md` on VMs):
  - [ ] SYN scan → `fast.log` alert for `sid:1000009`
  - [ ] Oversized ICMP payload → alert for `sid:1000008`
  - [ ] Cleartext string (`/etc/passwd`, `cmd.exe`, SQLi) → alert for the matching content rule
- [ ] Live-VM evidence that at least one evasion technique **bypasses** detection (no alert produced)
- [x] Remediation implementation (preprocessor pipeline in `engine/preprocessors.py` + `pcre`-style wildcard matching in `engine/signature_engine.py` + `snort_rules/snort.lua` / `tuned.rules`) that **restores** detection on evaded payloads (100.0% remediation across 63/63 software test cases)
- [x] Software-simulation evidence as a backup/companion to the live-VM capture:
  - [x] Exported `logs/test_history.json`
  - [x] Output of `scripts/evasion_cli_demo.py` (34/63 bypasses against naive rules, 63/63 restored by tuned engine)
  - [x] Automated unit & API test suite (`tests/test_engine.py`)
- [x] Evasion technique write-up (below) explaining *why* each technique defeats a naive literal content match

---

## Evasion Technique Write-Ups (Why Naive Literal Matching Fails)

1. **SQLi Inline Comment Insertion (`inline_comment`)**: Splitting SQL keywords with inline comments such as `UN/**/ION` or `SE/**/LECT` preserves valid SQL semantics in MySQL/MariaDB and many SQL parsers, while breaking the contiguous byte sequence expected by a naive literal rule like `content:"union"`. Enabling a SQL normalizer preprocessor that strips `/**/` comments restores the contiguous keyword before signature evaluation.

2. **HTTP / URL Encoding (`http_encoding`)**: Percent-encoding characters (e.g., `/` to `%2F`, space to `%20`, or ASCII letters to `%XX`) alters the raw wire representation of a URI or query parameter while the web server still decodes it before execution. A naive rule scanning raw TCP payloads for `/etc/passwd` misses `%2Fetc%2Fpasswd`. Snort 3's `http_inspect` (and our `PreprocessorPipeline`) performs recursive percent-decoding into a normalized `http_uri` buffer before rules run.

3. **Unicode Homoglyph / Case Folding (`unicode_case`)**: Substituting ASCII characters with visually similar Unicode code points (such as Cyrillic `а` or Greek `о`) and mixing case defeats exact-byte and ASCII-only case-insensitive literal matches. Normalizing Unicode homoglyphs back to canonical ASCII in `http_inspect` eliminates this spoofing layer.

4. **Non-Standard Whitespace (`whitespace_obfuscation`)**: Replacing standard spaces with `%0a`, `%0c`, `\t`, or `/**/` keeps SQL and HTTP payloads valid for permissive parsers while breaking multi-word literal signatures such as `content:"or 1=1"`. Collapsing control characters and alternate whitespace to single spaces in the HTTP/SQL preprocessor restores the expected token boundary.

5. **Scientific Notation Numerics (`scientific_notation`)**: Rewriting numeric tautologies such as `1=1` as `1e0=1e0` remains mathematically true in SQL engines while evading literal `content:"or 1=1"` signatures. A SQL normalizer that reduces `Xe0=Ye0` expressions to `X=Y` defeats the obfuscation.

6. **Shell Variable Concatenation (`shell_var_concat`)**: Inserting uninitialized shell variables (e.g., `$u`) and inline quotes (`'c''a''t'`) causes `/bin/sh` or `bash` to concatenate the string back into `/etc/passwd` or `cat` at runtime, whereas a literal IDS rule sees `$u` and `'` breaking the signature. The `shell_deobfuscator` preprocessor strips empty variable expansions and inline quotes to recover the executed command.

7. **Base64 Pipe Execution (`base64_pipe`)**: Wrapping a command in `echo <base64> | base64 -d | sh` hides every plaintext indicator (`/etc/passwd`, `cmd.exe`) inside base64 bytes on the wire. Decoding base64 pipe constructs in the preprocessor exposes the underlying command to the rule engine.

8. **Wildcard Globbing (`wildcard_glob`)**: Replacing characters with shell globs (`?` or `*`, e.g., `/etc/?asswd` or `c?t`) lets the target shell expand the filename/binary at execution time while breaking literal `content` matches. Using `pcre`-style wildcard-aware matching in the tuned engine restores detection on globbed tokens.

9. **Packet / TCP Stream Fragmentation (`fragmentation`)**: Splitting a malicious payload across multiple IP fragments or small TCP segments ensures no single packet contains the complete signature string. A stateless, packet-by-packet inspector misses the split string, whereas `stream_ip` and `stream_tcp` reassemble the full stream in memory before signature matching runs.

---

## Career Takeaway

> Bridges the gap between ethical hacking (offensive) and blue teaming/detection engineering, showcasing high-value analytical skills: demonstrating both the attack that bypassed naive signatures and the specific preprocessor/rule change that closed the gap.
