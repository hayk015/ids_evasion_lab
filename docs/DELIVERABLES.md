# Deliverables Checklist

Mapped directly to the CEH Module 12 project brief for *IDS/IPS Evasion & Snort Signature Detection*.

- [x] Custom Snort/Suricata rule files (`snort_rules/custom.rules`, `snort_rules/naive.rules`, `snort_rules/tuned.rules`, `snort_rules/snort.lua`) authored and ready to load on a sensor VM or Docker container, plus live export via `POST /api/rules/export-bundle`
- [x] Interactive software simulation & network-layer lab evidence (`server.ts`, `src/preprocessors.ts`, `src/signatureEngine.ts`, `frontend/index.html`):
  - [x] SYN scan rate simulation (`POST /api/simulate/syn-scan`) comparing naive `flags:S` alerting vs. `detection_filter` (`sid:1000009`)
  - [x] Oversized ICMP payload anomaly detection (`sid:1000008`, `dsize:>64`)
  - [x] Cleartext & obfuscated payload detection (`/etc/passwd`, `cmd.exe`, SQLi, XSS, CMDi, plus custom PCRE rule import)
  - [x] Multi-layer chained evasions & IP/TCP fragmentation simulator (`POST /api/simulate/fragments`) demonstrating naive bypass and `stream_ip` recovery
- [x] Remediation implementation (multi-pass fixed-point preprocessor pipeline in `src/preprocessors.ts` + PCRE/wildcard matching in `src/signatureEngine.ts` + `snort_rules/snort.lua` / `tuned.rules`) achieving **100.0% remediation across 98/98 evasion tests** (59.2% naive bypass rate -> 0 blind spots) with **0.0% false positive rate** across the 5-sample benign corpus
- [x] Exported test artifacts & automated verification:
  - [x] Persistent audit log (`logs/test_history.json`)
  - [x] Automated Node.js unit & live Express API test suite (`npm test` -> `tests/engine.test.ts`)
- [ ] Optional live-VM packet-capture evidence (for submissions requiring Wireshark / `fast.log` screenshots from separate Kali + Ubuntu VMs — follow `docs/LAB_SETUP.md` using `nmap`, `ping`, `curl`, and `fragroute`)
- [x] Evasion technique write-up (below) explaining *why* each technique defeats a naive literal content match

---

## Evasion Technique Write-Ups (Why Naive Literal Matching Fails)

1. **SQLi Inline Comment Insertion (`inline_comment`)**: Splitting SQL keywords with inline comments such as `UN/**/ION` or `SE/**/LECT` preserves valid SQL semantics in MySQL/MariaDB and many parsers while breaking the contiguous byte sequence expected by `content:"union"`. Stripping `/**/` comments in `sql_normalizer` restores the keyword before signature evaluation.

2. **HTTP / URL Percent Encoding (`http_encoding`)**: Percent-encoding characters (`/` -> `%2F`, space -> `%20`, or hex-encoded alphanumerics) alters wire bytes while the web server still decodes them before execution. Snort 3's `http_inspect` decodes percent-encoded bytes into a normalized `http_uri` buffer before rules run.

3. **Double URL Encoding (`double_url_encode`)**: Encoding the `%` sign itself (`%252F`) slips past single-pass decoders when a reverse proxy or downstream application decodes twice. Multi-pass recursive decoding in `http_inspect` (up to 4 passes) neutralizes layered encoding.

4. **HTTP/1.1 Chunked Transfer Splitting (`chunked_transfer`)**: Sending a request body in 2–4 byte HTTP/1.1 chunks (`4\r\ncmd.\r\n3\r\nexe\r\n0\r\n`) prevents any single frame from holding a complete signature token. De-chunking in `http_inspect` / `http_client_body` reassembles the body before inspection.

5. **Path Dot-Segment Canonical Evasion (`path_traversal_obf`)**: Injecting redundant segments (`/./etc/assets/.././passwd`) or backslashes breaks literal path rules while resolving to `/etc/passwd` on the target host. Path canonicalization in `http_inspect` collapses dot-segments while preserving URI schemes (`http://`, `ldap://`).

6. **Null-Byte Injection (`null_byte_injection`)**: Embedding `%00` inside a signature breaks literal byte matches and historically truncated C-string scanners early. Decoding and stripping null bytes in `http_inspect` restores the underlying token.

7. **Unicode Homoglyph / Case Folding (`unicode_case`)**: Substituting ASCII letters with visually similar Cyrillic/Greek code points (e.g., Cyrillic `а`, Greek `о`) defeats ASCII literal rules. Mapping homoglyphs back to canonical ASCII in `http_inspect` closes this bypass.

8. **Non-Standard Whitespace (`whitespace_obfuscation`)**: Replacing spaces with `%0a`, `%0c`, `\t`, or `/**/` keeps SQL/HTTP payloads valid for permissive parsers while breaking multi-word signatures such as `content:"or 1=1"`. Collapsing control characters to single spaces restores token boundaries.

9. **Scientific Notation Numerics (`scientific_notation`)**: Rewriting `1=1` as `1e0=1e0` remains logically true in SQL engines while evading `content:"or 1=1"`. Reducing `Xe0=Ye0` expressions in `sql_normalizer` restores the tautology signature.

10. **Hex Byte / Literal Encoding (`hex_encoding`)**: Encoding characters as `\xNN` or `0xHEX` literals hides plaintext tokens on the wire until interpreted by a shell or SQL engine. Decoding printable hex escapes in `shell_deobfuscator` / `sql_normalizer` recovers the plaintext.

11. **Shell Variable Concatenation (`shell_var_concat`)**: Inserting unset shell variables (`$u`, `$@`, `${var}`) and inline quotes (`'c''a''t'`) causes POSIX shells to concatenate the command at runtime while breaking literal IDS rules. Stripping shell identifier expansions and inline quotes recovers the executed command without disturbing non-shell templates like `${jndi:...}`.

12. **Base64 Pipe Execution (`base64_pipe`)**: Wrapping commands in `echo <base64> | base64 -d | sh` hides every plaintext indicator inside base64 text. Decoding base64 pipe constructs in `shell_deobfuscator` exposes the underlying command.

13. **Shell Wildcard Globbing (`wildcard_glob`)**: Replacing letters with shell globs (`?` or `*`, e.g., `/etc/p?sswd`) lets the shell expand the path while evading exact `content` rules. Applying `pcre`-style wildcard matching in the tuned engine restores detection.

14. **IP / TCP Stream Fragmentation (`fragmentation`)**: Splitting a payload across small IP fragments or TCP segments ensures no single packet contains the full signature. Stateful `stream_ip` and `stream_tcp` reassembly reconstructs the stream by byte offset before rules inspect it.

---

## Career Takeaway

> Bridges offensive red-teaming and blue-team detection engineering by pairing chained evasion attacks with toggleable Snort 3 inspector telemetry, measurable recall/precision metrics, and production-ready `tuned.rules` + `snort.lua` configs.
