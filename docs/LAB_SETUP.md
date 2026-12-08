# Real Network Lab Setup — Ubuntu/Snort/Suricata + Kali

For a submission that needs actual packet-capture evidence rather than just the software
simulation. Independent of the simulation code — you can do this on its own VMs.

## 1. Lab topology

| VM | Role | Notes |
|---|---|---|
| **VM A — Sensor** | Ubuntu 22.04, Snort or Suricata | Inline, or on a SPAN/mirror port of a virtual switch (a VirtualBox "internal network" works for a lab) |
| **VM B — Attacker** | Kali Linux | Runs the `scripts/` in this project, plus `fragroute`, `nmap`, `curl` |
| **VM C — Victim/Target** | Any lightweight host | A plain Ubuntu box with a file at `/etc/passwd`, or DVWA/Juice Shop for the SQLi/XSS rules |

All three on the same internal/host-only network segment.

## 2. Install Suricata (or Snort) on VM A

```bash
sudo apt update && sudo apt install -y suricata
sudo suricata-update          # pulls the default ET-Open ruleset
```

Snort 3 alternative: follow the official install guide for your distro, then drop rules into
`/etc/snort/rules/local.rules`.

## 3. Install the custom rules

Copy `snort_rules/custom.rules` from this project onto VM A:

```bash
sudo cp custom.rules /etc/suricata/rules/custom.rules
```

Reference it in `/etc/suricata/suricata.yaml` under `rule-files:`:

```yaml
rule-files:
  - custom.rules
```

Restart Suricata:

```bash
sudo systemctl restart suricata
tail -f /var/log/suricata/fast.log
```

(For Snort: add an `include $RULE_PATH/local.rules` line to `snort.conf`, then
`sudo snort -c /etc/snort/snort.conf -i <interface> -A console`.)

## 4. Run baseline attacks from VM B (Kali)

Using this project's scripts (install scapy first: `pip install scapy --break-system-packages`):

```bash
# SYN scan — should trip sid:1000009 after 5 SYNs within 10s
sudo python3 scripts/attack_syn_scan.py <VM_C_IP> --ports 20-30 --count 10 --delay 0.3

# Oversized ICMP payload — should trip sid:1000008
sudo python3 scripts/attack_icmp_oversized.py <VM_C_IP> --size 80

# Cleartext sensitive string — should trip sid:1000001 / 1000002 / 1000003
sudo python3 scripts/attack_cleartext_strings.py <VM_C_IP> 80 --preset sqli
```

Or with standard tools directly:

```bash
nmap -sS -p 1-100 <VM_C_IP>
ping -c 1 -s 80 <VM_C_IP>
curl "http://<VM_C_IP>/login.php?user=admin' UNION SELECT username,password FROM users-- -"
```

Confirm each produces an alert in `/var/log/suricata/fast.log` on VM A.

## 5. Apply evasion and re-test

```bash
# Fragment the malicious payload across IP fragments
sudo python3 scripts/evasion_fragmentation.py <VM_C_IP> 80 --string "cat /etc/passwd" --fragsize 8

# fragroute-style TCP stream segmenting / HTTP encoding
sudo apt install -y fragroute
fragroute <VM_C_IP>              # then repeat the nmap scan or curl request through the fragroute proxy

# Inline-comment SQLi (same idea the software simulation demonstrates)
curl "http://<VM_C_IP>/login.php?user=admin' UN/**/ION SE/**/LECT username,password FROM users-- -"

# URL-encoded SQLi
curl "http://<VM_C_IP>/login.php?user=admin%27%20UNION%20SELECT..."
```

Record whether each evasion attempt produces **no** alert — that gap is your "evasion
successful" evidence.

## 6. Remediation pass

- Enable Suricata's `http-inspect` (or Snort's `http_inspect`) preprocessor to normalize
  URL-encoded and whitespace-obfuscated traffic *before* signature evaluation.
- Enable stream reassembly so fragmented/segmented payloads are evaluated as a whole stream,
  not fragment-by-fragment.
- Add `pcre` (regex) variants of the content rules to catch comment-split keywords, e.g.:
  ```
  pcre:"/un\W*ion\W*select/i";
  ```
- Re-run step 5 and confirm alerts now fire — this before/after comparison is the core
  deliverable for the "Remediation" section of the brief.
