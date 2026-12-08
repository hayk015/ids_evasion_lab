#!/usr/bin/env python3
"""
attack_cleartext_strings.py — sends a raw TCP payload containing a cleartext
sensitive string (/etc/passwd, cmd.exe, a SQLi string, etc.) to trip the
content-match rules on a real Snort/Suricata sensor.

Requires: scapy (pip install scapy --break-system-packages)
Run as root / with CAP_NET_RAW (raw sockets).

Usage:
    sudo python3 attack_cleartext_strings.py <target_ip> <target_port> --string "cat /etc/passwd"
    sudo python3 attack_cleartext_strings.py <target_ip> 80 --string "' UNION SELECT username,password FROM users-- -"
"""
import argparse

try:
    from scapy.all import IP, TCP, Raw, send
except ImportError:
    raise SystemExit("scapy is required: pip install scapy --break-system-packages")

PRESETS = {
    "passwd": "GET /etc/passwd HTTP/1.1\r\nHost: target\r\n\r\n",
    "cmdexe": "powershell -enc ... & cmd.exe /c whoami",
    "sqli": "' UNION SELECT username, password FROM users-- -",
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target", help="Target IP address")
    parser.add_argument("port", type=int, help="Target TCP port")
    parser.add_argument("--string", help="Raw string to send as the TCP payload")
    parser.add_argument("--preset", choices=PRESETS.keys(), help="Use a built-in preset string instead of --string")
    args = parser.parse_args()

    payload = args.string or PRESETS.get(args.preset) or PRESETS["passwd"]

    pkt = IP(dst=args.target) / TCP(dport=args.port, flags="PA", sport=41000) / Raw(load=payload.encode())
    print(f"[*] Sending payload to {args.target}:{args.port} -> {payload[:60]!r} ...")
    send(pkt, verbose=False)
    print("[*] Done. Check your Snort/Suricata fast.log / alert file for the matching content rule.")


if __name__ == "__main__":
    main()
