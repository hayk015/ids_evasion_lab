#!/usr/bin/env python3
"""
attack_icmp_oversized.py — sends an ICMP Echo Request with a payload larger
than 64 bytes, to trip the "ANOMALOUS ICMP PAYLOAD SIZE (>64 bytes)" rule
(dsize:>64) on a real Snort/Suricata sensor.

Requires: scapy (pip install scapy --break-system-packages)
Run as root / with CAP_NET_RAW (raw sockets).

Usage:
    sudo python3 attack_icmp_oversized.py <target_ip> [--size 80]
"""
import argparse

try:
    from scapy.all import IP, ICMP, Raw, send
except ImportError:
    raise SystemExit("scapy is required: pip install scapy --break-system-packages")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target", help="Target IP address")
    parser.add_argument("--size", type=int, default=80, help="ICMP payload size in bytes (>64 to trigger the rule)")
    args = parser.parse_args()

    payload = b"A" * args.size
    pkt = IP(dst=args.target) / ICMP() / Raw(load=payload)
    print(f"[*] Sending ICMP Echo Request to {args.target} with a {args.size}-byte payload ...")
    send(pkt, verbose=False)
    print("[*] Done. Check your Snort/Suricata fast.log / alert file for sid:1000008.")


if __name__ == "__main__":
    main()
