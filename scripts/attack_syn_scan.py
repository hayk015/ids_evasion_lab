#!/usr/bin/env python3
"""
attack_syn_scan.py — unauthorized TCP SYN scan generator.

Fires a burst of raw TCP SYN packets at a target to trip the
"TCP SYN PORT SCAN THRESHOLD EXCEEDED" rule (flags:S; threshold:
count 5, seconds 10) on a real Snort/Suricata sensor.

Requires: scapy (pip install scapy --break-system-packages)
Run as root / with CAP_NET_RAW (raw sockets).

Usage:
    sudo python3 attack_syn_scan.py <target_ip> [--ports 1-100] [--count 10] [--delay 0.5]
"""
import argparse
import time

try:
    from scapy.all import IP, TCP, send
except ImportError:
    raise SystemExit("scapy is required: pip install scapy --break-system-packages")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target", help="Target IP address")
    parser.add_argument("--ports", default="20-30", help="Port range, e.g. 20-30")
    parser.add_argument("--count", type=int, default=10, help="Number of SYN packets to send")
    parser.add_argument("--delay", type=float, default=0.3, help="Delay between packets (seconds)")
    args = parser.parse_args()

    start, end = (int(x) for x in args.ports.split("-"))
    ports = list(range(start, end + 1))

    print(f"[*] Sending {args.count} SYN packets to {args.target} across ports {args.ports} ...")
    for i in range(args.count):
        port = ports[i % len(ports)]
        pkt = IP(dst=args.target) / TCP(dport=port, flags="S", sport=40000 + i)
        send(pkt, verbose=False)
        print(f"    [{i+1}/{args.count}] SYN -> {args.target}:{port}")
        time.sleep(args.delay)

    print("[*] Done. Check your Snort/Suricata fast.log / alert file for sid:1000009.")


if __name__ == "__main__":
    main()
