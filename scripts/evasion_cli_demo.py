#!/usr/bin/env python3
"""
evasion_cli_demo.py — Advanced CLI Walkthrough of Evasion & Preprocessor Remediation.

Demonstrates the complete Detection Engineering lifecycle:
  1. Attack Baseline: Evaluates whether raw malicious traffic is detected.
  2. Evasion Attempt: Tests if syntactic obfuscation bypasses naive signature inspection.
  3. Preprocessor Remediation: Demonstrates how Snort/Suricata preprocessors
     (http_inspect, stream_reassembly, de-obfuscation) decode the stream to restore detection.

Usage:
    python3 scripts/evasion_cli_demo.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from engine.signature_engine import run_evasion_test, EVASION_TECHNIQUES, PRESET_PAYLOADS


def main():
    print("=" * 100)
    print("IDS/IPS EVASION & DETECTION ENGINEERING — 3-STAGE LIFECYCLE DEMO")
    print("CEH Module 12: Attack -> Evasion -> Preprocessor Remediation")
    print("=" * 100)

    total_evasion_attempts = 0
    bypassed_naive = 0
    caught_by_remediation = 0

    for preset in PRESET_PAYLOADS:
        print(f"\n[+] TARGET PAYLOAD: {preset['payload'][:75]!r} (proto={preset['protocol']})")
        print("-" * 100)
        print(f"{'Evasion Technique':<36} | {'Naive IDS':<15} | {'Preprocessor Tuned IDS':<25} | {'Remediation Action'}")
        print("-" * 100)

        for technique, meta in EVASION_TECHNIQUES.items():
            if technique == "none":
                continue

            result = run_evasion_test(preset["payload"], technique, protocol=preset["protocol"])
            total_evasion_attempts += 1

            # Baseline status
            if not result["baseline"]["blocked"]:
                continue

            # Naive result
            if result["bypassed_detection"]:
                bypassed_naive += 1
                naive_status = "⚠️  BYPASSED"
            else:
                naive_status = "🛡️  BLOCKED"

            # Remediated result
            if result["remediated_detection"]:
                caught_by_remediation += 1
                remediated_status = "✅ CAUGHT (Tuned)"
            else:
                remediated_status = "❌ EVADED"

            actions_str = "; ".join(result.get("preprocessor_actions", [])) or "direct match"
            if len(actions_str) > 35:
                actions_str = actions_str[:32] + "..."

            print(f"{meta['name']:<36} | {naive_status:<15} | {remediated_status:<25} | {actions_str}")

    print("\n" + "=" * 100)
    print("DETECTION ENGINEERING METRICS SUMMARY:")
    print(f"  • Total Evasion Tests Evaluated:       {total_evasion_attempts}")
    print(f"  • Bypasses against Naive Signatures:   {bypassed_naive} ({(bypassed_naive/total_evasion_attempts)*100:.1f}% Bypass Rate)")
    print(f"  • Detections Restored by Preprocessor: {caught_by_remediation} ({(caught_by_remediation/total_evasion_attempts)*100:.1f}% Remediation Success)")
    print("=" * 100)
    print("Full audit history saved to logs/test_history.json\n")


if __name__ == "__main__":
    main()
