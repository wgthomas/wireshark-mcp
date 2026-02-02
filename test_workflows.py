"""Test workflow tools against a capture file.

Usage:
    python test_workflows.py <path/to/capture.pcapng> [target_ip]

    target_ip defaults to the first local IP found in the capture.
"""

import asyncio
import json
import sys

sys.path.insert(0, ".")

from wireshark_lib.config import WiresharkConfig
from wireshark_lib.workflows import (
    workflow_recon,
    workflow_identify_devices,
    workflow_traffic_profile,
    workflow_security_audit,
)


async def main():
    if len(sys.argv) < 2:
        print("Usage: python test_workflows.py <capture.pcapng> [target_ip]")
        sys.exit(1)

    pcap = sys.argv[1]
    config = WiresharkConfig()

    print("=== Testing workflow_recon ===")
    result = await workflow_recon(config, pcap_file=pcap)
    print(f"Summary: {json.dumps(result['summary'], indent=2)}")
    print(f"Protocols: {len(result['protocol_breakdown'])} entries")
    print(f"Top talkers: {len(result['top_talkers'])} entries")
    print(f"Devices: {len(result['device_inventory'])} local devices")
    assert result["summary"]["total_frames"] > 0
    assert result["summary"]["local_devices"] > 0
    print("[OK] recon passed\n")

    print("=== Testing workflow_identify_devices ===")
    result = await workflow_identify_devices(config, pcap_file=pcap)
    print(f"Found {result['device_count']} devices ({result['local_devices']} local)")
    for d in result["devices"][:5]:
        print(f"  {d['ip']:20s} {d['mac']:20s} {d['vendor']:15s} {d['roles']}")
    assert result["device_count"] > 0
    print("[OK] identify_devices passed\n")

    # Pick a target IP for traffic profiling
    target_ip = sys.argv[2] if len(sys.argv) > 2 else None
    if not target_ip and result["devices"]:
        target_ip = result["devices"][0]["ip"]

    if target_ip:
        print(f"=== Testing workflow_traffic_profile ({target_ip}) ===")
        result = await workflow_traffic_profile(config, target_ip=target_ip, pcap_file=pcap)
        print(f"Target: {result['target']}")
        print(f"Traffic: {result['traffic']}")
        print(f"Top conversations: {len(result['top_conversations'])}")
        print(f"DNS queries: {result['dns_queries'][:5]}")
        print("[OK] traffic_profile passed\n")
    else:
        print("=== Skipping traffic_profile (no target IP) ===\n")

    print("=== Testing workflow_security_audit ===")
    result = await workflow_security_audit(config, pcap_file=pcap, check_threat_intel=False)
    print(f"Summary: {json.dumps(result['summary'], indent=2)}")
    for f in result["findings"][:5]:
        print(f"  [{f['severity']}] {f['finding']}")
    print("[OK] security_audit passed\n")

    print("=== ALL WORKFLOW TESTS PASSED ===")


if __name__ == "__main__":
    asyncio.run(main())
