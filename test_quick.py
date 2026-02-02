"""Quick smoke test for Wireshark MCP.

Usage:
    python test_quick.py [path/to/capture.pcapng]

If no capture file is provided, only tests that don't require a pcap will run.
"""

import asyncio
import json
import sys

sys.path.insert(0, ".")

from wireshark_lib.config import WiresharkConfig
from wireshark_lib.executor import run_tshark, run_tshark_read
from wireshark_lib.oui_resolver import resolve_oui
from wireshark_lib.parsers import (
    parse_protocol_hierarchy,
    parse_conversations,
    parse_endpoints,
    parse_dns_tree,
    parse_io_stats,
    parse_expert_info,
    parse_http_tree,
    parse_interface_list,
)


async def main():
    pcap = sys.argv[1] if len(sys.argv) > 1 else None
    config = WiresharkConfig()

    tshark = config.get_tshark()
    print(f"[OK] tshark found: {tshark}")

    # Test OUI resolver
    vendor = resolve_oui("00:50:56:ab:cd:ef")
    print(f"[OK] OUI 00:50:56:ab:cd:ef -> {vendor}")
    assert vendor == "VMware", f"Expected VMware, got {vendor}"

    # Test interface list
    stdout, stderr, rc = await run_tshark(config, ["-D"])
    interfaces = parse_interface_list(stdout)
    print(f"[OK] Found {len(interfaces)} interfaces")

    if not pcap:
        print("\nNo pcap file provided -- skipping capture-dependent tests.")
        print("Usage: python test_quick.py path/to/capture.pcapng")
        print("\n=== BASIC TESTS PASSED ===")
        return

    # Test protocol hierarchy
    stdout, stderr, rc = await run_tshark_read(config, pcap, ["-q", "-z", "io,phs"])
    result = parse_protocol_hierarchy(stdout)
    print(f"[OK] Protocol hierarchy: {result['total_frames']} frames, {result['total_bytes']} bytes")
    assert result["total_frames"] > 0

    # Test conversations
    stdout, stderr, rc = await run_tshark_read(config, pcap, ["-q", "-z", "conv,ip"])
    result = parse_conversations(stdout + "\n" + stderr, top_n=5)
    print(f"[OK] Conversations: {result['count']} total, showing top {len(result['conversations'])}")
    assert result["count"] > 0

    # Test endpoints
    stdout, stderr, rc = await run_tshark_read(config, pcap, ["-q", "-z", "endpoints,ip"])
    result = parse_endpoints(stdout + "\n" + stderr, top_n=5)
    print(f"[OK] Endpoints: {result['count']} total, showing top {len(result['endpoints'])}")
    assert result["count"] > 0

    # Test DNS
    stdout, stderr, rc = await run_tshark_read(config, pcap, ["-q", "-z", "dns,tree"])
    result = parse_dns_tree(stdout + "\n" + stderr)
    print(f"[OK] DNS: {result['total_packets']} packets, types: {result['query_types']}")

    # Test IO stats
    stdout, stderr, rc = await run_tshark_read(config, pcap, ["-q", "-z", "io,stat,10"])
    result = parse_io_stats(stdout)
    print(f"[OK] IO stats: {len(result['data_points'])} intervals over {result['duration']}s")

    # Test expert info
    stdout, stderr, rc = await run_tshark_read(config, pcap, ["-q", "-z", "expert"])
    result = parse_expert_info(stdout + "\n" + stderr)
    total = sum(len(v) for v in result.values() if isinstance(v, list))
    print(f"[OK] Expert info: {total} finding types")

    # Test HTTP
    stdout, stderr, rc = await run_tshark_read(config, pcap, ["-q", "-z", "http,tree"])
    result = parse_http_tree(stdout + "\n" + stderr)
    print(f"[OK] HTTP: {result['total_packets']} packets, methods: {result['methods']}")

    print("\n=== ALL PARSER TESTS PASSED ===")


if __name__ == "__main__":
    asyncio.run(main())
