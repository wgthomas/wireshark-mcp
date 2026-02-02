"""Wireshark MCP Server -- Network analysis via tshark.

Portable network analysis tool. Any host with tshark. Windows/Linux/Mac.
"""

import json
from datetime import datetime
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from wireshark_lib.config import WiresharkConfig
from wireshark_lib.executor import (
    run_tshark,
    run_tshark_capture,
    run_tshark_read,
    sanitize_filter,
    sanitize_param,
)
from wireshark_lib.oui_resolver import resolve_oui, resolve_oui_batch
from wireshark_lib.parsers import (
    parse_conversations,
    parse_dns_tree,
    parse_endpoints,
    parse_expert_info,
    parse_fields_output,
    parse_http_tree,
    parse_interface_list,
    parse_io_stats,
    parse_packet_summary,
    parse_protocol_hierarchy,
)
from wireshark_lib.workflows import (
    workflow_compare_captures,
    workflow_identify_devices,
    workflow_recon,
    workflow_security_audit,
    workflow_traffic_profile,
)

mcp = FastMCP(
    "wireshark-mcp",
    instructions="Network analysis via tshark -- capture, analyze, and profile network traffic",
)

config = WiresharkConfig()


# ============================================================================
# Discovery Tools
# ============================================================================


@mcp.tool()
async def wireshark_list_interfaces() -> str:
    """List available network capture interfaces.

    Returns numbered list of interfaces with descriptions.
    Useful for finding the right interface name before starting a capture.
    """
    stdout, stderr, rc = await run_tshark(config, ["-D"])
    if rc != 0:
        return json.dumps({"error": f"Failed to list interfaces: {stderr}"})

    interfaces = parse_interface_list(stdout)
    return json.dumps({"interfaces": interfaces}, indent=2)


@mcp.tool()
async def wireshark_check_permissions() -> str:
    """Check if tshark can capture packets on this host.

    Tests tshark availability, version, and whether we have capture privileges.
    On Windows, typically requires Npcap installed.
    On Linux, may require root or cap_net_raw capability.
    """
    result: dict = {"tshark_found": False, "can_capture": False}

    try:
        tshark_path = config.get_tshark()
        result["tshark_found"] = True
        result["tshark_path"] = str(tshark_path)
    except FileNotFoundError as e:
        result["error"] = str(e)
        return json.dumps(result, indent=2)

    # Get version
    stdout, stderr, rc = await run_tshark(config, ["--version"])
    if rc == 0:
        first_line = stdout.strip().split("\n")[0]
        result["version"] = first_line

    # Try listing interfaces (will fail without capture permissions)
    stdout, stderr, rc = await run_tshark(config, ["-D"])
    if rc == 0 and stdout.strip():
        result["can_capture"] = True
        interfaces = parse_interface_list(stdout)
        result["interface_count"] = len(interfaces)
    else:
        result["can_capture"] = False
        result["capture_error"] = stderr.strip() or "No interfaces found"

    return json.dumps(result, indent=2)


# ============================================================================
# Capture Tools
# ============================================================================


@mcp.tool()
async def wireshark_capture(
    interface: str,
    duration: int | None = None,
    capture_filter: str | None = None,
    max_packets: int | None = None,
    output_name: str | None = None,
) -> str:
    """Capture live network traffic to a pcapng file.

    Args:
        interface: Network interface name or number (from wireshark_list_interfaces)
        duration: Capture duration in seconds (default: from config, typically 120)
        capture_filter: BPF capture filter (e.g., 'host 192.168.1.1', 'port 80')
        max_packets: Maximum packets to capture (default: from config)
        output_name: Output filename (default: auto-generated with timestamp)

    Returns path to the captured pcapng file.
    """
    cap_dir = config.ensure_capture_dir()
    if not output_name:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_name = f"capture_{ts}.pcapng"

    output_path = cap_dir / output_name

    eff_duration = duration or config.default_duration
    eff_max = max_packets or config.max_packets

    stdout, stderr, rc = await run_tshark_capture(
        config,
        interface=interface,
        output_file=output_path,
        duration=eff_duration,
        max_packets=eff_max,
        capture_filter=capture_filter,
    )

    if rc != 0 and not output_path.exists():
        return json.dumps({"error": f"Capture failed: {stderr}"})

    # Get file size
    size = output_path.stat().st_size if output_path.exists() else 0

    # Extract packet count from stderr (tshark reports it there)
    packet_count = 0
    for line in stderr.split("\n"):
        if "packets captured" in line.lower():
            parts = line.strip().split()
            if parts and parts[0].isdigit():
                packet_count = int(parts[0])
            break

    return json.dumps({
        "file": str(output_path),
        "size_bytes": size,
        "packets_captured": packet_count,
        "duration_seconds": eff_duration,
        "interface": interface,
        "capture_filter": capture_filter,
    }, indent=2)


@mcp.tool()
async def wireshark_list_captures() -> str:
    """List saved pcapng/pcap capture files in the capture directory.

    Returns list of files with sizes and modification times.
    """
    cap_dir = config.ensure_capture_dir()
    files = []

    for ext in ("*.pcapng", "*.pcap", "*.cap"):
        for f in cap_dir.glob(ext):
            stat = f.stat()
            files.append({
                "name": f.name,
                "path": str(f),
                "size_bytes": stat.st_size,
                "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
            })

    # Also check for pcapng files passed by path in other locations
    files.sort(key=lambda x: x["modified"], reverse=True)

    return json.dumps({
        "capture_dir": str(cap_dir),
        "count": len(files),
        "files": files,
    }, indent=2)


# ============================================================================
# Statistics Tools
# ============================================================================


@mcp.tool()
async def wireshark_protocol_hierarchy(
    pcap_file: str,
    display_filter: str | None = None,
) -> str:
    """Get protocol distribution tree from a capture file.

    Shows what protocols are in the capture and their relative proportions.
    Returns structured hierarchy with frame counts, byte counts, and percentages.

    Args:
        pcap_file: Path to pcapng/pcap file
        display_filter: Optional display filter (e.g., 'ip.addr == 192.168.1.1')
    """
    args = ["-q", "-z", "io,phs"]
    if display_filter:
        args = ["-q", "-z", f"io,phs,{sanitize_filter(display_filter)}"]

    stdout, stderr, rc = await run_tshark_read(config, pcap_file, args)
    if rc != 0 and not stdout.strip():
        return json.dumps({"error": f"Failed: {stderr}"})

    result = parse_protocol_hierarchy(stdout)
    return json.dumps(result, indent=2)


@mcp.tool()
async def wireshark_conversations(
    pcap_file: str,
    layer: str = "ip",
    top_n: int | None = None,
    display_filter: str | None = None,
) -> str:
    """Get conversation table showing who is talking to whom.

    Returns top conversations sorted by total bytes transferred.

    Args:
        pcap_file: Path to pcapng/pcap file
        layer: Protocol layer -- 'ip', 'tcp', or 'udp' (default: ip)
        top_n: Number of top conversations to return (default: from config)
        display_filter: Optional display filter
    """
    sanitize_param(layer, "layer")
    if layer not in ("ip", "tcp", "udp", "eth"):
        return json.dumps({"error": f"Invalid layer '{layer}'. Use: ip, tcp, udp, eth"})

    eff_top_n = top_n or config.default_top_n
    stat_filter = f"conv,{layer}"
    if display_filter:
        stat_filter = f"conv,{layer},{sanitize_filter(display_filter)}"

    stdout, stderr, rc = await run_tshark_read(
        config, pcap_file, ["-q", "-z", stat_filter]
    )
    if rc != 0 and not stdout.strip():
        # tshark outputs conv stats to stderr with rc=1 -- check stderr too
        output = stderr if not stdout.strip() else stdout
    else:
        output = stdout

    # tshark conv stats go to stderr
    combined = stdout + "\n" + stderr
    result = parse_conversations(combined, top_n=eff_top_n)
    return json.dumps(result, indent=2)


@mcp.tool()
async def wireshark_endpoints(
    pcap_file: str,
    layer: str = "ip",
    top_n: int | None = None,
    display_filter: str | None = None,
) -> str:
    """Get endpoint table showing unique addresses with traffic volumes.

    Returns top endpoints sorted by total bytes.

    Args:
        pcap_file: Path to pcapng/pcap file
        layer: Protocol layer -- 'ip', 'tcp', or 'udp' (default: ip)
        top_n: Number of top endpoints to return (default: from config)
        display_filter: Optional display filter
    """
    sanitize_param(layer, "layer")
    if layer not in ("ip", "tcp", "udp", "eth"):
        return json.dumps({"error": f"Invalid layer '{layer}'. Use: ip, tcp, udp, eth"})

    eff_top_n = top_n or config.default_top_n
    stat_filter = f"endpoints,{layer}"
    if display_filter:
        stat_filter = f"endpoints,{layer},{sanitize_filter(display_filter)}"

    stdout, stderr, rc = await run_tshark_read(
        config, pcap_file, ["-q", "-z", stat_filter]
    )

    combined = stdout + "\n" + stderr
    result = parse_endpoints(combined, top_n=eff_top_n)
    return json.dumps(result, indent=2)


@mcp.tool()
async def wireshark_dns_analysis(
    pcap_file: str,
    display_filter: str | None = None,
) -> str:
    """Analyze DNS traffic in a capture file.

    Returns query types, response codes, response times, and other DNS statistics.

    Args:
        pcap_file: Path to pcapng/pcap file
        display_filter: Optional display filter
    """
    stat_filter = "dns,tree"
    if display_filter:
        stat_filter = f"dns,tree,{sanitize_filter(display_filter)}"

    stdout, stderr, rc = await run_tshark_read(
        config, pcap_file, ["-q", "-z", stat_filter]
    )

    combined = stdout + "\n" + stderr
    result = parse_dns_tree(combined)
    return json.dumps(result, indent=2)


@mcp.tool()
async def wireshark_io_stats(
    pcap_file: str,
    interval: int = 10,
    display_filter: str | None = None,
) -> str:
    """Get traffic volume over time intervals.

    Shows how traffic volume changes over the duration of the capture.
    Useful for identifying traffic spikes or patterns.

    Args:
        pcap_file: Path to pcapng/pcap file
        interval: Time interval in seconds (default: 10)
        display_filter: Optional display filter
    """
    stat_filter = f"io,stat,{interval}"
    if display_filter:
        stat_filter = f"io,stat,{interval},{sanitize_filter(display_filter)}"

    stdout, stderr, rc = await run_tshark_read(
        config, pcap_file, ["-q", "-z", stat_filter]
    )

    result = parse_io_stats(stdout)
    return json.dumps(result, indent=2)


@mcp.tool()
async def wireshark_http_analysis(
    pcap_file: str,
    display_filter: str | None = None,
) -> str:
    """Analyze HTTP traffic in a capture file.

    Returns HTTP request methods, response codes, and packet counts.

    Args:
        pcap_file: Path to pcapng/pcap file
        display_filter: Optional display filter
    """
    stat_filter = "http,tree"
    if display_filter:
        stat_filter = f"http,tree,{sanitize_filter(display_filter)}"

    stdout, stderr, rc = await run_tshark_read(
        config, pcap_file, ["-q", "-z", stat_filter]
    )

    combined = stdout + "\n" + stderr
    result = parse_http_tree(combined)
    return json.dumps(result, indent=2)


@mcp.tool()
async def wireshark_expert_info(
    pcap_file: str,
    display_filter: str | None = None,
) -> str:
    """Get Wireshark expert analysis warnings, errors, and notes.

    Returns categorized findings (errors, warnings, notes, chats) with
    frequency counts. Useful for identifying network issues.

    Args:
        pcap_file: Path to pcapng/pcap file
        display_filter: Optional display filter
    """
    args = ["-q", "-z", "expert"]
    stdout, stderr, rc = await run_tshark_read(
        config, pcap_file, args, display_filter=display_filter
    )

    combined = stdout + "\n" + stderr
    result = parse_expert_info(combined)

    # Add summary counts
    result["summary"] = {
        severity: len(findings) for severity, findings in result.items()
        if isinstance(findings, list)
    }

    return json.dumps(result, indent=2)


# ============================================================================
# Extraction Tools
# ============================================================================


@mcp.tool()
async def wireshark_extract_fields(
    pcap_file: str,
    fields: list[str],
    display_filter: str | None = None,
    max_rows: int = 100,
) -> str:
    """Extract specific protocol fields from packets.

    Use tshark field names (e.g., 'ip.src', 'tcp.port', 'http.host', 'dns.qry.name').
    Returns structured rows with only the requested fields.

    Args:
        pcap_file: Path to pcapng/pcap file
        fields: List of tshark field names to extract
        display_filter: Optional display filter to select packets
        max_rows: Maximum rows to return (default: 100)
    """
    if not fields:
        return json.dumps({"error": "Must specify at least one field"})

    for f in fields:
        sanitize_param(f, "field")

    args = ["-T", "fields"]
    for f in fields:
        args += ["-e", f]
    args += ["-E", "separator=\t", "-E", "header=n", "-E", "quote=n"]
    args += ["-c", str(max_rows)]

    stdout, stderr, rc = await run_tshark_read(
        config, pcap_file, args, display_filter=display_filter
    )

    if rc != 0 and not stdout.strip():
        return json.dumps({"error": f"Failed: {stderr}"})

    rows = parse_fields_output(stdout, fields)

    return json.dumps({
        "fields": fields,
        "row_count": len(rows),
        "rows": rows,
    }, indent=2)


@mcp.tool()
async def wireshark_packet_list(
    pcap_file: str,
    count: int = 50,
    display_filter: str | None = None,
) -> str:
    """Get summary of first N packets from a capture.

    Returns packet number, timestamp, source, destination, protocol, length, and info.
    Useful for quick inspection of capture contents.

    Args:
        pcap_file: Path to pcapng/pcap file
        count: Number of packets to return (default: 50, max: 200)
        display_filter: Optional display filter
    """
    eff_count = min(count, 200)
    args = ["-c", str(eff_count)]

    stdout, stderr, rc = await run_tshark_read(
        config, pcap_file, args, display_filter=display_filter
    )

    if rc != 0 and not stdout.strip():
        return json.dumps({"error": f"Failed: {stderr}"})

    packets = parse_packet_summary(stdout)

    return json.dumps({
        "count": len(packets),
        "packets": packets,
    }, indent=2)


# ============================================================================
# Utility Tools
# ============================================================================


@mcp.tool()
async def wireshark_resolve_oui(mac_addresses: list[str]) -> str:
    """Resolve MAC addresses to vendor names using OUI database.

    Accepts one or more MAC addresses in any common format
    (AA:BB:CC:DD:EE:FF, AA-BB-CC-DD-EE-FF, AABB.CCDD.EEFF).

    Args:
        mac_addresses: List of MAC addresses to resolve
    """
    results = resolve_oui_batch(mac_addresses)
    return json.dumps({"results": results}, indent=2)


@mcp.tool()
async def wireshark_version() -> str:
    """Get tshark version and build information.

    Returns version string and detected tshark path.
    """
    try:
        tshark_path = config.get_tshark()
    except FileNotFoundError as e:
        return json.dumps({"error": str(e)})

    stdout, stderr, rc = await run_tshark(config, ["--version"])
    version_lines = stdout.strip().split("\n")

    return json.dumps({
        "tshark_path": str(tshark_path),
        "version": version_lines[0] if version_lines else "unknown",
        "full_version": "\n".join(version_lines[:5]),
    }, indent=2)


# ============================================================================
# Workflow Tools
# ============================================================================


@mcp.tool()
async def wireshark_recon(
    pcap_file: str | None = None,
    interface: str | None = None,
    duration: int | None = None,
) -> str:
    """Full network reconnaissance -- protocol breakdown, top talkers, device inventory.

    Runs protocol hierarchy + conversations + endpoints + DNS + MAC/OUI extraction
    and combines into a comprehensive network report.

    Either provide a pcap_file to analyze OR an interface to capture from (not both).

    Args:
        pcap_file: Path to existing capture file to analyze
        interface: Network interface for live capture (from wireshark_list_interfaces)
        duration: Capture duration in seconds if doing live capture (default: 120)
    """
    result = await workflow_recon(config, pcap_file=pcap_file, interface=interface, duration=duration)
    return json.dumps(result, indent=2)


@mcp.tool()
async def wireshark_identify_devices(
    pcap_file: str | None = None,
    interface: str | None = None,
    duration: int | None = None,
) -> str:
    """Discover and classify devices on the network.

    Extracts unique MAC/IP pairs, resolves vendor via OUI, pulls hostnames from
    DNS/mDNS/NBNS, and applies port/protocol heuristics to classify device roles.

    Args:
        pcap_file: Path to existing capture file
        interface: Network interface for live capture
        duration: Capture duration in seconds (default: 120)
    """
    result = await workflow_identify_devices(config, pcap_file=pcap_file, interface=interface, duration=duration)
    return json.dumps(result, indent=2)


@mcp.tool()
async def wireshark_traffic_profile(
    target_ip: str,
    pcap_file: str | None = None,
    interface: str | None = None,
    duration: int | None = None,
) -> str:
    """Profile a specific IP address's network activity.

    Shows protocols used, top destinations, bytes in/out, active ports,
    DNS queries made, and connection patterns for a single device.

    "Tell me everything about what 192.168.1.100 is doing."

    Args:
        target_ip: IP address to profile
        pcap_file: Path to existing capture file
        interface: Network interface for live capture
        duration: Capture duration in seconds (default: 120)
    """
    sanitize_param(target_ip, "target_ip")
    result = await workflow_traffic_profile(
        config, target_ip=target_ip, pcap_file=pcap_file, interface=interface, duration=duration
    )
    return json.dumps(result, indent=2)


@mcp.tool()
async def wireshark_security_audit(
    pcap_file: str | None = None,
    interface: str | None = None,
    duration: int | None = None,
    check_threat_intel: bool = False,
) -> str:
    """Security-focused analysis of network traffic.

    Checks for: unencrypted credentials (HTTP basic auth, FTP, telnet),
    cleartext protocols, DNS anomalies, excessive broadcasts, ARP anomalies.
    Optionally checks observed IPs/domains against URLhaus threat feed.

    Returns findings with severity ratings (critical/high/medium/low/info).

    Args:
        pcap_file: Path to existing capture file
        interface: Network interface for live capture
        duration: Capture duration in seconds (default: 120)
        check_threat_intel: Whether to check URLhaus for observed IPs/domains
    """
    result = await workflow_security_audit(
        config, pcap_file=pcap_file, interface=interface, duration=duration,
        check_threat_intel=check_threat_intel,
    )
    return json.dumps(result, indent=2)


@mcp.tool()
async def wireshark_compare_captures(
    pcap_file_a: str,
    pcap_file_b: str,
) -> str:
    """Compare two capture files to identify changes.

    Shows: new/disappeared devices, protocol distribution changes,
    traffic volume deltas, and new/lost conversations.

    "What changed on the network between capture A and capture B?"

    Args:
        pcap_file_a: Path to first (baseline) capture file
        pcap_file_b: Path to second (comparison) capture file
    """
    result = await workflow_compare_captures(config, pcap_file_a, pcap_file_b)
    return json.dumps(result, indent=2)


# ============================================================================
# Entry point
# ============================================================================

if __name__ == "__main__":
    mcp.run()
