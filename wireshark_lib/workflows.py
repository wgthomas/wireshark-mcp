"""Pre-built analysis workflows that combine multiple tshark operations.

Each workflow returns a structured report suitable for LLM consumption.
Each can take an existing pcapng OR do a live capture.
"""

import ipaddress
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

from .config import WiresharkConfig
from .executor import run_tshark_capture, run_tshark_read, sanitize_filter
from .oui_resolver import resolve_oui
from .parsers import (
    parse_conversations,
    parse_dns_tree,
    parse_endpoints,
    parse_expert_info,
    parse_fields_output,
    parse_http_tree,
    parse_io_stats,
    parse_protocol_hierarchy,
)

# Port-based device role heuristics
_PORT_HEURISTICS: dict[int, str] = {
    22: "SSH server",
    53: "DNS server",
    67: "DHCP server",
    68: "DHCP client",
    80: "Web server",
    443: "HTTPS server",
    445: "File server (SMB)",
    548: "File server (AFP)",
    554: "Streaming server (RTSP)",
    631: "Print server (IPP)",
    1400: "Sonos speaker",
    1883: "MQTT broker",
    3000: "Web app server",
    3306: "MySQL server",
    3389: "Remote desktop (RDP)",
    5000: "UPnP/API server",
    5353: "mDNS responder",
    5432: "PostgreSQL server",
    5900: "VNC server",
    7000: "AirPlay receiver",
    8001: "Smart TV",
    8008: "Chromecast",
    8009: "Chromecast",
    8080: "Web proxy/server",
    8123: "Home automation",
    8200: "Vault server",
    8443: "HTTPS alt",
    8765: "MCP server",
    8880: "TTS server",
    9000: "Media server",
    9090: "Prometheus",
    9100: "Printer (RAW)",
    21114: "RustDesk",
    21115: "RustDesk",
    21116: "RustDesk",
    32400: "Plex server",
    51413: "BitTorrent",
}


async def _ensure_pcap(
    config: WiresharkConfig,
    pcap_file: str | None,
    interface: str | None,
    duration: int | None,
) -> str:
    """Either return existing pcap path or capture a new one."""
    if pcap_file:
        return pcap_file

    if not interface:
        raise ValueError("Must provide either pcap_file or interface")

    cap_dir = config.ensure_capture_dir()
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    output = cap_dir / f"workflow_{ts}.pcapng"

    eff_duration = duration or config.default_duration
    await run_tshark_capture(
        config,
        interface=interface,
        output_file=output,
        duration=eff_duration,
        max_packets=config.max_packets,
    )

    if not output.exists() or output.stat().st_size == 0:
        raise RuntimeError("Capture produced no data")

    return str(output)


def _is_private_ip(ip: str) -> bool:
    """Check if an IP address is in a private range."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _is_multicast(ip: str) -> bool:
    """Check if an IP is a multicast address."""
    try:
        return ipaddress.ip_address(ip).is_multicast
    except ValueError:
        return False


def _guess_subnet(ips: list[str]) -> str | None:
    """Guess the most likely subnet from a list of IPs."""
    private_ips = [ip for ip in ips if _is_private_ip(ip) and not _is_multicast(ip)]
    if not private_ips:
        return None

    # Count /24 prefixes
    prefixes = Counter()
    for ip in private_ips:
        parts = ip.split(".")
        if len(parts) == 4:
            prefixes[f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"] += 1

    if prefixes:
        return prefixes.most_common(1)[0][0]
    return None


async def workflow_recon(
    config: WiresharkConfig,
    pcap_file: str | None = None,
    interface: str | None = None,
    duration: int | None = None,
) -> dict:
    """Full network reconnaissance workflow."""
    pcap = await _ensure_pcap(config, pcap_file, interface, duration)

    # Run all analyses
    # Protocol hierarchy
    stdout, stderr, _ = await run_tshark_read(config, pcap, ["-q", "-z", "io,phs"])
    proto_hierarchy = parse_protocol_hierarchy(stdout)

    # Conversations
    stdout, stderr, _ = await run_tshark_read(config, pcap, ["-q", "-z", "conv,ip"])
    convs = parse_conversations(stdout + "\n" + stderr, top_n=config.default_top_n)

    # Endpoints
    stdout, stderr, _ = await run_tshark_read(config, pcap, ["-q", "-z", "endpoints,ip"])
    eps = parse_endpoints(stdout + "\n" + stderr, top_n=config.default_top_n)

    # DNS
    stdout, stderr, _ = await run_tshark_read(config, pcap, ["-q", "-z", "dns,tree"])
    dns = parse_dns_tree(stdout + "\n" + stderr)

    # Extract MAC/IP pairs for device inventory
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "eth.src", "-e", "ip.src", "-E", "separator=\t",
         "-Y", "ip", "-c", "10000"],
    )

    mac_ip_pairs: dict[str, set[str]] = {}
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] and parts[1]:
            mac = parts[0].strip()
            ip = parts[1].strip()
            if mac and ip:
                mac_ip_pairs.setdefault(mac, set()).add(ip)

    # Build device inventory
    devices = []
    for mac, ips in mac_ip_pairs.items():
        vendor = resolve_oui(mac)
        for ip in ips:
            if _is_multicast(ip):
                continue
            devices.append({
                "mac": mac,
                "ip": ip,
                "vendor": vendor,
                "is_local": _is_private_ip(ip),
            })

    # Separate local vs remote
    local_devices = [d for d in devices if d["is_local"]]
    remote_count = len([d for d in devices if not d["is_local"]])

    # Guess subnet and gateway
    all_ips = [d["ip"] for d in devices]
    subnet = _guess_subnet(all_ips)

    # Gateway is likely the .1 address with the most traffic
    gateway_guess = None
    if subnet:
        prefix = subnet.rsplit(".", 1)[0]
        gateway_candidates = [f"{prefix}.1", f"{prefix}.254"]
        for gw in gateway_candidates:
            if any(d["ip"] == gw for d in devices):
                gateway_guess = gw
                break

    # Flatten protocol hierarchy for summary
    def _flat_protos(protos, depth=0):
        result = []
        for p in protos:
            if p["name"] not in ("frame", "eth") and p["percent_frames"] >= 1.0:
                result.append({
                    "protocol": p["name"],
                    "percent": p["percent_frames"],
                    "frames": p["frames"],
                })
            if p.get("children"):
                result.extend(_flat_protos(p["children"], depth + 1))
        return result

    proto_summary = _flat_protos(proto_hierarchy.get("protocols", []))
    proto_summary.sort(key=lambda x: x["percent"], reverse=True)

    return {
        "report": "network_recon",
        "pcap_file": pcap,
        "summary": {
            "total_frames": proto_hierarchy.get("total_frames", 0),
            "total_bytes": proto_hierarchy.get("total_bytes", 0),
            "local_devices": len(local_devices),
            "remote_endpoints": remote_count,
            "subnet": subnet,
            "gateway_guess": gateway_guess,
        },
        "protocol_breakdown": proto_summary[:15],
        "top_talkers": convs.get("conversations", [])[:10],
        "device_inventory": local_devices[:30],
        "dns_stats": {
            "total_queries": dns.get("queries", 0),
            "query_types": dns.get("query_types", {}),
            "response_codes": dns.get("rcodes", {}),
        },
    }


async def workflow_identify_devices(
    config: WiresharkConfig,
    pcap_file: str | None = None,
    interface: str | None = None,
    duration: int | None = None,
) -> dict:
    """Device discovery and classification workflow."""
    pcap = await _ensure_pcap(config, pcap_file, interface, duration)

    # Extract MAC/IP pairs
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "eth.src", "-e", "ip.src",
         "-E", "separator=\t", "-Y", "ip", "-c", "50000"],
    )

    mac_to_ips: dict[str, set[str]] = {}
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] and parts[1]:
            mac = parts[0].strip()
            ip = parts[1].strip()
            if mac and ip and not _is_multicast(ip):
                mac_to_ips.setdefault(mac, set()).add(ip)

    # Also get destination MACs
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "eth.dst", "-e", "ip.dst",
         "-E", "separator=\t", "-Y", "ip", "-c", "50000"],
    )
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] and parts[1]:
            mac = parts[0].strip()
            ip = parts[1].strip()
            if mac and ip and not _is_multicast(ip) and _is_private_ip(ip):
                mac_to_ips.setdefault(mac, set()).add(ip)

    # Extract hostnames from DNS responses
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "dns.qry.name", "-e", "dns.a",
         "-E", "separator=\t", "-Y", "dns.a"],
    )

    ip_to_names: dict[str, set[str]] = {}
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2:
            name = parts[0].strip()
            ips_str = parts[1].strip()
            for ip in ips_str.split(","):
                ip = ip.strip()
                if ip:
                    ip_to_names.setdefault(ip, set()).add(name)

    # Extract mDNS hostnames
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "dns.qry.name", "-e", "ip.src",
         "-E", "separator=\t", "-Y", "mdns", "-c", "5000"],
    )
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] and parts[1]:
            name = parts[0].strip()
            ip = parts[1].strip()
            if name and ip:
                ip_to_names.setdefault(ip, set()).add(name)

    # Extract NBNS names
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "nbns.name", "-e", "ip.src",
         "-E", "separator=\t", "-Y", "nbns", "-c", "2000"],
    )
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] and parts[1]:
            name = parts[0].strip()
            ip = parts[1].strip()
            if name and ip:
                ip_to_names.setdefault(ip, set()).add(name)

    # Extract TCP/UDP destination ports per IP to infer roles
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "ip.dst", "-e", "tcp.dstport",
         "-E", "separator=\t", "-Y", "tcp.flags.syn==1 && tcp.flags.ack==0",
         "-c", "10000"],
    )

    ip_dst_ports: dict[str, set[int]] = {}
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] and parts[1]:
            ip = parts[0].strip()
            try:
                port = int(parts[1].strip())
                ip_dst_ports.setdefault(ip, set()).add(port)
            except (ValueError, IndexError):
                continue

    # Also get UDP destination ports
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "ip.dst", "-e", "udp.dstport",
         "-E", "separator=\t", "-Y", "udp", "-c", "10000"],
    )
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] and parts[1]:
            ip = parts[0].strip()
            try:
                port = int(parts[1].strip())
                ip_dst_ports.setdefault(ip, set()).add(port)
            except (ValueError, IndexError):
                continue

    # Build device list
    devices = []
    seen_ips: set[str] = set()

    for mac, ips in mac_to_ips.items():
        vendor = resolve_oui(mac)

        for ip in sorted(ips):
            if ip in seen_ips or _is_multicast(ip):
                continue
            seen_ips.add(ip)

            hostnames = list(ip_to_names.get(ip, set()))[:5]
            ports = sorted(ip_dst_ports.get(ip, set()))

            # Classify device role
            roles = []
            confidence = "low"
            for port in ports:
                if port in _PORT_HEURISTICS:
                    roles.append(_PORT_HEURISTICS[port])
                    confidence = "medium"

            # Vendor-based hints
            if vendor != "Unknown":
                confidence = "medium" if confidence == "low" else "high"
                vendor_lower = vendor.lower()
                if "sonos" in vendor_lower:
                    roles.append("Smart speaker")
                elif "roku" in vendor_lower:
                    roles.append("Streaming device")
                elif "espressif" in vendor_lower:
                    roles.append("IoT device")
                elif "raspberry" in vendor_lower:
                    roles.append("Single-board computer")
                elif "philips" in vendor_lower:
                    roles.append("Smart lighting")

            # Deduplicate roles
            roles = list(dict.fromkeys(roles))

            devices.append({
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "hostnames": hostnames,
                "services_detected": ports[:20],
                "roles": roles[:5],
                "confidence": confidence,
                "is_local": _is_private_ip(ip),
            })

    # Sort: local first, then by IP
    devices.sort(key=lambda d: (not d["is_local"], d["ip"]))

    return {
        "report": "device_identification",
        "pcap_file": pcap,
        "device_count": len(devices),
        "local_devices": len([d for d in devices if d["is_local"]]),
        "devices": devices[:50],
    }


async def workflow_traffic_profile(
    config: WiresharkConfig,
    target_ip: str,
    pcap_file: str | None = None,
    interface: str | None = None,
    duration: int | None = None,
) -> dict:
    """Profile a specific IP's network activity."""
    pcap = await _ensure_pcap(config, pcap_file, interface, duration)
    ip_filter = f"ip.addr == {target_ip}"

    # Conversations for this IP
    stdout, stderr, _ = await run_tshark_read(
        config, pcap, ["-q", "-z", f"conv,ip,{ip_filter}"]
    )
    convs = parse_conversations(stdout + "\n" + stderr, top_n=20)

    # Protocol hierarchy for this IP
    stdout, _, _ = await run_tshark_read(
        config, pcap, ["-q", "-z", f"io,phs,{ip_filter}"]
    )
    proto = parse_protocol_hierarchy(stdout)

    # IO stats for this IP
    stdout, _, _ = await run_tshark_read(
        config, pcap, ["-q", "-z", f"io,stat,10,{ip_filter}"]
    )
    io = parse_io_stats(stdout)

    # DNS queries from this IP
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "dns.qry.name", "-E", "separator=\t",
         "-Y", f"dns.qry.name && ip.src == {target_ip}", "-c", "500"],
    )
    dns_queries = []
    seen_queries: set[str] = set()
    for line in stdout.strip().split("\n"):
        name = line.strip()
        if name and name not in seen_queries:
            seen_queries.add(name)
            dns_queries.append(name)

    # TCP destination ports (services this IP connects to)
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "tcp.dstport", "-E", "separator=\t",
         "-Y", f"tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src == {target_ip}",
         "-c", "5000"],
    )
    outbound_ports = Counter()
    for line in stdout.strip().split("\n"):
        port_str = line.strip()
        if port_str:
            try:
                outbound_ports[int(port_str)] += 1
            except ValueError:
                continue

    # TCP source ports (services this IP offers)
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "tcp.srcport", "-E", "separator=\t",
         "-Y", f"tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src == {target_ip}",
         "-c", "5000"],
    )
    inbound_ports = Counter()
    for line in stdout.strip().split("\n"):
        port_str = line.strip()
        if port_str:
            try:
                inbound_ports[int(port_str)] += 1
            except ValueError:
                continue

    # MAC and vendor for this IP
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "eth.src", "-E", "separator=\t",
         "-Y", f"ip.src == {target_ip}", "-c", "1"],
    )
    mac = stdout.strip().split("\n")[0].strip() if stdout.strip() else "unknown"
    vendor = resolve_oui(mac) if mac != "unknown" else "Unknown"

    # Calculate total bytes
    total_sent = sum(c["bytes_a_to_b"] for c in convs.get("conversations", []) if c["addr_a"] == target_ip)
    total_sent += sum(c["bytes_b_to_a"] for c in convs.get("conversations", []) if c["addr_b"] == target_ip)
    total_recv = sum(c["bytes_b_to_a"] for c in convs.get("conversations", []) if c["addr_a"] == target_ip)
    total_recv += sum(c["bytes_a_to_b"] for c in convs.get("conversations", []) if c["addr_b"] == target_ip)

    # Flatten protocols
    def _flat(protos):
        out = []
        for p in protos:
            if p["name"] not in ("frame", "eth") and p["percent_frames"] >= 1.0:
                out.append({"protocol": p["name"], "percent": p["percent_frames"]})
            if p.get("children"):
                out.extend(_flat(p["children"]))
        return out

    proto_flat = _flat(proto.get("protocols", []))
    proto_flat.sort(key=lambda x: x["percent"], reverse=True)

    return {
        "report": "traffic_profile",
        "pcap_file": pcap,
        "target": {
            "ip": target_ip,
            "mac": mac,
            "vendor": vendor,
        },
        "traffic": {
            "total_frames": proto.get("total_frames", 0),
            "total_bytes_sent": total_sent,
            "total_bytes_received": total_recv,
        },
        "protocols": proto_flat[:10],
        "top_conversations": [
            {
                "peer": c["addr_b"] if c["addr_a"] == target_ip else c["addr_a"],
                "total_bytes": c["total_bytes"],
                "total_frames": c["total_frames"],
            }
            for c in convs.get("conversations", [])[:15]
        ],
        "outbound_ports": [
            {"port": p, "count": c, "service": _PORT_HEURISTICS.get(p, "")}
            for p, c in outbound_ports.most_common(20)
        ],
        "inbound_ports": [
            {"port": p, "count": c, "service": _PORT_HEURISTICS.get(p, "")}
            for p, c in inbound_ports.most_common(20)
        ],
        "dns_queries": dns_queries[:30],
        "activity_over_time": io.get("data_points", []),
    }


async def workflow_security_audit(
    config: WiresharkConfig,
    pcap_file: str | None = None,
    interface: str | None = None,
    duration: int | None = None,
    check_threat_intel: bool = False,
) -> dict:
    """Security-focused analysis workflow."""
    pcap = await _ensure_pcap(config, pcap_file, interface, duration)

    findings: list[dict] = []

    # 1. Check for cleartext credentials -- HTTP Basic Auth
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "ip.src", "-e", "ip.dst",
         "-e", "http.authbasic", "-e", "http.host",
         "-E", "separator=\t",
         "-Y", "http.authbasic"],
    )
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 3 and parts[2]:
            findings.append({
                "severity": "critical",
                "category": "credentials",
                "finding": "HTTP Basic Auth credentials in cleartext",
                "source": parts[0] if parts else "",
                "destination": parts[1] if len(parts) > 1 else "",
                "detail": f"Host: {parts[3] if len(parts) > 3 else 'unknown'}, Credentials: {parts[2]}",
            })

    # 2. Check for FTP credentials
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "ip.src", "-e", "ip.dst",
         "-e", "ftp.request.arg",
         "-E", "separator=\t",
         "-Y", "ftp.request.command == USER || ftp.request.command == PASS"],
    )
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 3 and parts[2]:
            findings.append({
                "severity": "critical",
                "category": "credentials",
                "finding": "FTP credentials in cleartext",
                "source": parts[0],
                "destination": parts[1] if len(parts) > 1 else "",
                "detail": f"Credential: {parts[2]}",
            })

    # 3. Check for Telnet traffic
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "ip.src", "-e", "ip.dst",
         "-E", "separator=\t",
         "-Y", "telnet", "-c", "10"],
    )
    telnet_pairs: set[tuple[str, str]] = set()
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2:
            telnet_pairs.add((parts[0], parts[1]))
    for src, dst in telnet_pairs:
        findings.append({
            "severity": "high",
            "category": "cleartext_protocol",
            "finding": "Telnet session detected (all traffic including passwords sent in cleartext)",
            "source": src,
            "destination": dst,
        })

    # 4. Check for unencrypted HTTP (non-HTTPS)
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "ip.dst", "-e", "http.host",
         "-E", "separator=\t",
         "-Y", "http.request && !ssl", "-c", "500"],
    )
    http_hosts: set[str] = set()
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2 and parts[1]:
            http_hosts.add(parts[1].strip())
    if http_hosts:
        findings.append({
            "severity": "medium",
            "category": "cleartext_protocol",
            "finding": f"Unencrypted HTTP traffic to {len(http_hosts)} host(s)",
            "detail": ", ".join(sorted(http_hosts)[:20]),
        })

    # 5. Check for DNS anomalies -- unusually large responses (possible tunneling)
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "ip.src", "-e", "dns.qry.name", "-e", "frame.len",
         "-E", "separator=\t",
         "-Y", "dns && frame.len > 512", "-c", "100"],
    )
    large_dns: list[dict] = []
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 3:
            try:
                size = int(parts[2])
                large_dns.append({"source": parts[0], "query": parts[1], "size": size})
            except ValueError:
                continue
    if large_dns:
        findings.append({
            "severity": "medium",
            "category": "dns_anomaly",
            "finding": f"{len(large_dns)} DNS packets larger than 512 bytes (possible DNS tunneling)",
            "detail": str(large_dns[:5]),
        })

    # 6. Check for excessive ARP requests (possible ARP scan)
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "arp.src.hw_mac", "-e", "arp.src.proto_ipv4",
         "-E", "separator=\t",
         "-Y", "arp.opcode == 1", "-c", "10000"],
    )
    arp_sources = Counter()
    for line in stdout.strip().split("\n"):
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 2:
            arp_sources[f"{parts[0]}|{parts[1]}"] += 1

    for src, count in arp_sources.most_common(5):
        if count > 50:
            mac_ip = src.split("|")
            findings.append({
                "severity": "medium",
                "category": "arp_anomaly",
                "finding": f"Excessive ARP requests ({count} from single source -- possible network scan)",
                "source": mac_ip[1] if len(mac_ip) > 1 else "",
                "source_mac": mac_ip[0],
            })

    # 7. Check for excessive broadcasts
    stdout, _, _ = await run_tshark_read(
        config, pcap,
        ["-T", "fields", "-e", "ip.src",
         "-E", "separator=\t",
         "-Y", "ip.dst == 255.255.255.255 || eth.dst == ff:ff:ff:ff:ff:ff",
         "-c", "10000"],
    )
    broadcast_sources = Counter()
    for line in stdout.strip().split("\n"):
        if line.strip():
            broadcast_sources[line.strip()] += 1
    total_broadcasts = sum(broadcast_sources.values())
    if total_broadcasts > 200:
        top_broadcaster = broadcast_sources.most_common(1)
        findings.append({
            "severity": "low",
            "category": "broadcast_storm",
            "finding": f"High broadcast traffic ({total_broadcasts} packets)",
            "detail": f"Top source: {top_broadcaster[0][0]} ({top_broadcaster[0][1]} packets)" if top_broadcaster else "",
        })

    # 8. Expert info warnings/errors
    stdout, stderr, _ = await run_tshark_read(config, pcap, ["-q", "-z", "expert"])
    expert = parse_expert_info(stdout + "\n" + stderr)
    if expert.get("errors"):
        findings.append({
            "severity": "info",
            "category": "expert_errors",
            "finding": f"Wireshark detected {len(expert['errors'])} error types",
            "detail": [
                {"protocol": e["protocol"], "summary": e["summary"], "count": e["count"]}
                for e in expert["errors"][:10]
            ],
        })

    # 9. Threat intel (optional)
    threat_matches = []
    if check_threat_intel:
        # Collect all observed IPs and DNS names
        stdout, _, _ = await run_tshark_read(
            config, pcap,
            ["-T", "fields", "-e", "ip.dst",
             "-E", "separator=\t", "-c", "50000"],
        )
        observed_ips = list(set(
            line.strip() for line in stdout.strip().split("\n")
            if line.strip() and not _is_private_ip(line.strip())
        ))

        stdout, _, _ = await run_tshark_read(
            config, pcap,
            ["-T", "fields", "-e", "dns.qry.name",
             "-E", "separator=\t", "-Y", "dns.qry.name", "-c", "5000"],
        )
        observed_domains = list(set(
            line.strip() for line in stdout.strip().split("\n")
            if line.strip()
        ))

        try:
            from .threat_intel import check_indicators
            threat_matches = check_indicators(observed_ips, observed_domains)
        except Exception:
            threat_matches = [{"error": "Threat intel lookup failed (network unavailable or module error)"}]

        for match in threat_matches:
            if "error" not in match:
                findings.append({
                    "severity": match.get("severity", "high"),
                    "category": "threat_intel",
                    "finding": match.get("description", "Threat indicator match"),
                    "detail": match,
                })

    # Sort findings by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: severity_order.get(f.get("severity", "info"), 5))

    # Summary
    severity_counts = Counter(f.get("severity", "info") for f in findings)

    return {
        "report": "security_audit",
        "pcap_file": pcap,
        "summary": {
            "total_findings": len(findings),
            "critical": severity_counts.get("critical", 0),
            "high": severity_counts.get("high", 0),
            "medium": severity_counts.get("medium", 0),
            "low": severity_counts.get("low", 0),
            "info": severity_counts.get("info", 0),
            "threat_intel_checked": check_threat_intel,
            "threat_matches": len(threat_matches),
        },
        "findings": findings,
    }


async def workflow_compare_captures(
    config: WiresharkConfig,
    pcap_file_a: str,
    pcap_file_b: str,
) -> dict:
    """Compare two captures to identify changes."""

    async def _get_capture_data(pcap: str) -> dict:
        # Endpoints
        stdout, stderr, _ = await run_tshark_read(config, pcap, ["-q", "-z", "endpoints,ip"])
        eps = parse_endpoints(stdout + "\n" + stderr, top_n=100)

        # Protocol hierarchy
        stdout, _, _ = await run_tshark_read(config, pcap, ["-q", "-z", "io,phs"])
        proto = parse_protocol_hierarchy(stdout)

        # MAC/IP/Vendor
        stdout, _, _ = await run_tshark_read(
            config, pcap,
            ["-T", "fields", "-e", "eth.src", "-e", "ip.src",
             "-E", "separator=\t", "-Y", "ip", "-c", "50000"],
        )
        devices: dict[str, dict] = {}
        for line in stdout.strip().split("\n"):
            if not line.strip():
                continue
            parts = line.split("\t")
            if len(parts) >= 2 and parts[0] and parts[1]:
                mac = parts[0].strip()
                ip = parts[1].strip()
                if ip and not _is_multicast(ip) and _is_private_ip(ip):
                    devices[ip] = {"mac": mac, "vendor": resolve_oui(mac)}

        return {
            "endpoints": {e["address"]: e for e in eps.get("endpoints", [])},
            "protocols": proto,
            "devices": devices,
            "total_frames": proto.get("total_frames", 0),
            "total_bytes": proto.get("total_bytes", 0),
        }

    data_a = await _get_capture_data(pcap_file_a)
    data_b = await _get_capture_data(pcap_file_b)

    # Device comparison
    ips_a = set(data_a["devices"].keys())
    ips_b = set(data_b["devices"].keys())

    new_devices = [
        {"ip": ip, **data_b["devices"][ip]}
        for ip in sorted(ips_b - ips_a)
    ]
    disappeared_devices = [
        {"ip": ip, **data_a["devices"][ip]}
        for ip in sorted(ips_a - ips_b)
    ]

    # Traffic volume comparison
    def _get_proto_percents(data: dict) -> dict[str, float]:
        result = {}
        def _walk(protos):
            for p in protos:
                if p["name"] not in ("frame", "eth"):
                    result[p["name"]] = p["percent_frames"]
                if p.get("children"):
                    _walk(p["children"])
        _walk(data["protocols"].get("protocols", []))
        return result

    protos_a = _get_proto_percents(data_a)
    protos_b = _get_proto_percents(data_b)
    all_protos = set(protos_a.keys()) | set(protos_b.keys())

    protocol_changes = []
    for proto in sorted(all_protos):
        pct_a = protos_a.get(proto, 0)
        pct_b = protos_b.get(proto, 0)
        delta = pct_b - pct_a
        if abs(delta) >= 1.0:  # Only report significant changes
            protocol_changes.append({
                "protocol": proto,
                "percent_a": round(pct_a, 2),
                "percent_b": round(pct_b, 2),
                "delta": round(delta, 2),
            })
    protocol_changes.sort(key=lambda x: abs(x["delta"]), reverse=True)

    # Traffic volume deltas for common endpoints
    common_ips = ips_a & ips_b
    volume_changes = []
    for ip in sorted(common_ips):
        ep_a = data_a["endpoints"].get(ip, {})
        ep_b = data_b["endpoints"].get(ip, {})
        bytes_a = ep_a.get("bytes", 0)
        bytes_b = ep_b.get("bytes", 0)
        if bytes_a > 0 or bytes_b > 0:
            change_pct = ((bytes_b - bytes_a) / max(bytes_a, 1)) * 100
            if abs(change_pct) >= 25:  # Only significant changes
                volume_changes.append({
                    "ip": ip,
                    "bytes_a": bytes_a,
                    "bytes_b": bytes_b,
                    "change_percent": round(change_pct, 1),
                })
    volume_changes.sort(key=lambda x: abs(x["change_percent"]), reverse=True)

    return {
        "report": "capture_comparison",
        "capture_a": pcap_file_a,
        "capture_b": pcap_file_b,
        "summary": {
            "frames_a": data_a["total_frames"],
            "frames_b": data_b["total_frames"],
            "bytes_a": data_a["total_bytes"],
            "bytes_b": data_b["total_bytes"],
            "devices_a": len(ips_a),
            "devices_b": len(ips_b),
            "new_devices": len(new_devices),
            "disappeared_devices": len(disappeared_devices),
        },
        "new_devices": new_devices[:20],
        "disappeared_devices": disappeared_devices[:20],
        "protocol_changes": protocol_changes[:15],
        "volume_changes": volume_changes[:15],
    }
