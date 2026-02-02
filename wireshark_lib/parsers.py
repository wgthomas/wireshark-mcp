"""Parsers for tshark text output -> structured dicts/lists.

Each parser takes raw tshark stdout and returns structured data
suitable for LLM consumption (JSON-serializable dicts/lists).
"""

import re


def _parse_byte_value(value: str) -> int:
    """Parse byte values like '123 kB', '1 MB', '456 bytes' to integer bytes."""
    value = value.strip()
    if not value or value == "0":
        return 0

    match = re.match(r"([\d.]+)\s*(bytes?|kB|MB|GB|TB)?", value, re.IGNORECASE)
    if not match:
        return 0

    num = float(match.group(1))
    unit = (match.group(2) or "bytes").lower()

    multipliers = {
        "bytes": 1, "byte": 1,
        "kb": 1024,
        "mb": 1024 ** 2,
        "gb": 1024 ** 3,
        "tb": 1024 ** 4,
    }
    return int(num * multipliers.get(unit, 1))


def parse_protocol_hierarchy(output: str) -> dict:
    """Parse 'tshark -z io,phs' output into a nested protocol tree.

    Returns dict with 'total_frames', 'total_bytes', and 'protocols' list.
    Each protocol has: name, frames, bytes, percent_frames, children[].
    """
    lines = output.strip().split("\n")
    total_frames = 0
    total_bytes = 0
    protocols = []

    # Stack for building nested tree: (indent_level, protocol_dict)
    stack: list[tuple[int, dict]] = []

    for line in lines:
        # Match protocol lines like:
        # frame                frames:6140 bytes:1360256
        #   eth                frames:6140 bytes:1360256
        match = re.match(
            r"^(\s*)(\S+)\s+frames:(\d+)\s+bytes:(\d+)",
            line,
        )
        if not match:
            continue

        indent = len(match.group(1))
        name = match.group(2)
        frames = int(match.group(3))
        byte_count = int(match.group(4))

        # First entry (frame) sets totals
        if name == "frame":
            total_frames = frames
            total_bytes = byte_count

        proto = {
            "name": name,
            "frames": frames,
            "bytes": byte_count,
            "percent_frames": round(frames / total_frames * 100, 2) if total_frames else 0,
            "children": [],
        }

        # Pop stack entries at same or deeper indent
        while stack and stack[-1][0] >= indent:
            stack.pop()

        if stack:
            stack[-1][1]["children"].append(proto)
        else:
            protocols.append(proto)

        stack.append((indent, proto))

    return {
        "total_frames": total_frames,
        "total_bytes": total_bytes,
        "protocols": protocols,
    }


def parse_conversations(output: str, top_n: int = 20) -> dict:
    """Parse 'tshark -z conv,ip' output into sorted conversation list.

    Returns dict with 'type' (ip/tcp/udp), 'count', and 'conversations' list.
    Each conversation has: addr_a, addr_b, frames_a_to_b, bytes_a_to_b,
    frames_b_to_a, bytes_b_to_a, total_frames, total_bytes, duration.
    """
    lines = output.strip().split("\n")
    conversations = []
    conv_type = "ip"

    for line in lines:
        # Detect type from header
        if "IPv4 Conversations" in line:
            conv_type = "ipv4"
        elif "TCP Conversations" in line:
            conv_type = "tcp"
        elif "UDP Conversations" in line:
            conv_type = "udp"

        # Parse conversation lines like:
        # 192.168.1.62  <-> 31.13.66.10   566 33 kB   722 123 kB   1288 157 kB  0.643  118.677
        match = re.match(
            r"\s*(\S+)\s+<->\s+(\S+)\s+"
            r"(\d+)\s+([\d.]+\s*\S*)\s+"
            r"(\d+)\s+([\d.]+\s*\S*)\s+"
            r"(\d+)\s+([\d.]+\s*\S*)\s+"
            r"([\d.]+)\s+"
            r"([\d.]+)",
            line,
        )
        if not match:
            continue

        conversations.append({
            "addr_a": match.group(1),
            "addr_b": match.group(2),
            "frames_a_to_b": int(match.group(3)),
            "bytes_a_to_b": _parse_byte_value(match.group(4)),
            "frames_b_to_a": int(match.group(5)),
            "bytes_b_to_a": _parse_byte_value(match.group(6)),
            "total_frames": int(match.group(7)),
            "total_bytes": _parse_byte_value(match.group(8)),
            "duration": float(match.group(10)),
        })

    # Sort by total bytes descending
    conversations.sort(key=lambda c: c["total_bytes"], reverse=True)

    return {
        "type": conv_type,
        "count": len(conversations),
        "conversations": conversations[:top_n],
    }


def parse_endpoints(output: str, top_n: int = 20) -> dict:
    """Parse 'tshark -z endpoints,ip' output into sorted endpoint list.

    Returns dict with 'count' and 'endpoints' list.
    Each endpoint has: address, packets, bytes, tx_packets, tx_bytes, rx_packets, rx_bytes.
    """
    lines = output.strip().split("\n")
    endpoints = []

    for line in lines:
        # Parse lines like:
        # 192.168.1.62   4173   997 kB   2236   677 kB   1937   320 kB
        match = re.match(
            r"\s*(\S+)\s+"
            r"(\d+)\s+([\d.]+\s*\S*)\s+"
            r"(\d+)\s+([\d.]+\s*\S*)\s+"
            r"(\d+)\s+([\d.]+\s*\S*)",
            line,
        )
        if not match:
            continue

        addr = match.group(1)
        # Skip header-like lines
        if addr in ("Filter:", "|") or "Packets" in addr:
            continue

        endpoints.append({
            "address": addr,
            "packets": int(match.group(2)),
            "bytes": _parse_byte_value(match.group(3)),
            "tx_packets": int(match.group(4)),
            "tx_bytes": _parse_byte_value(match.group(5)),
            "rx_packets": int(match.group(6)),
            "rx_bytes": _parse_byte_value(match.group(7)),
        })

    # Sort by total bytes descending
    endpoints.sort(key=lambda e: e["bytes"], reverse=True)

    return {
        "count": len(endpoints),
        "endpoints": endpoints[:top_n],
    }


def parse_dns_tree(output: str) -> dict:
    """Parse 'tshark -z dns,tree' output into structured DNS stats.

    Returns dict with query_types, answer_types, rcodes, opcodes,
    response_time stats, and payload_size stats.
    """
    lines = output.strip().split("\n")
    result: dict = {
        "total_packets": 0,
        "queries": 0,
        "responses": 0,
        "query_types": {},
        "answer_types": {},
        "rcodes": {},
        "response_time_ms": {},
    }

    current_section = None
    in_subsection = False

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("-") or stripped.startswith("="):
            continue

        # Detect sections
        if stripped.startswith("Total Packets"):
            match = re.search(r"(\d+)", stripped)
            if match:
                result["total_packets"] = int(match.group(1))
            continue

        if stripped.startswith("Query Type"):
            current_section = "query_types"
            in_subsection = False
            continue
        elif stripped.startswith("Answer Type"):
            current_section = "answer_types"
            in_subsection = False
            continue
        elif stripped.startswith("rcode"):
            current_section = "rcodes"
            in_subsection = False
            continue
        elif stripped.startswith("opcodes"):
            current_section = "opcodes"
            in_subsection = False
            continue
        elif stripped.startswith("Query Name"):
            current_section = None
            continue
        elif stripped.startswith("Payload size"):
            match = re.search(r"(\d+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)", stripped)
            if match:
                result["payload_size"] = {
                    "count": int(match.group(1)),
                    "avg": float(match.group(2)),
                    "min": float(match.group(3)),
                    "max": float(match.group(4)),
                }
            current_section = None
            continue
        elif "request-response time" in stripped:
            match = re.search(r"(\d+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)", stripped)
            if match:
                result["response_time_ms"] = {
                    "count": int(match.group(1)),
                    "avg": float(match.group(2)),
                    "min": float(match.group(3)),
                    "max": float(match.group(4)),
                }
            continue

        # Check for Response/Query counts
        if stripped.startswith("Response") and "Packets" not in stripped and "Stats" not in stripped:
            match = re.search(r"(\d+)", stripped)
            if match:
                result["responses"] = int(match.group(1))
            continue
        if stripped.startswith("Query") and "Type" not in stripped and "Name" not in stripped and "Stats" not in stripped:
            match = re.search(r"(\d+)", stripped)
            if match and not stripped.startswith("Query Len"):
                result["queries"] = int(match.group(1))
            continue

        # Parse subsection entries (indented with leading space)
        # DNS tree uses single-space indent: " A   16   ..."
        if current_section and current_section in result and line.startswith(" "):
            # Match: leading whitespace, then a name token, then a count
            match = re.match(r"^\s+(.+?)\s{2,}(\d+)\s+", line)
            if match:
                name = match.group(1).strip()
                count = int(match.group(2))
                if name and count > 0:
                    result[current_section][name] = count

    return result


def parse_io_stats(output: str) -> dict:
    """Parse 'tshark -z io,stat,<interval>' output into time-series data.

    Returns dict with 'duration', 'interval', and 'data_points' list.
    Each data point has: start, end, frames, bytes.
    """
    lines = output.strip().split("\n")
    data_points = []
    duration = 0.0
    interval = 0

    for line in lines:
        # Extract duration
        dur_match = re.search(r"Duration:\s+([\d.]+)", line)
        if dur_match:
            duration = float(dur_match.group(1))
            continue

        # Extract interval
        int_match = re.search(r"Interval:\s+(\d+)", line)
        if int_match:
            interval = int(int_match.group(1))
            continue

        # Parse data lines like:
        # |   0 <> 10  |    429 |  90693 |
        # | 110 <> Dur |    483 | 111668 |
        data_match = re.match(
            r"\|\s*(\d+)\s*<>\s*(\S+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|",
            line,
        )
        if data_match:
            start = int(data_match.group(1))
            end_str = data_match.group(2)
            end = duration if end_str == "Dur" else float(end_str)
            frames = int(data_match.group(3))
            byte_count = int(data_match.group(4))

            data_points.append({
                "start": start,
                "end": round(end, 2),
                "frames": frames,
                "bytes": byte_count,
            })

    return {
        "duration": round(duration, 2),
        "interval_seconds": interval,
        "data_points": data_points,
    }


def parse_expert_info(output: str) -> dict:
    """Parse 'tshark -z expert' output into categorized findings.

    Returns dict with severity categories, each containing a list of findings.
    Aggregates by summary to avoid per-frame duplication.
    """
    lines = output.strip().split("\n")
    result: dict = {
        "errors": [],
        "warnings": [],
        "notes": [],
        "chats": [],
    }

    current_severity = None

    for line in lines:
        stripped = line.strip()

        # Detect severity headers
        if stripped.startswith("Errors ("):
            current_severity = "errors"
            continue
        elif stripped.startswith("Warns ("):
            current_severity = "warnings"
            continue
        elif stripped.startswith("Notes ("):
            current_severity = "notes"
            continue
        elif stripped.startswith("Chats ("):
            current_severity = "chats"
            continue
        elif stripped.startswith("====") or stripped.startswith("----"):
            continue
        elif stripped.startswith("Frequency"):
            continue

        if current_severity and stripped:
            # Parse lines like:
            #    45   Sequence   TCP  Connection reset (RST)
            match = re.match(
                r"\s*(\d+)\s+(\S+)\s+(\S+)\s+(.*)",
                stripped,
            )
            if match:
                result[current_severity].append({
                    "count": int(match.group(1)),
                    "group": match.group(2),
                    "protocol": match.group(3),
                    "summary": match.group(4).strip(),
                })

    return result


def parse_http_tree(output: str) -> dict:
    """Parse 'tshark -z http,tree' output into structured HTTP stats.

    Returns dict with total packets, request methods, and response codes.
    """
    lines = output.strip().split("\n")
    result: dict = {
        "total_packets": 0,
        "request_packets": 0,
        "response_packets": 0,
        "methods": {},
        "status_codes": {},
    }

    for line in lines:
        stripped = line.strip()

        # Total
        if stripped.startswith("Total HTTP Packets"):
            match = re.search(r"(\d+)", stripped)
            if match:
                result["total_packets"] = int(match.group(1))
            continue

        # Request packets
        if stripped.startswith("HTTP Request Packets"):
            match = re.search(r"(\d+)", stripped)
            if match:
                result["request_packets"] = int(match.group(1))
            continue

        # Response packets
        if stripped.startswith("HTTP Response Packets"):
            match = re.search(r"(\d+)", stripped)
            if match:
                result["response_packets"] = int(match.group(1))
            continue

        # Methods: "  NOTIFY  208  ..." -- match on original line (has leading spaces)
        method_match = re.match(r"\s+(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|NOTIFY|SEARCH|CONNECT|TRACE|M-SEARCH|SUBSCRIBE|UNSUBSCRIBE)\s{2,}(\d+)", line)
        if method_match:
            result["methods"][method_match.group(1)] = int(method_match.group(2))
            continue

        # Status codes: "   202 Accepted  2  ..." -- match on original line
        status_match = re.match(r"\s+(\d{3})\s+(\S.*?)\s{2,}(\d+)", line)
        if status_match:
            code = status_match.group(1)
            desc = status_match.group(2).strip()
            count = int(status_match.group(3))
            if count > 0:
                result["status_codes"][f"{code} {desc}"] = count

    return result


def parse_interface_list(output: str) -> list[dict]:
    """Parse 'tshark -D' output into list of interfaces.

    Returns list of dicts with 'index', 'name', 'description'.
    """
    interfaces = []
    for line in output.strip().split("\n"):
        # Lines like: 1. \Device\NPF_{...} (Local Area Connection* 8)
        match = re.match(r"(\d+)\.\s+(\S+)\s*(?:\((.+?)\))?", line.strip())
        if match:
            interfaces.append({
                "index": int(match.group(1)),
                "name": match.group(2),
                "description": match.group(3) or "",
            })
    return interfaces


def parse_fields_output(output: str, field_names: list[str]) -> list[dict]:
    """Parse 'tshark -T fields' tab-separated output into list of dicts.

    Each row becomes a dict mapping field_names to values.
    """
    rows = []
    for line in output.strip().split("\n"):
        if not line.strip():
            continue
        values = line.split("\t")
        row = {}
        for i, name in enumerate(field_names):
            row[name] = values[i] if i < len(values) else ""
        rows.append(row)
    return rows


def parse_packet_summary(output: str) -> list[dict]:
    """Parse tshark default one-line-per-packet output into structured list.

    Handles the standard tshark output format:
    <number> <time> <src> → <dst> <protocol> <length> <info>
    """
    packets = []
    for line in output.strip().split("\n"):
        if not line.strip():
            continue
        # Standard tshark format with varying whitespace
        # Try arrow format first (→ or ->)
        match = re.match(
            r"\s*(\d+)\s+([\d.]+)\s+(\S+)\s+(?:→|->)\s+(\S+)\s+(\S+)\s+(\d+)\s+(.*)",
            line,
        )
        if match:
            packets.append({
                "number": int(match.group(1)),
                "time": float(match.group(2)),
                "source": match.group(3),
                "destination": match.group(4),
                "protocol": match.group(5),
                "length": int(match.group(6)),
                "info": match.group(7).strip(),
            })
    return packets
