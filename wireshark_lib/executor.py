"""Async subprocess wrapper for tshark execution."""

import asyncio
import re
from pathlib import Path

from .config import WiresharkConfig

# Characters forbidden in tshark filter/field strings to prevent injection
_DANGEROUS_CHARS = re.compile(r"[;|`$&<>{}]")


def sanitize_param(value: str, param_name: str = "parameter") -> str:
    """Validate a string parameter has no shell injection characters."""
    if _DANGEROUS_CHARS.search(value):
        raise ValueError(
            f"Invalid characters in {param_name}: "
            f"semicolons, pipes, backticks, $, &, <, >, braces are not allowed."
        )
    return value


def sanitize_filter(display_filter: str) -> str:
    """Validate a tshark display filter string."""
    return sanitize_param(display_filter, "display filter")


async def run_tshark(
    config: WiresharkConfig,
    args: list[str],
    timeout: float | None = None,
) -> tuple[str, str, int]:
    """Run tshark with the given arguments.

    Returns (stdout, stderr, returncode).
    Never uses shell=True.
    """
    tshark = str(config.get_tshark())
    cmd = [tshark] + args

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout or 300,
        )
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()
        raise TimeoutError(f"tshark command timed out after {timeout}s")

    stdout = stdout_bytes.decode("utf-8", errors="replace")
    stderr = stderr_bytes.decode("utf-8", errors="replace")
    return stdout, stderr, proc.returncode


async def run_tshark_capture(
    config: WiresharkConfig,
    interface: str,
    output_file: Path,
    duration: int | None = None,
    max_packets: int | None = None,
    capture_filter: str | None = None,
    display_filter: str | None = None,
) -> tuple[str, str, int]:
    """Run a live tshark capture.

    Uses capture filter (-f) for BPF and display filter (-Y) for post-capture.
    """
    sanitize_param(interface, "interface")
    args = ["-i", interface, "-w", str(output_file)]

    if duration:
        args += ["-a", f"duration:{duration}"]
    if max_packets:
        args += ["-c", str(max_packets)]
    if capture_filter:
        args += ["-f", sanitize_filter(capture_filter)]
    if display_filter:
        args += ["-Y", sanitize_filter(display_filter)]

    effective_timeout = (duration or config.default_duration) + 30
    return await run_tshark(config, args, timeout=effective_timeout)


async def run_tshark_read(
    config: WiresharkConfig,
    pcap_file: str | Path,
    args: list[str] | None = None,
    display_filter: str | None = None,
    timeout: float | None = None,
) -> tuple[str, str, int]:
    """Run tshark reading from a pcap file with additional arguments."""
    cmd_args = ["-r", str(pcap_file)]
    if display_filter:
        cmd_args += ["-Y", sanitize_filter(display_filter)]
    if args:
        cmd_args += args
    return await run_tshark(config, cmd_args, timeout=timeout or 120)
