"""Configuration and tshark auto-detection."""

import platform
import shutil
from pathlib import Path

from pydantic_settings import BaseSettings


# Common tshark installation paths by platform
_TSHARK_SEARCH_PATHS = {
    "Windows": [
        Path(r"C:\Program Files\Wireshark\tshark.exe"),
        Path(r"D:\Program Files\Wireshark\tshark.exe"),
        Path(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
        Path(r"D:\Program Files (x86)\Wireshark\tshark.exe"),
    ],
    "Linux": [
        Path("/usr/bin/tshark"),
        Path("/usr/local/bin/tshark"),
        Path("/usr/sbin/tshark"),
    ],
    "Darwin": [
        Path("/usr/local/bin/tshark"),
        Path("/opt/homebrew/bin/tshark"),
        Path("/Applications/Wireshark.app/Contents/MacOS/tshark"),
    ],
}


def find_tshark() -> Path | None:
    """Auto-detect tshark binary location.

    Search order:
    1. TSHARK_PATH environment variable (handled by pydantic-settings)
    2. shutil.which() (PATH lookup)
    3. Platform-specific common installation paths
    """
    # PATH lookup
    which_result = shutil.which("tshark")
    if which_result:
        return Path(which_result)

    # Platform-specific paths
    system = platform.system()
    for path in _TSHARK_SEARCH_PATHS.get(system, []):
        if path.exists():
            return path

    return None


class WiresharkConfig(BaseSettings):
    """Wireshark MCP configuration.

    Values loaded from environment variables with WIRESHARK_ prefix,
    e.g. WIRESHARK_TSHARK_PATH, WIRESHARK_CAPTURE_DIR.
    """

    model_config = {"env_prefix": "WIRESHARK_"}

    tshark_path: Path | None = None
    capture_dir: Path = Path("./captures")
    default_duration: int = 120
    max_packets: int = 100000
    default_interface: str | None = None
    default_top_n: int = 20

    def get_tshark(self) -> Path:
        """Return validated tshark path, auto-detecting if not configured."""
        if self.tshark_path and self.tshark_path.exists():
            return self.tshark_path

        detected = find_tshark()
        if detected:
            self.tshark_path = detected
            return detected

        raise FileNotFoundError(
            "tshark not found. Install Wireshark or set WIRESHARK_TSHARK_PATH."
        )

    def ensure_capture_dir(self) -> Path:
        """Create capture directory if it doesn't exist, return path."""
        self.capture_dir.mkdir(parents=True, exist_ok=True)
        return self.capture_dir
