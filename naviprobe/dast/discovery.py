"""Scanner binary discovery — finds nmap, nuclei, and other tools.

Resolution order (first match wins):
  1. Environment variable  (NMAP_PATH, NUCLEI_PATH)
  2. Settings from .env    (nmap_path, nuclei_path)
  3. System PATH lookup    (shutil.which)
  4. Common install paths  (platform-specific)

If nothing is found, returns None with a helpful install message
that includes platform-specific instructions.

Usage:
    discovery = ScannerDiscovery()
    nmap_path = discovery.find("nmap")
    if nmap_path:
        subprocess.run([nmap_path, "-sV", "target"])
    else:
        print(discovery.install_instructions("nmap"))
"""

from __future__ import annotations

import logging
import os
import platform
import shutil
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

# Environment variable names for each scanner
ENV_VARS: dict[str, str] = {
    "nmap": "NMAP_PATH",
    "nuclei": "NUCLEI_PATH",
    "nikto": "NIKTO_PATH",
    "sqlmap": "SQLMAP_PATH",
    "ffuf": "FFUF_PATH",
}

# Common install locations per platform
# Checked after PATH lookup fails
COMMON_PATHS: dict[str, dict[str, list[str]]] = {
    "linux": {
        "nmap": [
            "/usr/bin/nmap",
            "/usr/local/bin/nmap",
            "/snap/bin/nmap",
            "/opt/nmap/bin/nmap",
        ],
        "nuclei": [
            "/usr/local/bin/nuclei",
            "/usr/bin/nuclei",
            "/opt/nuclei/nuclei",
            "/home/*/go/bin/nuclei",  # go install default
            "/root/go/bin/nuclei",
        ],
        "nikto": [
            "/usr/bin/nikto",
            "/usr/local/bin/nikto",
            "/opt/nikto/program/nikto.pl",
        ],
        "sqlmap": [
            "/usr/bin/sqlmap",
            "/usr/local/bin/sqlmap",
            "/opt/sqlmap/sqlmap.py",
        ],
        "ffuf": [
            "/usr/local/bin/ffuf",
            "/usr/bin/ffuf",
            "/home/*/go/bin/ffuf",
        ],
    },
    "darwin": {
        "nmap": [
            "/usr/local/bin/nmap",
            "/opt/homebrew/bin/nmap",
            "/opt/local/bin/nmap",  # MacPorts
        ],
        "nuclei": [
            "/usr/local/bin/nuclei",
            "/opt/homebrew/bin/nuclei",
            "/Users/*/go/bin/nuclei",
        ],
        "nikto": [
            "/usr/local/bin/nikto",
            "/opt/homebrew/bin/nikto",
        ],
        "sqlmap": [
            "/usr/local/bin/sqlmap",
            "/opt/homebrew/bin/sqlmap",
        ],
        "ffuf": [
            "/usr/local/bin/ffuf",
            "/opt/homebrew/bin/ffuf",
        ],
    },
    "windows": {
        "nmap": [
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe",
            r"C:\nmap\nmap.exe",
        ],
        "nuclei": [
            r"C:\Tools\nuclei.exe",
            r"C:\Users\*\go\bin\nuclei.exe",
        ],
        "nikto": [
            r"C:\Tools\nikto\nikto.pl",
        ],
        "sqlmap": [
            r"C:\Tools\sqlmap\sqlmap.py",
        ],
        "ffuf": [
            r"C:\Tools\ffuf.exe",
            r"C:\Users\*\go\bin\ffuf.exe",
        ],
    },
}

# Install instructions per scanner per platform
INSTALL_INSTRUCTIONS: dict[str, dict[str, str]] = {
    "nmap": {
        "linux": "sudo apt install nmap  (Debian/Ubuntu)\nsudo yum install nmap  (RHEL/CentOS)\nsudo pacman -S nmap    (Arch)",
        "darwin": "brew install nmap",
        "windows": "Download from https://nmap.org/download.html",
        "manual": "Or set NMAP_PATH=/path/to/nmap in your .env file",
    },
    "nuclei": {
        "linux": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest\nor download from https://github.com/projectdiscovery/nuclei/releases",
        "darwin": "brew install nuclei\nor go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "windows": "Download from https://github.com/projectdiscovery/nuclei/releases",
        "manual": "Or set NUCLEI_PATH=/path/to/nuclei in your .env file",
    },
    "nikto": {
        "linux": "sudo apt install nikto",
        "darwin": "brew install nikto",
        "windows": "Download from https://github.com/sullo/nikto",
        "manual": "Or set NIKTO_PATH=/path/to/nikto in your .env file",
    },
    "sqlmap": {
        "linux": "sudo apt install sqlmap\nor pip install sqlmap",
        "darwin": "brew install sqlmap\nor pip install sqlmap",
        "windows": "pip install sqlmap\nor download from https://sqlmap.org",
        "manual": "Or set SQLMAP_PATH=/path/to/sqlmap in your .env file",
    },
    "ffuf": {
        "linux": "go install github.com/ffuf/ffuf/v2@latest\nor download from https://github.com/ffuf/ffuf/releases",
        "darwin": "brew install ffuf\nor go install github.com/ffuf/ffuf/v2@latest",
        "windows": "Download from https://github.com/ffuf/ffuf/releases",
        "manual": "Or set FFUF_PATH=/path/to/ffuf in your .env file",
    },
}


@dataclass
class ScannerInfo:
    """Information about a discovered scanner."""
    name: str
    path: str
    source: str         # env_var, config, path_lookup, common_path
    version: str = ""


def _get_platform() -> str:
    """Get normalized platform name."""
    system = platform.system().lower()
    if system == "darwin":
        return "darwin"
    elif system == "windows":
        return "windows"
    return "linux"


def _expand_glob_paths(paths: list[str]) -> list[str]:
    """Expand glob patterns like /home/*/go/bin/nuclei."""
    expanded = []
    for p in paths:
        if "*" in p:
            import glob
            expanded.extend(glob.glob(p))
        else:
            expanded.append(p)
    return expanded


class ScannerDiscovery:
    """Discovers scanner binaries on the system.

    Resolution order:
      1. Environment variable (NMAP_PATH, NUCLEI_PATH, etc.)
      2. Settings from .env config
      3. System PATH lookup (shutil.which)
      4. Common install locations (platform-specific)
    """

    def __init__(self, config_paths: dict[str, str] | None = None) -> None:
        """Initialize with optional config-provided paths.

        Args:
            config_paths: Dict of scanner_name → path from .env/config.
                          e.g. {"nmap": "/opt/tools/nmap", "nuclei": "/usr/local/bin/nuclei"}
        """
        self._config_paths = config_paths or {}
        self._cache: dict[str, ScannerInfo | None] = {}
        self._platform = _get_platform()

    def find(self, scanner: str) -> str | None:
        """Find a scanner binary. Returns the full path or None.

        Results are cached — repeated calls return instantly.
        """
        if scanner in self._cache:
            info = self._cache[scanner]
            return info.path if info else None

        info = self._discover(scanner)
        self._cache[scanner] = info

        if info:
            logger.info(f"Scanner '{scanner}' found at {info.path} (via {info.source})")
        else:
            logger.warning(f"Scanner '{scanner}' not found on this system")

        return info.path if info else None

    def get_info(self, scanner: str) -> ScannerInfo | None:
        """Get full info about a discovered scanner."""
        self.find(scanner)  # populate cache
        return self._cache.get(scanner)

    def _discover(self, scanner: str) -> ScannerInfo | None:
        """Try all discovery methods in order."""

        # 1. Environment variable
        env_var = ENV_VARS.get(scanner, f"{scanner.upper()}_PATH")
        env_path = os.environ.get(env_var, "")
        if env_path and self._validate_path(env_path):
            return ScannerInfo(name=scanner, path=env_path, source="env_var")

        # 2. Config file (.env settings)
        config_path = self._config_paths.get(scanner, "")
        if config_path and self._validate_path(config_path):
            return ScannerInfo(name=scanner, path=config_path, source="config")

        # 3. System PATH lookup
        which_path = shutil.which(scanner)
        if which_path:
            return ScannerInfo(name=scanner, path=which_path, source="path_lookup")

        # 4. Common install locations
        platform_paths = COMMON_PATHS.get(self._platform, {}).get(scanner, [])
        expanded = _expand_glob_paths(platform_paths)
        for common_path in expanded:
            if self._validate_path(common_path):
                return ScannerInfo(name=scanner, path=common_path, source="common_path")

        return None

    @staticmethod
    def _validate_path(path: str) -> bool:
        """Check that a path exists and is executable.

        Candidate paths include locations owned by other users (e.g.
        /root/go/bin/nuclei). When we run as an unprivileged container user,
        probing such a path raises PermissionError from the stat() call rather
        than returning False. Treat any OS error as "not a usable binary here"
        so discovery skips the path instead of crashing the whole scan.
        """
        try:
            p = Path(path)
            return p.exists() and (p.is_file() or p.is_symlink()) and os.access(str(p), os.X_OK)
        except OSError:
            return False

    def install_instructions(self, scanner: str) -> str:
        """Get platform-specific install instructions for a scanner."""
        instructions = INSTALL_INSTRUCTIONS.get(scanner, {})
        platform_instr = instructions.get(self._platform, "")
        manual_instr = instructions.get("manual", f"Set {scanner.upper()}_PATH in your .env file")

        lines = [f"'{scanner}' was not found on this system.\n"]
        if platform_instr:
            lines.append("Install:")
            lines.append(f"  {platform_instr}")
        lines.append(f"\n{manual_instr}")
        return "\n".join(lines)

    def discover_all(self) -> dict[str, ScannerInfo | None]:
        """Discover all known scanners and return their status."""
        results = {}
        for scanner in ENV_VARS:
            results[scanner] = self.get_info(scanner)
        return results

    def summary(self) -> str:
        """Human-readable summary of all discovered scanners."""
        all_scanners = self.discover_all()
        lines = ["Scanner discovery:"]
        for name, info in all_scanners.items():
            if info:
                lines.append(f"  ✓ {name:8s} → {info.path} (via {info.source})")
            else:
                lines.append(f"  ✗ {name:8s} → not found")
        return "\n".join(lines)
