"""DAST module — dynamic application security testing."""

from naviprobe.dast.discovery import ScannerDiscovery, ScannerInfo
from naviprobe.dast.executor import ToolExecutor, ToolResult
from naviprobe.dast.intel_loader import IntelLoader
from naviprobe.dast.scope import ScopeValidator, load_scope_yaml

__all__ = [
    "IntelLoader",
    "ScannerDiscovery", "ScannerInfo",
    "ScopeValidator", "ToolExecutor", "ToolResult",
    "load_scope_yaml",
]
