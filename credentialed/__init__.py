"""Credentialed scan modules (SSH/WinRM) - package."""

from __future__ import annotations

from .ssh import scan_ssh_credentialed, SSHScanner
from .winrm import scan_winrm_credentialed, WinRMScanner

__all__ = [
    "scan_ssh_credentialed",
    "SSHScanner",
    "scan_winrm_credentialed",
    "WinRMScanner",
]