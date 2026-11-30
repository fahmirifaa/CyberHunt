"""SSH credentialed scanner untuk Linux."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class SSHScanResult:
    host: str
    username: str
    packages: list[dict] = field(default_factory=list)
    services: list[dict] = field(default_factory=list)
    kernel: str = ""
    os_release: dict = field(default_factory=dict)
    sysctl: dict = field(default_factory=dict)
    systemd_services: list[dict] = field(default_factory=list)
    ssh_config: dict = field(default_factory=dict)
    openssl_version: str = ""
    errors: list[str] = field(default_factory=list)
    raw_outputs: dict = field(default_factory=dict)


class SSHScanner:
    """SSH credentialed scanner dengan paramiko."""
    
    DEFAULT_COMMANDS = {
        "packages_dpkg": "dpkg -l 2>/dev/null | awk '/^ii/ {print $2\" \"$3}'",
        "packages_rpm": "rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\\n' 2>/dev/null",
        "kernel": "uname -r",
        "os_release": "cat /etc/os-release",
        "ss_tcp": "ss -tulpn 2>/dev/null | grep LISTEN",
        "ss_udp": "ss -ulpn 2>/dev/null | grep LISTEN",
        "sysctl_net": "sysctl -a 2>/dev/null | grep -E '^net\\.(ipv4|ipv6|core)'",
        "sysctl_kernel": "sysctl -a 2>/dev/null | grep -E '^kernel\\.'",
        "systemd": "systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1\" \"$3}'",
        "openssl": "openssl version",
        "ssh_config": "sshd -T 2>/dev/null | grep -E 'permitrootlogin|passwordauthentication|pubkeyauthentication|port|x11forwarding|maxauthtries|loglevel|permitemptypasswords|permituserenvironment|clientaliveinterval|logingracetime|banner'",
        "pam_config": "cat /etc/pam.d/common-auth /etc/pam.d/common-password /etc/pam.d/sshd 2>/dev/null",
        "login_defs": "cat /etc/login.defs",
        "useradd_defaults": "useradd -D",
        "securetty": "cat /etc/securetty 2>/dev/null",
        "su_pam": "cat /etc/pam.d/su 2>/dev/null",
        "grub_cfg": "cat /boot/grub/grub.cfg 2>/dev/null | grep -E 'password|audit'",
        "audit_rules": "auditctl -l 2>/dev/null",
        "audit_status": "auditctl -s 2>/dev/null",
        "rsyslog_conf": "cat /etc/rsyslog.conf 2>/dev/null",
        "logrotate_conf": "cat /etc/logrotate.conf 2>/dev/null",
        "cron_perms": "ls -la /etc/cron* /etc/crontab 2>/dev/null",
        "passwd_shadow": "ls -la /etc/passwd /etc/shadow /etc/group /etc/gshadow 2>/dev/null",
        "sudoers": "cat /etc/sudoers 2>/dev/null | grep -v '^#' | grep -v '^$'",
        "ssh_keys": "find /home -name 'authorized_keys' -exec ls -la {} \\; 2>/dev/null",
        "world_writable": "find / -xdev -type f -perm -0002 -ls 2>/dev/null | head -20",
        "suid_sgid": "find / -xdev \\( -perm -4000 -o -perm -2000 \\) -type f -ls 2>/dev/null | head -20",
    }
    
    def __init__(
        self,
        host: str,
        username: str,
        password: Optional[str] = None,
        key_path: Optional[str] = None,
        port: int = 22,
        timeout: float = 30.0,
        commands: Optional[dict[str, str]] = None,
    ):
        self.host = host
        self.username = username
        self.password = password
        self.key_path = key_path
        self.port = port
        self.timeout = timeout
        self.commands = commands or self.DEFAULT_COMMANDS
    
    def scan(self) -> SSHScanResult:
        result = SSHScanResult(host=self.host, username=self.username)
        
        try:
            import paramiko
        except ImportError:
            result.errors.append("paramiko not installed: pip install paramiko")
            return result
        
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        
        try:
            if self.key_path:
                key = paramiko.RSAKey.from_private_key_file(self.key_path)
                client.connect(
                    self.host, port=self.port, username=self.username,
                    pkey=key, timeout=self.timeout,
                    allow_agent=False, look_for_keys=False
                )
            else:
                client.connect(
                    self.host, port=self.port, username=self.username,
                    password=self.password, timeout=self.timeout,
                    allow_agent=False, look_for_keys=False
                )
        except Exception as e:
            result.errors.append(f"SSH connect failed: {e}")
            return result
        
        for name, cmd in self.commands.items():
            try:
                stdin, stdout, stderr = client.exec_command(cmd, timeout=self.timeout)
                output = stdout.read().decode("utf-8", "replace").strip()
                stderr_text = stderr.read().decode("utf-8", "replace").strip()
                result.raw_outputs[name] = {"stdout": output, "stderr": stderr_text}
                
                if stderr_text and "command not found" not in stderr_text.lower():
                    result.errors.append(f"{name}: {stderr_text[:200]}")
                
                self._parse_output(name, output, result)
            except Exception as e:
                result.errors.append(f"Command '{name}' failed: {e}")
        
        client.close()
        return result
    
    def _parse_output(self, name: str, output: str, result: SSHScanResult) -> None:
        if not output:
            return
        
        if name == "packages_dpkg":
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    result.packages.append({
                        "name": parts[0],
                        "version": parts[1],
                        "source": "dpkg",
                        "cpe": f"cpe:2.3:a:{parts[0].lower()}:{parts[1]}:*:*:*:*:*:*:*:*",
                    })
        
        elif name == "packages_rpm":
            for line in output.splitlines():
                if " " in line:
                    name_ver = line.rsplit(" ", 1)
                    if len(name_ver) == 2:
                        result.packages.append({
                            "name": name_ver[0],
                            "version": name_ver[1],
                            "source": "rpm",
                            "cpe": f"cpe:2.3:a:{name_ver[0].lower()}:{name_ver[1]}:*:*:*:*:*:*:*:*",
                        })
        
        elif name == "kernel":
            result.kernel = output.strip()
        
        elif name == "os_release":
            for line in output.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    result.os_release[k] = v.strip('"')
        
        elif name in ("ss_tcp", "ss_udp"):
            proto = "tcp" if name == "ss_tcp" else "udp"
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 5:
                    local_addr = parts[4]
                    process = parts[5] if len(parts) > 5 else ""
                    port = local_addr.split(":")[-1] if ":" in local_addr else ""
                    try:
                        port_num = int(port)
                        result.services.append({
                            "port": port_num,
                            "proto": proto,
                            "local": local_addr,
                            "process": process,
                            "state": "LISTEN",
                        })
                    except ValueError:
                        pass
        
        elif name in ("sysctl_net", "sysctl_kernel"):
            for line in output.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    result.sysctl[k.strip()] = v.strip()
        
        elif name == "systemd":
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    result.systemd_services.append({
                        "name": parts[0],
                        "state": parts[1],
                    })
        
        elif name == "openssl":
            result.openssl_version = output.strip()
        
        elif name == "ssh_config":
            for line in output.splitlines():
                if " " in line:
                    k, v = line.split(None, 1)
                    result.ssh_config[k.lower()] = v
        
        elif name == "pam_config":
            result.raw_outputs["pam_parsed"] = self._parse_pam(output)
        
        elif name == "login_defs":
            result.raw_outputs["login_defs_parsed"] = self._parse_login_defs(output)
        
        elif name == "useradd_defaults":
            result.raw_outputs["useradd_defaults_parsed"] = self._parse_useradd_defaults(output)
        
        elif name == "audit_status":
            result.raw_outputs["audit_status_parsed"] = self._parse_audit_status(output)
        
        elif name == "audit_rules":
            result.raw_outputs["audit_rules_parsed"] = output.splitlines()
    
    def _parse_pam(self, output: str) -> dict:
        modules = {"pwquality": False, "faillock": False, "pwhistory": False, "sha512": False}
        for line in output.splitlines():
            line = line.strip()
            if "pam_pwquality.so" in line:
                modules["pwquality"] = True
            if "pam_faillock.so" in line or "pam_tally2.so" in line:
                modules["faillock"] = True
            if "pam_pwhistory.so" in line:
                modules["pwhistory"] = True
            if "sha512" in line:
                modules["sha512"] = True
        return modules
    
    def _parse_login_defs(self, output: str) -> dict:
        parsed = {}
        for line in output.splitlines():
            line = line.strip()
            if line and not line.startswith("#") and " " in line:
                parts = line.split()
                if len(parts) >= 2:
                    parsed[parts[0]] = parts[1]
        return parsed
    
    def _parse_useradd_defaults(self, output: str) -> dict:
        parsed = {}
        for line in output.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                parsed[k.strip()] = v.strip()
        return parsed
    
    def _parse_audit_status(self, output: str) -> dict:
        parsed = {}
        for line in output.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                parsed[k.strip()] = v.strip()
        return parsed


def scan_ssh_credentialed(
    host: str,
    username: str,
    password: Optional[str] = None,
    key_path: Optional[str] = None,
    port: int = 22,
    timeout: float = 30.0,
    commands: Optional[dict[str, str]] = None,
) -> SSHScanResult:
    """Convenience function untuk SSH scan."""
    scanner = SSHScanner(host, username, password, key_path, port, timeout, commands)
    return scanner.scan()


def correlate_with_network(ssh_result: SSHScanResult, network_results: list) -> list:
    """Korelasikan SSH findings dengan network scan results."""
    # Build port -> process map
    port_map = {svc["port"]: svc for svc in ssh_result.services}
    
    # Build package index by name
    pkg_index = {}
    for pkg in ssh_result.packages:
        pkg_index[pkg["name"].lower()] = pkg
    
    # Enrich network results
    for nr in network_results:
        # Add process info
        if nr.port in port_map:
            proc = port_map[nr.port]
            nr.banner = f"{nr.banner} | Process: {proc.get('process', 'unknown')}".strip(" | ")
            nr.product = f"{nr.product} ({proc.get('process', '')})".strip()
        
        # Match package version
        service_lower = (nr.product or "").lower()
        for pkg_name, pkg_info in pkg_index.items():
            if pkg_name in service_lower or service_lower in pkg_name:
                if not nr.version:
                    nr.version = pkg_info["version"]
                # Add CPE
                nr.product = f"{nr.product} [CPE: {pkg_info.get('cpe', '')}]".strip()
                break
    
    return network_results