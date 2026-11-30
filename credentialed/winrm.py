"""WinRM credentialed scanner untuk Windows."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class WinRMScanResult:
    host: str
    username: str
    hotfixes: list[dict] = field(default_factory=list)
    services: list[dict] = field(default_factory=list)
    netstat: list[dict] = field(default_factory=list)
    os_info: dict = field(default_factory=dict)
    patches: list[dict] = field(default_factory=list)
    firewall_rules: list[dict] = field(default_factory=list)
    local_users: list[dict] = field(default_factory=list)
    scheduled_tasks: list[dict] = field(default_factory=list)
    registry_audit: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    raw_outputs: dict = field(default_factory=dict)


class WinRMScanner:
    """WinRM credentialed scanner untuk Windows."""
    
    DEFAULT_COMMANDS = {
        "hotfixes": 'Get-HotFix | Select-Object HotFixID, Description, InstalledOn, InstalledBy | ConvertTo-Json -Depth 3',
        "services": 'Get-Service | Where-Object {$_.Status -eq "Running"} | Select-Object Name, DisplayName, Status, StartType | ConvertTo-Json -Depth 3',
        "netstat": 'Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess | ConvertTo-Json -Depth 3',
        "netstat_udp": 'Get-NetUDPEndpoint | Select-Object LocalAddress, LocalPort, OwningProcess | ConvertTo-Json -Depth 3',
        "os": 'Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, CSDVersion | ConvertTo-Json -Depth 3',
        "patches": 'Get-WmiObject -Class Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledOn | ConvertTo-Json -Depth 3',
        "firewall": 'Get-NetFirewallRule | Where-Object {$_.Enabled -eq $true} | Select-Object Name, DisplayName, Action, Direction, Enabled, Profile | ConvertTo-Json -Depth 3',
        "firewall_profile": 'Get-NetFirewallProfile | Select-Object Name, DefaultInboundAction, DefaultOutboundAction, AllowUnicastResponseToMulticast | ConvertTo-Json -Depth 3',
        "local_users": 'Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordExpires, Description | ConvertTo-Json -Depth 3',
        "local_groups": 'Get-LocalGroup | Select-Object Name, Description | ConvertTo-Json -Depth 3',
        "group_members": 'Get-LocalGroupMember -Group "Administrators" | Select-Object Name, ObjectClass | ConvertTo-Json -Depth 3',
        "scheduled_tasks": 'Get-ScheduledTask | Where-Object {$_.State -ne "Disabled"} | Select-Object TaskName, State, Actions | ConvertTo-Json -Depth 3',
        "registry_autologon": 'Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" -Name "AutoAdminLogon", "DefaultUserName", "DefaultPassword" -ErrorAction SilentlyContinue | ConvertTo-Json',
        "registry_rdp": 'Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" -Name "fDenyTSConnections" -ErrorAction SilentlyContinue | ConvertTo-Json',
        "registry_ua": 'Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update" -Name "AUOptions" -ErrorAction SilentlyContinue | ConvertTo-Json',
        "registry_lm": 'Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa" -Name "LmCompatibilityLevel", "NoLMHash" -ErrorAction SilentlyContinue | ConvertTo-Json',
        "registry_smb": 'Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters" -Name "EnableSecuritySignature", "RequireSecuritySignature", "NullSessionPipes", "NullSessionShares" -ErrorAction SilentlyContinue | ConvertTo-Json',
        "registry_udpp": 'Get-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters" -Name "EnableDeadGWDetect", "EnableICMPRedirect", "EnablePMTUDiscovery", "KeepAliveTime", "NoNameReleaseOnDemand", "PerformRouterDiscovery" -ErrorAction SilentlyContinue | ConvertTo-Json',
        "audit_policy": 'auditpol /get /category:* /r | ConvertFrom-Csv | ConvertTo-Json',
        "bitlocker": 'Get-BitLockerVolume | Select-Object MountPoint, VolumeStatus, EncryptionMethod, ProtectionStatus | ConvertTo-Json -Depth 3',
        "windows_defender": 'Get-MpComputerStatus | Select-Object AMServiceEnabled, AntispywareEnabled, AntivirusEnabled, BehaviorMonitorEnabled, IOAVProtectionEnabled, RealTimeProtectionEnabled | ConvertTo-Json -Depth 3',
        "wsus": 'Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU" -Name "NoAutoUpdate", "AUOptions", "ScheduledInstallDay", "ScheduledInstallTime" -ErrorAction SilentlyContinue | ConvertTo-Json',
        "installed_software": 'Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*" | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | ConvertTo-Json -Depth 3',
        "installed_software_32": 'Get-ItemProperty -Path "HKLM:\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*" | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | ConvertTo-Json -Depth 3',
    }
    
    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 5985,
        use_ssl: bool = False,
        timeout: float = 60.0,
        commands: Optional[dict[str, str]] = None,
    ):
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.use_ssl = use_ssl
        self.timeout = timeout
        self.commands = commands or self.DEFAULT_COMMANDS
    
    def scan(self) -> WinRMScanResult:
        result = WinRMScanResult(host=self.host, username=self.username)
        
        try:
            import winrm
        except ImportError:
            result.errors.append("pywinrm not installed: pip install pywinrm")
            return result
        
        protocol = "https" if self.use_ssl else "http"
        endpoint = f"{protocol}://{self.host}:{self.port}/wsman"
        
        try:
            session = winrm.Session(
                endpoint,
                auth=(self.username, self.password),
                transport="ntlm",
                operation_timeout_sec=int(self.timeout),
                read_timeout_sec=int(self.timeout),
            )
        except Exception as e:
            result.errors.append(f"WinRM connect failed: {e}")
            return result
        
        for name, cmd in self.commands.items():
            try:
                r = session.run_ps(cmd)
                output = r.std_out.decode("utf-8", "replace").strip()
                stderr = r.std_err.decode("utf-8", "replace").strip()
                result.raw_outputs[name] = {"stdout": output, "stderr": stderr, "status_code": r.status_code}
                
                if r.status_code != 0:
                    result.errors.append(f"{name}: {stderr[:500]}")
                    continue
                
                if not output:
                    continue
                
                self._parse_output(name, output, result)
                
            except Exception as e:
                result.errors.append(f"Command '{name}' exception: {e}")
        
        return result
    
    def _parse_output(self, name: str, output: str, result: WinRMScanResult) -> None:
        if not output:
            return
        
        try:
            data = json.loads(output)
        except json.JSONDecodeError:
            result.errors.append(f"{name}: JSON decode failed")
            return
        
        if name == "hotfixes" and isinstance(data, list):
            for hf in data:
                result.hotfixes.append({
                    "id": hf.get("HotFixID"),
                    "description": hf.get("Description"),
                    "installed_on": hf.get("InstalledOn"),
                    "installed_by": hf.get("InstalledBy"),
                })
        
        elif name == "services" and isinstance(data, list):
            for svc in data:
                result.services.append({
                    "name": svc.get("Name"),
                    "display_name": svc.get("DisplayName"),
                    "status": svc.get("Status"),
                    "start_type": svc.get("StartType"),
                })
        
        elif name in ("netstat", "netstat_udp") and isinstance(data, list):
            proto = "tcp" if name == "netstat" else "udp"
            for conn in data:
                port = conn.get("LocalPort")
                addr = conn.get("LocalAddress")
                pid = conn.get("OwningProcess")
                if port:
                    result.netstat.append({
                        "port": int(port),
                        "proto": proto,
                        "address": addr,
                        "pid": pid,
                    })
        
        elif name == "os" and isinstance(data, list) and data:
            os_info = data[0]
            result.os_info = {
                "caption": os_info.get("Caption"),
                "version": os_info.get("Version"),
                "build": os_info.get("BuildNumber"),
                "arch": os_info.get("OSArchitecture"),
                "sp": os_info.get("CSDVersion"),
            }
        
        elif name == "patches" and isinstance(data, list):
            for p in data:
                result.patches.append({
                    "id": p.get("HotFixID"),
                    "description": p.get("Description"),
                    "installed_on": p.get("InstalledOn"),
                })
        
        elif name == "firewall" and isinstance(data, list):
            for rule in data:
                result.firewall_rules.append({
                    "name": rule.get("Name"),
                    "display": rule.get("DisplayName"),
                    "action": rule.get("Action"),
                    "direction": rule.get("Direction"),
                    "enabled": rule.get("Enabled"),
                    "profile": rule.get("Profile"),
                })
        
        elif name == "firewall_profile" and isinstance(data, list):
            for prof in data:
                result.registry_audit[f"firewall_{prof.get('Name')}"] = {
                    "default_inbound": prof.get("DefaultInboundAction"),
                    "default_outbound": prof.get("DefaultOutboundAction"),
                }
        
        elif name == "local_users" and isinstance(data, list):
            for user in data:
                result.local_users.append({
                    "name": user.get("Name"),
                    "enabled": user.get("Enabled"),
                    "last_logon": user.get("LastLogon"),
                    "password_expires": user.get("PasswordExpires"),
                })
        
        elif name == "group_members" and isinstance(data, list):
            result.registry_audit["admin_group_members"] = [
                m.get("Name") for m in data
            ]
        
        elif name == "scheduled_tasks" and isinstance(data, list):
            for task in data:
                result.scheduled_tasks.append({
                    "name": task.get("TaskName"),
                    "state": task.get("State"),
                    "actions": task.get("Actions"),
                })
        
        # Registry audit parsing
        registry_keys = [
            "registry_autologon", "registry_rdp", "registry_ua",
            "registry_lm", "registry_smb", "registry_udpp",
        ]
        if name in registry_keys and isinstance(data, list) and data:
            result.registry_audit[name] = data[0]
        elif name in registry_keys and isinstance(data, dict):
            result.registry_audit[name] = data
        
        elif name == "audit_policy" and isinstance(data, list):
            for cat in data:
                result.registry_audit[f"audit_{cat.get('Category')}"] = {
                    "subcategory": cat.get("Subcategory"),
                    "setting": cat.get("InclusionSetting"),
                }
        
        elif name in ("bitlocker", "windows_defender", "wsus") and isinstance(data, list):
            result.registry_audit[name] = data[0] if data else {}
        
        elif name in ("installed_software", "installed_software_32") and isinstance(data, list):
            key = "software_64" if name == "installed_software" else "software_32"
            result.registry_audit[key] = [
                {
                    "name": sw.get("DisplayName"),
                    "version": sw.get("DisplayVersion"),
                    "publisher": sw.get("Publisher"),
                    "install_date": sw.get("InstallDate"),
                }
                for sw in data if sw.get("DisplayName")
            ]


def scan_winrm_credentialed(
    host: str,
    username: str,
    password: str,
    port: int = 5985,
    use_ssl: bool = False,
    timeout: float = 60.0,
    commands: Optional[dict[str, str]] = None,
) -> WinRMScanResult:
    """Convenience function untuk WinRM scan."""
    scanner = WinRMScanner(host, username, password, port, use_ssl, timeout, commands)
    return scanner.scan()


def correlate_with_network(winrm_result: WinRMScanResult, network_results: list) -> list:
    """Korelasikan WinRM findings dengan network scan."""
    # Port map dari netstat
    port_map = {svc["port"]: svc for svc in winrm_result.netstat}
    
    # Software index
    software = {}
    for sw in winrm_result.registry_audit.get("software_64", []):
        software[sw["name"].lower()] = sw
    for sw in winrm_result.registry_audit.get("software_32", []):
        software[sw["name"].lower()] = sw
    
    for nr in network_results:
        if nr.port in port_map:
            proc = port_map[nr.port]
            nr.banner = f"{nr.banner} | PID: {proc.get('pid')}".strip(" | ")
        
        service_lower = (nr.product or "").lower()
        for sw_name, sw_info in software.items():
            if sw_name in service_lower or service_lower in sw_name:
                if not nr.version:
                    nr.version = sw_info.get("version", "")
                break
    
    return network_results