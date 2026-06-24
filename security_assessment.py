#!/usr/bin/env python3
"""
Self-Assessment Security Tester
Tests YOUR OWN machine for vulnerabilities:
- Open ports that shouldn't be exposed
- Weak SMB/RDP configuration
- Missing Windows security patches
- Firewall gaps
- Services running with excessive privileges
- Password policy weaknesses
- Weak share permissions
Run as Administrator for full results.
pip install psutil
"""

import psutil
import subprocess
import datetime
import json
import os
import socket
import winreg

LOG_FILE = os.path.expanduser("~/Downloads/security_assessment.json")

def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def run_ps(cmd):
    try:
        r = subprocess.run(["powershell", "-Command", cmd],
                          capture_output=True, text=True, timeout=30)
        return r.stdout.strip()
    except Exception as e:
        return f"Error: {e}"

def parse_ps_json(cmd):
    try:
        r = subprocess.run(["powershell", "-Command", cmd],
                          capture_output=True, text=True, timeout=30)
        text = r.stdout.strip()
        if not text:
            return []
        parsed = json.loads(text)
        return [parsed] if isinstance(parsed, dict) else parsed
    except:
        return []

def test_open_ports():
    """Check which ports are open and exposed on your machine."""
    print(f"\n[{ts()}] Testing open ports ...")
    findings = []

    # Ports that should almost never be exposed externally
    dangerous_ports = {
        21:   "FTP — unencrypted file transfer",
        23:   "Telnet — unencrypted remote access",
        25:   "SMTP — mail server, often abused",
        445:  "SMB — common attack vector (WannaCry etc)",
        1433: "MSSQL — database exposed",
        1434: "MSSQL Monitor",
        3306: "MySQL — database exposed",
        3389: "RDP — remote desktop, brute force target",
        4444: "Metasploit default — highly suspicious",
        5900: "VNC — remote desktop",
        6379: "Redis — often misconfigured",
        27017:"MongoDB — often exposed without auth",
    }

    for conn in psutil.net_connections(kind='inet'):
        if conn.status == 'LISTEN':
            port = conn.laddr.port
            ip = conn.laddr.ip
            proc = "unknown"
            try:
                if conn.pid:
                    proc = psutil.Process(conn.pid).name()
            except:
                pass

            if port in dangerous_ports:
                findings.append({
                    "type": "dangerous_open_port",
                    "port": port,
                    "process": proc,
                    "bound_ip": ip,
                    "risk": dangerous_ports[port],
                    "exposed_externally": ip in ("0.0.0.0", "::")
                })
                exposure = "EXTERNALLY EXPOSED" if ip in ("0.0.0.0", "::") else "localhost only"
                print(f"  ⚠  Port {port} open ({exposure}) — {dangerous_ports[port]}")
                print(f"      Process: {proc}")
            else:
                print(f"  OK  Port {port} open — {proc} ({ip})")

    if not findings:
        print("  No dangerous open ports found.")
    return findings

def test_rdp_config():
    """Check RDP security configuration."""
    print(f"\n[{ts()}] Testing RDP configuration ...")
    findings = []

    # Is RDP enabled?
    rdp_enabled = run_ps("""
(Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server').fDenyTSConnections
""")
    rdp_on = rdp_enabled.strip() == "0"
    print(f"  RDP enabled: {rdp_on}")

    if rdp_on:
        # Check NLA (Network Level Authentication)
        nla = run_ps("""
(Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp').UserAuthentication
""")
        nla_on = nla.strip() == "1"
        print(f"  Network Level Authentication: {nla_on}")

        if not nla_on:
            findings.append({
                "type": "rdp_no_nla",
                "note": "RDP enabled without NLA — vulnerable to credential attacks"
            })
            print(f"  ⚠  RDP on without NLA — this is a significant risk")

        # Check encryption level
        enc = run_ps("""
(Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp').MinEncryptionLevel
""")
        print(f"  Encryption level: {enc.strip()}")
        if enc.strip() in ["0", "1", "2"]:
            findings.append({
                "type": "rdp_weak_encryption",
                "level": enc.strip(),
                "note": "RDP encryption level is weak"
            })
            print(f"  ⚠  RDP encryption level is weak")
    else:
        print("  RDP is disabled — good.")

    return findings

def test_smb_config():
    """Check SMB security configuration."""
    print(f"\n[{ts()}] Testing SMB configuration ...")
    findings = []

    # SMBv1 (extremely dangerous - WannaCry vector)
    smb1 = run_ps("Get-SmbServerConfiguration | Select-Object -ExpandProperty EnableSMB1Protocol")
    smb1_on = smb1.strip().lower() == "true"
    print(f"  SMBv1 enabled: {smb1_on}")
    if smb1_on:
        findings.append({
            "type": "smb1_enabled",
            "note": "SMBv1 enabled — WannaCry/EternalBlue vulnerability vector"
        })
        print(f"  ⚠  CRITICAL: SMBv1 is enabled — this is the WannaCry attack vector")

    # SMB signing
    signing = run_ps("Get-SmbServerConfiguration | Select-Object -ExpandProperty RequireSecuritySignature")
    print(f"  SMB signing required: {signing.strip()}")
    if signing.strip().lower() == "false":
        findings.append({
            "type": "smb_signing_disabled",
            "note": "SMB signing not required — vulnerable to relay attacks"
        })
        print(f"  ⚠  SMB signing not required — relay attack risk")

    # Open shares
    shares = parse_ps_json("Get-SmbShare | Select-Object Name, Path, Description | ConvertTo-Json")
    print(f"  Open shares: {len(shares)}")
    for s in shares:
        print(f"    Share: {s.get('Name')} → {s.get('Path')}")

    return findings

def test_firewall():
    """Check Windows Firewall configuration."""
    print(f"\n[{ts()}] Testing firewall configuration ...")
    findings = []

    profiles = parse_ps_json("""
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, 
    DefaultOutboundAction | ConvertTo-Json
""")

    for p in profiles:
        name = p.get('Name')
        enabled = p.get('Enabled')
        inbound = p.get('DefaultInboundAction')
        print(f"  Profile: {name} — Enabled: {enabled} — Default inbound: {inbound}")

        if not enabled:
            findings.append({
                "type": "firewall_disabled",
                "profile": name,
                "note": f"Firewall disabled for {name} profile"
            })
            print(f"  ⚠  Firewall disabled for {name} profile")

        if inbound == "Allow":
            findings.append({
                "type": "firewall_allows_all_inbound",
                "profile": name,
                "note": f"Default inbound action is Allow for {name}"
            })
            print(f"  ⚠  Default inbound is Allow for {name} — should be Block")

    return findings

def test_windows_update():
    """Check for missing Windows security updates."""
    print(f"\n[{ts()}] Checking Windows Update status ...")
    findings = []

    # Last update check
    last_check = run_ps("""
(New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastSearchSuccessDate
""")
    print(f"  Last update search: {last_check}")

    # Pending updates
    pending = run_ps("""
$updateSession = New-Object -ComObject Microsoft.Update.Session
$updateSearcher = $updateSession.CreateUpdateSearcher()
try {
    $results = $updateSearcher.Search("IsInstalled=0 and Type='Software'")
    Write-Output $results.Updates.Count
} catch {
    Write-Output "Unable to check"
}
""")
    print(f"  Pending updates: {pending.strip()}")

    try:
        count = int(pending.strip())
        if count > 0:
            findings.append({
                "type": "pending_updates",
                "count": count,
                "note": f"{count} updates pending installation"
            })
            print(f"  ⚠  {count} updates pending — run Windows Update")
    except:
        pass

    return findings

def test_password_policy():
    """Check local password policy."""
    print(f"\n[{ts()}] Checking password policy ...")
    findings = []

    result = run_ps("net accounts")
    print(f"  {result}")

    if "0 days" in result.lower() or "never" in result.lower():
        findings.append({
            "type": "weak_password_policy",
            "note": "Password expiration may not be configured"
        })

    # Check if guest account is enabled
    guest = run_ps("Get-LocalUser -Name Guest | Select-Object -ExpandProperty Enabled")
    print(f"  Guest account enabled: {guest.strip()}")
    if guest.strip().lower() == "true":
        findings.append({
            "type": "guest_account_enabled",
            "note": "Guest account is enabled — security risk"
        })
        print(f"  ⚠  Guest account is enabled")

    return findings

def test_autorun():
    """Check AutoRun/AutoPlay settings."""
    print(f"\n[{ts()}] Checking AutoRun configuration ...")
    findings = []

    autorun = run_ps("""
(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' 
    -ErrorAction SilentlyContinue).NoDriveTypeAutoRun
""")
    print(f"  AutoRun policy value: {autorun.strip()}")

    if autorun.strip() not in ["255", "0xFF"]:
        findings.append({
            "type": "autorun_enabled",
            "value": autorun.strip(),
            "note": "AutoRun not fully disabled — USB attack vector"
        })
        print(f"  ⚠  AutoRun not fully disabled — USB drives could auto-execute")
    else:
        print(f"  AutoRun fully disabled — good.")

    return findings

def test_unnecessary_services():
    """Flag high-risk services that are running unnecessarily."""
    print(f"\n[{ts()}] Checking for unnecessary high-risk services ...")
    findings = []

    risky_services = {
        "TelnetSvc":   "Telnet — unencrypted remote access",
        "SharedAccess": "Internet Connection Sharing",
        "RemoteRegistry": "Remote Registry — allows remote registry edits",
        "Messenger":   "Messenger service",
        "Browser":     "Computer Browser — SMB enumeration",
        "SNMP":        "SNMP — information disclosure",
        "Fax":         "Fax service",
    }

    for svc_name, description in risky_services.items():
        status = run_ps(f"""
try {{
    $s = Get-Service -Name '{svc_name}' -ErrorAction Stop
    Write-Output $s.Status
}} catch {{
    Write-Output 'NotInstalled'
}}
""")
        status = status.strip()
        if status == "Running":
            findings.append({
                "type": "risky_service_running",
                "service": svc_name,
                "description": description,
                "note": f"{svc_name} is running — consider disabling"
            })
            print(f"  ⚠  {svc_name} is Running — {description}")
        else:
            print(f"  OK  {svc_name}: {status}")

    if not findings:
        print("  No unnecessary high-risk services running.")
    return findings

def run():
    print("=" * 60)
    print(f"  Self-Assessment Security Tester")
    print(f"  Started: {ts()}")
    print("  Testing YOUR OWN machine only")
    print("=" * 60)

    report = {
        "started": ts(),
        "open_ports":            test_open_ports(),
        "rdp_config":            test_rdp_config(),
        "smb_config":            test_smb_config(),
        "firewall":              test_firewall(),
        "windows_update":        test_windows_update(),
        "password_policy":       test_password_policy(),
        "autorun":               test_autorun(),
        "unnecessary_services":  test_unnecessary_services(),
    }

    total = sum(len(v) for v in report.values() if isinstance(v, list))
    report["finished"] = ts()
    report["total_findings"] = total

    print("\n" + "=" * 60)
    print(f"  ASSESSMENT COMPLETE | {ts()}")
    print(f"  Total issues found: {total}")
    if total == 0:
        print("  No significant vulnerabilities found.")
    else:
        print("  Review findings above and address high priority items first.")
        print("  Priority order: SMBv1 > Firewall > RDP > Updates > Services")
    print("=" * 60)

    with open(LOG_FILE, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\nFull report saved to {LOG_FILE}")

if __name__ == "__main__":
    run()
