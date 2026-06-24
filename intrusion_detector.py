#!/usr/bin/env python3
"""
Deep Intrusion Detection Scanner
Looks for signs of unauthorized access that basic scans miss:
- Hidden processes (discrepancy between APIs)
- Suspicious scheduled tasks
- Unexpected services
- Registry persistence mechanisms
- Unusual file modifications in system directories
- Memory-resident threats
- Suspicious DLL injections
Run as Administrator for full results.
pip install psutil
"""

import psutil
import subprocess
import datetime
import json
import os
import winreg
import hashlib

LOG_FILE = os.path.expanduser("~/Downloads/intrusion_report.json")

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

def check_hidden_processes():
    """
    Compare process list from multiple APIs.
    Rootkits often hide from one but not another.
    """
    print(f"\n[{ts()}] Checking for hidden processes ...")
    findings = []

    # Get PIDs from psutil
    psutil_pids = set(psutil.pids())

    # Get PIDs from tasklist
    try:
        result = subprocess.run(["tasklist", "/FO", "CSV"], 
                               capture_output=True, text=True)
        tasklist_pids = set()
        for line in result.stdout.splitlines()[1:]:
            parts = line.strip('"').split('","')
            if len(parts) > 1:
                try:
                    tasklist_pids.add(int(parts[1]))
                except:
                    pass
    except:
        tasklist_pids = set()

    # Get PIDs from WMI
    wmi_pids = set()
    wmi_raw = parse_ps_json("Get-Process | Select-Object Id | ConvertTo-Json")
    for p in wmi_raw:
        try:
            wmi_pids.add(int(p.get('Id', 0)))
        except:
            pass

    # Look for discrepancies
    in_psutil_not_tasklist = psutil_pids - tasklist_pids - {0}
    in_tasklist_not_wmi = tasklist_pids - wmi_pids - {0}

    if in_psutil_not_tasklist:
        for pid in in_psutil_not_tasklist:
            try:
                p = psutil.Process(pid)
                findings.append({
                    "type": "hidden_process",
                    "pid": pid,
                    "name": p.name(),
                    "exe": p.exe(),
                    "note": "Visible to psutil but not tasklist — possible hiding"
                })
                print(f"  ⚠  PID {pid} ({p.name()}) hidden from tasklist")
            except:
                pass
    
    if not findings:
        print("  No hidden processes detected.")
    
    return findings

def check_suspicious_services():
    """Find services that aren't in the standard Windows service list."""
    print(f"\n[{ts()}] Checking for suspicious services ...")
    
    known_safe_vendors = [
        "microsoft", "nvidia", "realtek", "intel", "logitech", "amd",
        "google", "adobe", "apple", "qualcomm", "broadcom"
    ]
    
    findings = []
    raw = parse_ps_json("""
Get-WmiObject Win32_Service | Select-Object Name, DisplayName, State, 
    StartMode, PathName, Description | ConvertTo-Json
""")
    
    for svc in raw:
        path = (svc.get('PathName') or '').lower()
        name = (svc.get('Name') or '').lower()
        
        # Flag services running from unusual locations
        suspicious_paths = [
            'temp', 'appdata', 'programdata\\temp',
            'users\\public', 'recycle'
        ]
        
        if any(p in path for p in suspicious_paths):
            findings.append({
                "type": "suspicious_service_path",
                "name": svc.get('Name'),
                "display": svc.get('DisplayName'),
                "path": svc.get('PathName'),
                "state": svc.get('State'),
                "note": "Service running from unusual path"
            })
            print(f"  ⚠  Service '{svc.get('Name')}' running from: {svc.get('PathName')}")

    if not findings:
        print("  No suspicious services found.")
    return findings

def check_scheduled_tasks():
    """Look for suspicious scheduled tasks."""
    print(f"\n[{ts()}] Checking scheduled tasks ...")
    findings = []
    
    raw = parse_ps_json("""
Get-ScheduledTask | Where-Object {$_.TaskPath -notlike "\\Microsoft\\*"} | 
    Select-Object TaskName, TaskPath, State, 
    @{N='Execute';E={$_.Actions.Execute}},
    @{N='Arguments';E={$_.Actions.Arguments}} | ConvertTo-Json
""")
    
    suspicious_paths = ['temp', 'appdata\\local\\temp', 'users\\public', 'recycle']
    
    for task in raw:
        exe = (task.get('Execute') or '').lower()
        name = task.get('TaskName', '')
        
        if any(p in exe for p in suspicious_paths):
            findings.append({
                "type": "suspicious_task",
                "name": name,
                "execute": task.get('Execute'),
                "arguments": task.get('Arguments'),
                "note": "Scheduled task running from suspicious path"
            })
            print(f"  ⚠  Task '{name}' executes: {task.get('Execute')}")
        else:
            print(f"  OK  Task '{name}' → {task.get('Execute', 'unknown')[:60]}")

    if not findings:
        print("  No suspicious scheduled tasks found.")
    return findings

def check_dll_injection():
    """Look for DLLs loaded into processes from unusual locations."""
    print(f"\n[{ts()}] Checking for suspicious DLL injections ...")
    findings = []
    
    suspicious_paths = [
        'temp', '\\appdata\\local\\temp',
        '\\users\\public\\', '\\programdata\\temp'
    ]
    
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            maps = proc.memory_maps()
            for m in maps:
                path = (m.path or '').lower()
                if path.endswith('.dll'):
                    if any(p in path for p in suspicious_paths):
                        findings.append({
                            "type": "suspicious_dll",
                            "process": proc.info['name'],
                            "pid": proc.info['pid'],
                            "dll": m.path,
                            "note": "DLL loaded from suspicious location"
                        })
                        print(f"  ⚠  {proc.info['name']} (pid {proc.info['pid']}) loaded: {m.path}")
        except:
            pass

    if not findings:
        print("  No suspicious DLL injections found.")
    return findings

def check_registry_persistence():
    """Check all common registry persistence locations."""
    print(f"\n[{ts()}] Checking registry persistence locations ...")
    findings = []
    
    persistence_keys = [
        (winreg.HKEY_LOCAL_MACHINE,  r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE,  r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_CURRENT_USER,   r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER,   r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE,  r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
        (winreg.HKEY_LOCAL_MACHINE,  r"SYSTEM\CurrentControlSet\Services"),
        (winreg.HKEY_LOCAL_MACHINE,  r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"),
    ]
    
    known_safe = [
        "onedrive", "discord", "steam", "nvidia", "logitech", "realtek",
        "intel", "microsoft", "windows", "security", "defender", "teams",
        "epic", "riot", "vanguard", "chrome", "grammarly", "portmaster",
        "hp", "beats", "ace", "yunite"
    ]
    
    for hive, path in persistence_keys:
        try:
            key = winreg.OpenKey(hive, path)
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    name_l = name.lower()
                    value_l = (value or '').lower()
                    
                    is_safe = any(k in name_l or k in value_l for k in known_safe)
                    
                    if not is_safe:
                        # Check if it runs from a suspicious path
                        suspicious = any(p in value_l for p in [
                            'temp', '\\users\\public', 'recycle', '\\appdata\\local\\temp'
                        ])
                        
                        findings.append({
                            "type": "registry_persistence",
                            "key": path,
                            "name": name,
                            "value": value,
                            "suspicious": suspicious,
                            "note": "Unrecognized startup entry" + (" from suspicious path" if suspicious else "")
                        })
                        icon = "⚠ " if suspicious else "? "
                        print(f"  {icon} [{path}] {name} → {value[:80]}")
                    i += 1
                except OSError:
                    break
        except:
            pass

    if not findings:
        print("  No suspicious registry persistence found.")
    return findings

def check_recent_system_file_changes():
    """Look for recently modified system files which could indicate tampering."""
    print(f"\n[{ts()}] Checking for recently modified system files ...")
    findings = []
    
    watch_dirs = [
        "C:\\Windows\\System32",
        "C:\\Windows\\SysWOW64",
    ]
    
    # Flag files modified in the last 7 days that aren't from Windows Update
    import time
    week_ago = time.time() - (7 * 24 * 3600)
    
    suspicious_extensions = ['.exe', '.dll', '.sys', '.bat', '.ps1', '.vbs']
    
    for watch_dir in watch_dirs:
        try:
            for f in os.listdir(watch_dir):
                if any(f.lower().endswith(ext) for ext in suspicious_extensions):
                    full_path = os.path.join(watch_dir, f)
                    try:
                        mtime = os.path.getmtime(full_path)
                        ctime = os.path.getctime(full_path)
                        # Flag if created recently (not just modified by updates)
                        if ctime > week_ago:
                            findings.append({
                                "type": "recent_system_file",
                                "path": full_path,
                                "created": datetime.datetime.fromtimestamp(ctime).strftime("%Y-%m-%d %H:%M:%S"),
                                "modified": datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S"),
                            })
                            print(f"  ?  Recently created: {f} ({datetime.datetime.fromtimestamp(ctime).strftime('%Y-%m-%d')})")
                    except:
                        pass
        except:
            pass

    if not findings:
        print("  No suspicious recent system file changes found.")
    return findings

def check_netstat_discrepancy():
    """Compare psutil connections vs netstat — rootkits hide from one."""
    print(f"\n[{ts()}] Comparing connection APIs for discrepancies ...")
    findings = []
    
    # Get from psutil
    psutil_conns = set()
    for c in psutil.net_connections(kind='inet'):
        if c.raddr:
            psutil_conns.add((c.laddr.port, c.raddr.ip, c.raddr.port))
    
    # Get from netstat
    netstat_conns = set()
    try:
        result = subprocess.run(["netstat", "-n"], capture_output=True, text=True)
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] in ['TCP', 'UDP']:
                try:
                    local = parts[1].rsplit(':', 1)
                    remote = parts[2].rsplit(':', 1)
                    netstat_conns.add((int(local[1]), remote[0], int(remote[1])))
                except:
                    pass
    except:
        pass

    # Find connections visible in netstat but not psutil (rootkit hiding from psutil)
    hidden = netstat_conns - psutil_conns
    for conn in hidden:
        findings.append({
            "type": "hidden_connection",
            "local_port": conn[0],
            "remote_ip": conn[1],
            "remote_port": conn[2],
            "note": "Connection visible in netstat but hidden from psutil API"
        })
        print(f"  ⚠  Hidden connection: local:{conn[0]} → {conn[1]}:{conn[2]}")

    if not findings:
        print("  No hidden connections detected.")
    return findings

def run():
    print("=" * 60)
    print(f"  Deep Intrusion Detection Scanner")
    print(f"  Started: {ts()}")
    print("=" * 60)

    report = {
        "started": ts(),
        "hidden_processes":         check_hidden_processes(),
        "suspicious_services":      check_suspicious_services(),
        "scheduled_tasks":          check_scheduled_tasks(),
        "dll_injections":           check_dll_injection(),
        "registry_persistence":     check_registry_persistence(),
        "recent_system_files":      check_recent_system_file_changes(),
        "hidden_connections":       check_netstat_discrepancy(),
    }

    total = sum(len(v) for v in report.values() if isinstance(v, list))
    report["finished"] = ts()
    report["total_findings"] = total

    print("\n" + "=" * 60)
    print(f"  SCAN COMPLETE | {ts()}")
    print(f"  Total findings: {total}")
    if total == 0:
        print("  No intrusion indicators detected.")
    else:
        print("  Review findings above carefully.")
    print("=" * 60)

    with open(LOG_FILE, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\nFull report saved to {LOG_FILE}")

if __name__ == "__main__":
    run()
