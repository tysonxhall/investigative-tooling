#!/usr/bin/env python3
"""
Surveillance Detector
Looks for signs your machine is being monitored:
  - Unexpected listening ports
  - Beaconing (repeated connections to same external IP)
  - Connections to known surveillance/spyware infrastructure
  - Processes with suspicious network behavior
  - Hidden or misnamed processes making connections

Run with admin/root for full visibility.
pip install psutil requests
"""

import psutil
import socket
import time
import datetime
import json
import subprocess
import platform
import os
import collections
import ipaddress
from pathlib import Path

# ── Config ────────────────────────────────────────────────────────────────────
SCAN_DURATION   = 120        # seconds to watch for beaconing
BEACON_INTERVAL = 10         # seconds between scans
BEACON_THRESHOLD = 4         # repeated connections = suspicious
LOG_FILE        = "surveillance_report.json"

# Known legitimate listener ports (expand for your setup)
EXPECTED_LISTENERS = {80, 443, 22, 53, 631, 5353, 1024}

# IPs/ranges known to be associated with commercial surveillance / stalkerware C2
# (public threat intel - not exhaustive)
SUSPICIOUS_RANGES = [
    "185.220.",   # Tor exit / surveillance proxies
    "194.165.",   # known spyware hosting
    "91.108.",    # Telegram (fine) but also abused
]

# Process names that are commonly used by RATs / spyware
SUSPICIOUS_PROC_NAMES = [
    "remcos", "nanocore", "asyncrat", "njrat", "darkcomet",
    "teamviewer", "anydesk", "ammyy", "radmin",   # remote access - flag for review
    "meterpreter", "beacon",                        # metasploit / cobalt strike
]

# ── Helpers ───────────────────────────────────────────────────────────────────
def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def is_private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return False

def is_loopback(ip):
    try:
        return ipaddress.ip_address(ip).is_loopback
    except Exception:
        return False

def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None

def geoip_lookup(ip):
    """Free geoip lookup, no API key needed."""
    try:
        import urllib.request
        with urllib.request.urlopen(f"http://ip-api.com/json/{ip}?fields=country,regionName,city,org,isp,as", timeout=5) as r:
            return json.loads(r.read().decode())
    except Exception:
        return {}

def traceroute(ip, max_hops=12):
    system = platform.system()
    try:
        if system == "Windows":
            cmd = ["tracert", "-d", "-h", str(max_hops), ip]
        else:
            cmd = ["traceroute", "-m", str(max_hops), "-n", ip]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return result.stdout.strip()
    except Exception as e:
        return f"failed: {e}"

def get_proc_info(pid):
    try:
        p = psutil.Process(pid)
        return {
            "name": p.name(),
            "exe":  p.exe(),
            "cmdline": " ".join(p.cmdline()),
            "username": p.username(),
            "created": datetime.datetime.fromtimestamp(p.create_time()).strftime("%Y-%m-%d %H:%M:%S"),
        }
    except Exception:
        return {"name": "unknown", "exe": "unknown", "cmdline": "", "username": "", "created": ""}

# ── Checks ────────────────────────────────────────────────────────────────────

def check_listeners():
    """Find processes listening for inbound connections."""
    findings = []
    for conn in psutil.net_connections(kind='inet'):
        if conn.status == "LISTEN":
            port = conn.laddr.port
            proc = get_proc_info(conn.pid) if conn.pid else {}
            suspicious = port not in EXPECTED_LISTENERS and port < 49152
            findings.append({
                "port": port,
                "process": proc.get("name"),
                "exe": proc.get("exe"),
                "cmdline": proc.get("cmdline"),
                "suspicious": suspicious,
                "note": "Unexpected listening port" if suspicious else "OK"
            })
    return findings

def check_suspicious_processes():
    """Look for processes with names matching known RATs/spyware."""
    findings = []
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'username']):
        name = (proc.info.get('name') or '').lower()
        for bad in SUSPICIOUS_PROC_NAMES:
            if bad in name:
                findings.append({
                    "pid": proc.info['pid'],
                    "name": proc.info['name'],
                    "exe": proc.info.get('exe'),
                    "cmdline": " ".join(proc.info.get('cmdline') or []),
                    "username": proc.info.get('username'),
                    "matched_pattern": bad,
                })
    return findings

def check_misnamed_processes():
    """
    Processes hiding in system locations or using misleading names.
    e.g. 'svchost.exe' running from an unusual path on Windows.
    """
    findings = []
    system = platform.system()
    if system == "Windows":
        legit_paths = ["c:\\windows\\system32", "c:\\windows\\syswow64"]
        watch_names = ["svchost.exe", "csrss.exe", "lsass.exe", "winlogon.exe"]
        for proc in psutil.process_iter(['pid', 'name', 'exe']):
            name = (proc.info.get('name') or '').lower()
            exe  = (proc.info.get('exe')  or '').lower()
            if name in watch_names:
                if not any(exe.startswith(p) for p in legit_paths):
                    findings.append({
                        "pid": proc.info['pid'],
                        "name": proc.info['name'],
                        "exe": proc.info.get('exe'),
                        "note": "System process name running from unexpected location"
                    })
    else:
        # On Linux/Mac, flag processes running from /tmp or /dev/shm
        for proc in psutil.process_iter(['pid', 'name', 'exe']):
            exe = proc.info.get('exe') or ''
            if any(exe.startswith(p) for p in ['/tmp/', '/dev/shm/', '/var/tmp/']):
                findings.append({
                    "pid": proc.info['pid'],
                    "name": proc.info['name'],
                    "exe": exe,
                    "note": "Process running from temp/memory-backed path"
                })
    return findings

def watch_beaconing(duration=SCAN_DURATION, interval=BEACON_INTERVAL):
    """
    Watch for beaconing: a process that repeatedly phones home
    to the same external IP on a regular schedule.
    """
    print(f"\n[{ts()}] Watching for beaconing over {duration}s ...")
    connection_counts = collections.defaultdict(lambda: collections.defaultdict(int))
    # key: (process_name, remote_ip) -> count

    end = time.time() + duration
    while time.time() < end:
        for conn in psutil.net_connections(kind='inet'):
            if not conn.raddr:
                continue
            ip = conn.raddr.ip
            if is_private(ip) or is_loopback(ip):
                continue
            proc = get_proc_info(conn.pid) if conn.pid else {"name": "unknown"}
            key = (proc["name"], ip)
            connection_counts[key]["count"] += 1
            connection_counts[key]["port"] = conn.raddr.port
            connection_counts[key]["exe"]  = proc.get("exe", "")
        time.sleep(interval)

    # Flag anything that beaconed repeatedly
    beacons = []
    for (proc_name, ip), data in connection_counts.items():
        if data["count"] >= BEACON_THRESHOLD:
            geo  = geoip_lookup(ip)
            rdns = reverse_dns(ip)
            beacons.append({
                "process": proc_name,
                "exe": data.get("exe"),
                "remote_ip": ip,
                "remote_port": data.get("port"),
                "contact_count": data["count"],
                "hostname": rdns,
                "country": geo.get("country"),
                "city": geo.get("city"),
                "org": geo.get("org"),
                "isp": geo.get("isp"),
                "suspicious": True,
                "note": f"Contacted {data['count']} times in {duration}s"
            })
    return beacons

def check_known_suspicious_ips():
    """Check current connections against known bad ranges."""
    findings = []
    for conn in psutil.net_connections(kind='inet'):
        if not conn.raddr:
            continue
        ip = conn.raddr.ip
        for bad_range in SUSPICIOUS_RANGES:
            if ip.startswith(bad_range):
                proc = get_proc_info(conn.pid) if conn.pid else {}
                geo  = geoip_lookup(ip)
                findings.append({
                    "remote_ip": ip,
                    "remote_port": conn.raddr.port,
                    "process": proc.get("name"),
                    "exe": proc.get("exe"),
                    "matched_range": bad_range,
                    "country": geo.get("country"),
                    "org": geo.get("org"),
                    "note": "IP matches known surveillance/suspicious range"
                })
    return findings

# ── Main ──────────────────────────────────────────────────────────────────────

def run():
    print("=" * 60)
    print("  Surveillance Detector")
    print(f"  Started: {ts()}")
    print("=" * 60)

    report = {"started": ts(), "findings": {}}

    # 1. Listening ports
    print(f"\n[{ts()}] Checking listening ports ...")
    listeners = check_listeners()
    suspicious_listeners = [l for l in listeners if l["suspicious"]]
    report["findings"]["listeners"] = listeners
    print(f"  Total listeners: {len(listeners)}, suspicious: {len(suspicious_listeners)}")
    for l in suspicious_listeners:
        print(f"  ⚠  Port {l['port']} — {l['process']} ({l['exe']})")

    # 2. Known bad processes
    print(f"\n[{ts()}] Checking for known spyware/RAT process names ...")
    bad_procs = check_suspicious_processes()
    report["findings"]["suspicious_processes"] = bad_procs
    if bad_procs:
        for p in bad_procs:
            print(f"  ⚠  {p['name']} (pid {p['pid']}) matched pattern '{p['matched_pattern']}'")
    else:
        print("  None found.")

    # 3. Misnamed/mislocated processes
    print(f"\n[{ts()}] Checking for misnamed or mislocated system processes ...")
    misnamed = check_misnamed_processes()
    report["findings"]["misnamed_processes"] = misnamed
    if misnamed:
        for p in misnamed:
            print(f"  ⚠  {p['name']} running from {p['exe']}: {p['note']}")
    else:
        print("  None found.")

    # 4. Known bad IP ranges
    print(f"\n[{ts()}] Checking current connections against suspicious IP ranges ...")
    bad_ips = check_known_suspicious_ips()
    report["findings"]["suspicious_ip_connections"] = bad_ips
    if bad_ips:
        for c in bad_ips:
            print(f"  ⚠  {c['process']} → {c['remote_ip']} ({c['org']}, {c['country']})")
    else:
        print("  None found.")

    # 5. Beaconing watch (takes SCAN_DURATION seconds)
    beacons = watch_beaconing()
    report["findings"]["beaconing"] = beacons
    if beacons:
        print(f"\n  Beaconing detected ({len(beacons)} entries):")
        for b in beacons:
            print(f"  ⚠  {b['process']} → {b['remote_ip']} ({b['org']}, {b['country']}) x{b['contact_count']}")
    else:
        print("  No beaconing detected.")

    # ── Summary ───────────────────────────────────────────────────────────────
    total_warnings = (
        len(suspicious_listeners) +
        len(bad_procs) +
        len(misnamed) +
        len(bad_ips) +
        len(beacons)
    )

    report["finished"] = ts()
    report["total_warnings"] = total_warnings

    print("\n" + "=" * 60)
    print(f"  TOTAL WARNINGS: {total_warnings}")
    if total_warnings == 0:
        print("  No obvious surveillance indicators found.")
    else:
        print("  Review the findings above and check surveillance_report.json")
        print("  Investigate high-beacon-count processes first.")
    print("=" * 60)

    with open(LOG_FILE, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\nFull report saved to {LOG_FILE}")

if __name__ == "__main__":
    run()
