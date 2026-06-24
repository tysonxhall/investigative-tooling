# Network Suspicious Activity Monitor
# Monitors your local network for suspicious activity
# Run as Administrator in PowerShell
# Requires: pip install psutil scapy (optional for deeper inspection)

import psutil
import socket
import time
import datetime
import json
import subprocess
import collections
import ipaddress
import os

LOG_FILE = os.path.expanduser("~/Downloads/network_alerts.log")
SCAN_INTERVAL = 5  # seconds
ALERT_THRESHOLD = 20  # connections per interval before alerting

# Ports commonly used by attackers/scanners
SUSPICIOUS_PORTS = {
    23, 2323,       # Telnet
    3389,           # RDP brute force
    1433, 3306,     # SQL servers
    4444, 4445,     # Metasploit defaults
    6666, 6667,     # IRC/botnets
    8080, 8443,     # proxy/alt web
    9001, 9030,     # Tor
}

def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def is_private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except:
        return False

def is_loopback(ip):
    try:
        return ipaddress.ip_address(ip).is_loopback
    except:
        return False

def get_local_ips():
    """Get all local IP addresses for this machine."""
    ips = set()
    for iface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET:
                ips.add(addr.address)
    return ips

def get_network_connections():
    """Get all current network connections."""
    conns = []
    for conn in psutil.net_connections(kind='inet'):
        if conn.raddr:
            conns.append({
                'local_ip': conn.laddr.ip,
                'local_port': conn.laddr.port,
                'remote_ip': conn.raddr.ip,
                'remote_port': conn.raddr.port,
                'status': conn.status,
                'pid': conn.pid
            })
    return conns

def get_proc_name(pid):
    try:
        return psutil.Process(pid).name()
    except:
        return "unknown"

def ping_host(ip, count=1):
    """Ping a host to check if it's alive."""
    try:
        result = subprocess.run(
            ["ping", "-n", str(count), "-w", "500", ip],
            capture_output=True, text=True, timeout=5
        )
        return "Reply from" in result.stdout
    except:
        return False

def scan_local_network():
    """
    Discover active devices on your local network
    by pinging the subnet.
    """
    local_ips = get_local_ips()
    subnet = None
    for ip in local_ips:
        if not ip.startswith("127."):
            parts = ip.split(".")
            subnet = f"{parts[0]}.{parts[1]}.{parts[2]}"
            break

    if not subnet:
        print("  Could not determine local subnet.")
        return []

    print(f"  Scanning subnet {subnet}.1-254 ...")
    active = []
    # Scan common range - adjust if your network is different
    for i in range(1, 255):
        ip = f"{subnet}.{i}"
        if ping_host(ip):
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except:
                hostname = "unknown"
            active.append({"ip": ip, "hostname": hostname})
            print(f"    Active host: {ip} ({hostname})")

    return active

def alert(msg, data=None):
    """Print and log an alert."""
    entry = {"time": ts(), "alert": msg}
    if data:
        entry["data"] = data
    line = json.dumps(entry)
    print(f"\n  ⚠  ALERT: {msg}")
    if data:
        print(f"     {json.dumps(data, indent=2)}")
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

def monitor():
    print("=" * 60)
    print(f"  Network Monitor | {ts()}")
    print(f"  Logging alerts to {LOG_FILE}")
    print("=" * 60)

    # First: scan local network for unknown devices
    print(f"\n[{ts()}] Scanning local network for active devices ...")
    devices = scan_local_network()
    print(f"\n  Found {len(devices)} active device(s) on your network.")
    if devices:
        print("  If you see an IP you don't recognize, that's worth investigating.")

    print(f"\n[{ts()}] Starting continuous connection monitor (Ctrl+C to stop) ...")

    seen_ips = set()
    connection_counts = collections.defaultdict(int)
    port_scan_tracker = collections.defaultdict(set)  # ip -> set of ports tried

    while True:
        conns = get_network_connections()
        current_remote_ips = collections.defaultdict(int)

        for c in conns:
            ip = c['remote_ip']
            port = c['remote_port']

            if is_loopback(ip):
                continue

            # Track connection counts per remote IP
            current_remote_ips[ip] += 1

            # Alert: connection to suspicious port
            if port in SUSPICIOUS_PORTS:
                proc = get_proc_name(c['pid'])
                alert(f"Connection to suspicious port {port}", {
                    "remote_ip": ip,
                    "port": port,
                    "process": proc,
                    "status": c['status']
                })

            # Alert: new external IP we haven't seen before
            if not is_private(ip) and ip not in seen_ips:
                proc = get_proc_name(c['pid'])
                seen_ips.add(ip)
                print(f"  [{ts()}] New external connection: {proc} → {ip}:{port}")

            # Track port scanning: same IP hitting many different ports
            if is_private(ip):
                port_scan_tracker[ip].add(port)
                if len(port_scan_tracker[ip]) > 10:
                    alert(f"Possible port scan from local device {ip}", {
                        "ports_tried": list(port_scan_tracker[ip])
                    })
                    port_scan_tracker[ip] = set()  # reset

        # Alert: single IP with too many simultaneous connections
        for ip, count in current_remote_ips.items():
            if count > ALERT_THRESHOLD:
                alert(f"High connection count from {ip}", {
                    "connections": count,
                    "threshold": ALERT_THRESHOLD
                })

        time.sleep(SCAN_INTERVAL)

if __name__ == "__main__":
    monitor()
