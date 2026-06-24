import psutil
import socket
import time
import datetime
import json
import subprocess
import collections
import ipaddress
import os
import threading
import ctypes

LOG_FILE = os.path.expanduser("~/Downloads/network_alerts.log")
SCAN_INTERVAL = 5
ALERT_THRESHOLD = 20

SUSPICIOUS_PORTS = {
    23, 2323, 3389, 1433, 3306,
    4444, 4445, 6666, 6667,
    8080, 8443, 9001, 9030,
}

def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def is_private(ip):
    try: return ipaddress.ip_address(ip).is_private
    except: return False

def is_loopback(ip):
    try: return ipaddress.ip_address(ip).is_loopback
    except: return False

def desktop_alert(title, message):
    """Show a Windows desktop popup alert."""
    def _show():
        try:
            # Try PowerShell toast notification first
            ps_script = f'''
Add-Type -AssemblyName System.Windows.Forms
$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = [System.Drawing.SystemIcons]::Warning
$notify.Visible = $true
$notify.ShowBalloonTip(8000, "{title}", "{message}", [System.Windows.Forms.ToolTipIcon]::Warning)
Start-Sleep -Seconds 9
$notify.Dispose()
'''
            subprocess.Popen(
                ["powershell", "-WindowStyle", "Hidden", "-Command", ps_script],
                creationflags=subprocess.CREATE_NO_WINDOW
            )
        except Exception as e:
            # Fallback: Windows message box
            try:
                ctypes.windll.user32.MessageBoxW(0, message, f"⚠ {title}", 0x30)
            except:
                pass
    threading.Thread(target=_show, daemon=True).start()

def get_proc_name(pid):
    try: return psutil.Process(pid).name()
    except: return "unknown"

def get_network_connections():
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

def get_local_subnet():
    for iface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                parts = addr.address.split(".")
                return f"{parts[0]}.{parts[1]}.{parts[2]}"
    return None

def scan_local_network():
    subnet = get_local_subnet()
    if not subnet:
        print("  Could not determine subnet.")
        return []
    print(f"  Scanning {subnet}.1-254 ...")
    active = []
    for i in range(1, 255):
        ip = f"{subnet}.{i}"
        try:
            result = subprocess.run(
                ["ping", "-n", "1", "-w", "300", ip],
                capture_output=True, text=True, timeout=2
            )
            if "Reply from" in result.stdout:
                try: hostname = socket.gethostbyaddr(ip)[0]
                except: hostname = "unknown"
                active.append({"ip": ip, "hostname": hostname})
                print(f"    Active: {ip} ({hostname})")
        except:
            pass
    return active

def alert(title, msg, data=None):
    entry = {"time": ts(), "alert": title, "detail": msg}
    if data:
        entry["data"] = data
    print(f"\n  ⚠  ALERT [{ts()}]: {title}")
    print(f"     {msg}")
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")
    desktop_alert(title, msg)

def monitor():
    print("=" * 60)
    print(f"  Network Monitor + Desktop Alerts | {ts()}")
    print(f"  Log: {LOG_FILE}")
    print("=" * 60)

    print(f"\n[{ts()}] Scanning local network ...")
    devices = scan_local_network()
    print(f"\n  {len(devices)} device(s) found on your network.")
    if devices:
        print("  Check your router admin page (192.168.1.1) to verify each one.")

    # Show startup alert
    desktop_alert("Network Monitor Active", f"Monitoring started. {len(devices)} devices on your network.")

    print(f"\n[{ts()}] Monitoring connections (Ctrl+C to stop) ...")

    seen_ips = set()
    port_scan_tracker = collections.defaultdict(set)
    alerted_scans = set()

    while True:
        conns = get_network_connections()
        current_remote_counts = collections.defaultdict(int)

        for c in conns:
            ip = c['remote_ip']
            port = c['remote_port']

            if is_loopback(ip):
                continue

            current_remote_counts[ip] += 1

            # Suspicious port connection
            if port in SUSPICIOUS_PORTS:
                proc = get_proc_name(c['pid'])
                alert(
                    "Suspicious Port Connection",
                    f"{proc} connected to {ip}:{port}",
                    {"process": proc, "remote": f"{ip}:{port}", "status": c['status']}
                )

            # New external IP
            if not is_private(ip) and ip not in seen_ips:
                proc = get_proc_name(c['pid'])
                seen_ips.add(ip)
                print(f"  [{ts()}] New external: {proc} → {ip}:{port}")

            # Port scan detection (local device hitting many ports on you)
            if is_private(ip):
                port_scan_tracker[ip].add(port)
                if len(port_scan_tracker[ip]) > 10 and ip not in alerted_scans:
                    alert(
                        "Possible Port Scan Detected",
                        f"Local device {ip} probing multiple ports",
                        {"ip": ip, "ports": list(port_scan_tracker[ip])}
                    )
                    alerted_scans.add(ip)
                    port_scan_tracker[ip] = set()

        # High connection count
        for ip, count in current_remote_counts.items():
            if count > ALERT_THRESHOLD:
                alert(
                    "High Connection Count",
                    f"{ip} has {count} simultaneous connections (threshold: {ALERT_THRESHOLD})",
                    {"ip": ip, "count": count}
                )

        time.sleep(SCAN_INTERVAL)

if __name__ == "__main__":
    monitor()
