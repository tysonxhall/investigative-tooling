#!/usr/bin/env python3
"""
Deep Device Profiler
Gets full details on every device connected to your machine:
- Hardware IDs, vendor/product codes
- Driver info and dates
- MAC addresses and network adapters
- USB device full identifiers
- Bluetooth devices
- Any IP addresses assigned to adapters
Run as Administrator for full results.
pip install psutil
"""

import psutil
import subprocess
import datetime
import json
import os
import socket
import struct

LOG_FILE = os.path.expanduser("~/Downloads/device_profile_report.json")

def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def run_ps(command):
    """Run a PowerShell command and return output."""
    try:
        result = subprocess.run(
            ["powershell", "-Command", command],
            capture_output=True, text=True, timeout=20
        )
        return result.stdout.strip()
    except Exception as e:
        return f"Error: {e}"

def parse_ps_json(command):
    """Run PowerShell and parse JSON output."""
    try:
        result = subprocess.run(
            ["powershell", "-Command", command],
            capture_output=True, text=True, timeout=20
        )
        text = result.stdout.strip()
        if not text:
            return []
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return [parsed]
        return parsed
    except:
        return []

def profile_network_adapters():
    """Get full details on every network adapter including MAC and IP."""
    print(f"\n[{ts()}] Profiling network adapters ...")
    adapters = []

    raw = parse_ps_json("""
Get-NetAdapter | Select-Object Name, InterfaceDescription, MacAddress, Status, 
    LinkSpeed, MediaType, PhysicalMediaType, DriverFileName, DriverVersion, 
    DriverDate, ifIndex | ConvertTo-Json
""")

    for a in raw:
        name = a.get('Name', '')
        idx  = a.get('ifIndex')

        # Get IP addresses for this adapter
        ips = parse_ps_json(f"""
Get-NetIPAddress -InterfaceIndex {idx} -ErrorAction SilentlyContinue | 
    Select-Object IPAddress, AddressFamily, PrefixLength | ConvertTo-Json
""") if idx else []

        # Get DNS servers
        dns = run_ps(f"Get-DnsClientServerAddress -InterfaceIndex {idx} -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses")

        entry = {
            "name": name,
            "description": a.get('InterfaceDescription'),
            "mac_address": a.get('MacAddress'),
            "status": a.get('Status'),
            "link_speed": a.get('LinkSpeed'),
            "media_type": a.get('MediaType'),
            "physical_media": a.get('PhysicalMediaType'),
            "driver_file": a.get('DriverFileName'),
            "driver_version": a.get('DriverVersion'),
            "driver_date": str(a.get('DriverDate', '')),
            "ip_addresses": ips,
            "dns_servers": [d.strip() for d in dns.splitlines() if d.strip()],
        }
        adapters.append(entry)

        print(f"\n  Adapter: {name}")
        print(f"    Description : {entry['description']}")
        print(f"    MAC Address : {entry['mac_address']}")
        print(f"    Status      : {entry['status']}")
        print(f"    Speed       : {entry['link_speed']}")
        print(f"    Driver      : {entry['driver_file']} v{entry['driver_version']}")
        for ip in ips:
            fam = "IPv4" if ip.get('AddressFamily') == 2 else "IPv6"
            print(f"    IP ({fam})  : {ip.get('IPAddress')}/{ip.get('PrefixLength')}")
        if dns.strip():
            print(f"    DNS Servers : {dns.strip()}")

    return adapters

def profile_usb_devices():
    """Get deep info on every USB device."""
    print(f"\n[{ts()}] Profiling USB devices ...")

    raw = parse_ps_json("""
Get-PnpDevice -Class USB -ErrorAction SilentlyContinue | 
    Select-Object Status, Class, FriendlyName, InstanceId, 
    Manufacturer, Present | ConvertTo-Json
""")

    devices = []
    for d in raw:
        instance_id = d.get('InstanceId', '')
        
        # Extract vendor/product IDs from instance ID
        vid = pid = "unknown"
        if "VID_" in instance_id:
            try:
                vid = instance_id.split("VID_")[1][:4]
            except: pass
        if "PID_" in instance_id:
            try:
                pid = instance_id.split("PID_")[1][:4]
            except: pass

        # Get driver details for this device
        driver = run_ps(f"""
Get-PnpDeviceProperty -InstanceId '{instance_id}' -KeyName 
    DEVPKEY_Device_DriverVersion,DEVPKEY_Device_DriverDate,DEVPKEY_Device_DriverProvider 
    -ErrorAction SilentlyContinue | Select-Object KeyName, Data | ConvertTo-Json
""")

        entry = {
            "name": d.get('FriendlyName', 'Unknown'),
            "status": d.get('Status'),
            "manufacturer": d.get('Manufacturer'),
            "instance_id": instance_id,
            "vendor_id": vid,
            "product_id": pid,
            "present": d.get('Present'),
        }
        devices.append(entry)

        status_icon = "✓" if d.get('Status') == 'OK' else "⚠"
        print(f"  {status_icon} {entry['name']}")
        print(f"      Manufacturer : {entry['manufacturer']}")
        print(f"      Vendor ID    : {vid}  Product ID: {pid}")
        print(f"      Instance     : {instance_id[:60]}")

    return devices

def profile_audio_devices():
    """Deep profile of all audio devices."""
    print(f"\n[{ts()}] Profiling audio devices ...")

    raw = parse_ps_json("""
Get-PnpDevice -Class AudioEndpoint,Media -ErrorAction SilentlyContinue |
    Select-Object Status, Class, FriendlyName, InstanceId, Manufacturer, Present | ConvertTo-Json
""")

    devices = []
    for d in raw:
        entry = {
            "name": d.get('FriendlyName', 'Unknown'),
            "class": d.get('Class'),
            "status": d.get('Status'),
            "manufacturer": d.get('Manufacturer'),
            "instance_id": d.get('InstanceId', ''),
            "present": d.get('Present'),
        }
        devices.append(entry)
        icon = "✓" if d.get('Status') == 'OK' else "⚠"
        print(f"  {icon} [{entry['class']}] {entry['name']}")
        print(f"      Manufacturer : {entry['manufacturer']}")
        print(f"      Instance     : {entry['instance_id'][:60]}")

    return devices

def profile_bluetooth_devices():
    """List all Bluetooth devices ever paired or connected."""
    print(f"\n[{ts()}] Profiling Bluetooth devices ...")

    raw = parse_ps_json("""
Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue |
    Select-Object Status, FriendlyName, InstanceId, Manufacturer, Present | ConvertTo-Json
""")

    devices = []
    for d in raw:
        # Extract BT address from instance ID if present
        instance = d.get('InstanceId', '')
        bt_addr = "unknown"
        if "_" in instance:
            parts = instance.split("_")
            if len(parts) > 1:
                bt_addr = parts[-1][:12]

        entry = {
            "name": d.get('FriendlyName', 'Unknown'),
            "status": d.get('Status'),
            "manufacturer": d.get('Manufacturer'),
            "instance_id": instance,
            "bt_address": bt_addr,
            "currently_present": d.get('Present'),
        }
        devices.append(entry)
        icon = "✓" if d.get('Present') else "○"
        print(f"  {icon} {entry['name']} (currently {'connected' if d.get('Present') else 'not connected'})")
        print(f"      Manufacturer  : {entry['manufacturer']}")
        print(f"      BT Address    : {bt_addr}")

    if not devices:
        print("  No Bluetooth devices found.")
    return devices

def profile_cameras():
    """Deep profile of cameras."""
    print(f"\n[{ts()}] Profiling camera devices ...")

    raw = parse_ps_json("""
Get-PnpDevice -Class Camera,Image -ErrorAction SilentlyContinue |
    Select-Object Status, Class, FriendlyName, InstanceId, Manufacturer, Present | ConvertTo-Json
""")

    devices = []
    for d in raw:
        entry = {
            "name": d.get('FriendlyName', 'Unknown'),
            "class": d.get('Class'),
            "status": d.get('Status'),
            "manufacturer": d.get('Manufacturer'),
            "instance_id": d.get('InstanceId', ''),
            "present": d.get('Present'),
        }
        devices.append(entry)
        icon = "✓" if d.get('Status') == 'OK' else "⚠"
        print(f"  {icon} {entry['name']}")
        print(f"      Manufacturer : {entry['manufacturer']}")
        print(f"      Instance     : {entry['instance_id'][:60]}")
        print(f"      Present      : {entry['present']}")

    if not devices:
        print("  No camera devices found.")
    return devices

def profile_arp_table():
    """Show ARP table - all devices your machine has recently communicated with."""
    print(f"\n[{ts()}] Reading ARP table (recently seen network devices) ...")
    try:
        result = subprocess.run(["arp", "-a"], capture_output=True, text=True)
        lines = result.stdout.strip().splitlines()
        entries = []
        for line in lines:
            parts = line.split()
            if len(parts) >= 3 and parts[0][0].isdigit():
                entries.append({
                    "ip": parts[0],
                    "mac": parts[1],
                    "type": parts[2]
                })
                print(f"  IP: {parts[0]:<18} MAC: {parts[1]:<20} Type: {parts[2]}")
        return entries
    except Exception as e:
        print(f"  Error: {e}")
        return []

def run():
    print("=" * 60)
    print(f"  Deep Device Profiler")
    print(f"  Started: {ts()}")
    print("=" * 60)

    report = {
        "started": ts(),
        "network_adapters": profile_network_adapters(),
        "usb_devices":      profile_usb_devices(),
        "audio_devices":    profile_audio_devices(),
        "bluetooth_devices":profile_bluetooth_devices(),
        "cameras":          profile_cameras(),
        "arp_table":        profile_arp_table(),
    }

    report["finished"] = ts()

    print("\n" + "=" * 60)
    print(f"  Scan complete. Full report saved to:")
    print(f"  {LOG_FILE}")
    print("=" * 60)

    with open(LOG_FILE, "w") as f:
        json.dump(report, f, indent=2, default=str)

if __name__ == "__main__":
    run()
