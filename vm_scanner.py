#!/usr/bin/env python3
"""
Virtual Machine & Hypervisor Detector
Detects VMs or hypervisors that may be running on or beneath your OS:
- Hyper-V instances
- VMware/VirtualBox/QEMU processes and drivers
- Suspicious hypervisor indicators
- Unauthorized VM network adapters
- Rogue VM disk images
Run as Administrator for full results.
pip install psutil
"""

import psutil
import subprocess
import datetime
import json
import os
import winreg

LOG_FILE = os.path.expanduser("~/Downloads/vm_scan_report.json")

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

def check_hyperv():
    """Check if Hyper-V is enabled and list any VMs."""
    print(f"\n[{ts()}] Checking Hyper-V ...")
    findings = []

    # Check if Hyper-V feature is enabled
    hyperv_status = run_ps("""
Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V | 
    Select-Object -ExpandProperty State
""")
    print(f"  Hyper-V feature state: {hyperv_status}")

    if "Enabled" in hyperv_status:
        # List all VMs
        vms = parse_ps_json("""
Get-VM | Select-Object Name, State, CPUUsage, MemoryAssigned, 
    Uptime, Status, Path | ConvertTo-Json
""")
        if vms:
            print(f"  ⚠  Found {len(vms)} Hyper-V virtual machine(s):")
            for vm in vms:
                print(f"      Name   : {vm.get('Name')}")
                print(f"      State  : {vm.get('State')}")
                print(f"      Path   : {vm.get('Path')}")
                print(f"      Status : {vm.get('Status')}")
                findings.append({"type": "hyperv_vm", "details": vm})
        else:
            print("  Hyper-V enabled but no VMs found.")
    else:
        print("  Hyper-V not enabled.")

    return findings

def check_vm_processes():
    """Look for VMware, VirtualBox, QEMU, and other VM processes."""
    print(f"\n[{ts()}] Checking for VM platform processes ...")
    findings = []

    vm_signatures = {
        "vmware": ["vmware", "vmnat", "vmnetdhcp", "vmwaretray", "vmwareuser", "vmrun"],
        "virtualbox": ["virtualbox", "vboxsvc", "vboxheadless", "vboxmanage", "vboxtray"],
        "qemu": ["qemu", "qemu-system", "qemu-img"],
        "xen": ["xen", "xenservice", "xenstored"],
        "parallels": ["parallels", "prl_cc", "prl_disp"],
        "hyperv": ["vmms", "vmwp", "vmcompute"],
    }

    for proc in psutil.process_iter(['pid', 'name', 'exe', 'username']):
        try:
            name = (proc.info['name'] or '').lower()
            exe  = (proc.info['exe']  or '').lower()
            for platform, sigs in vm_signatures.items():
                if any(sig in name or sig in exe for sig in sigs):
                    entry = {
                        "type": "vm_process",
                        "platform": platform,
                        "pid": proc.info['pid'],
                        "name": proc.info['name'],
                        "exe": proc.info['exe'],
                        "user": proc.info['username'],
                    }
                    findings.append(entry)
                    print(f"  ⚠  [{platform}] {proc.info['name']} (pid {proc.info['pid']})")
                    print(f"      Path: {proc.info['exe']}")
                    print(f"      User: {proc.info['username']}")
        except:
            pass

    if not findings:
        print("  No VM platform processes found.")
    return findings

def check_vm_drivers():
    """Check for VM-related drivers installed on the system."""
    print(f"\n[{ts()}] Checking for VM drivers ...")
    findings = []

    vm_driver_sigs = [
        "vmware", "vbox", "vboxdrv", "vboxnetadp", "vboxnetflt",
        "vboxusbmon", "qemu", "xen", "virtio", "vmbus", "hyperkbd",
        "hypervisor", "vhdmp", "storvsc", "netvsc"
    ]

    try:
        drivers = parse_ps_json("""
Get-WmiObject Win32_SystemDriver | 
    Select-Object Name, DisplayName, PathName, State, StartMode | ConvertTo-Json
""")
        for d in drivers:
            name = (d.get('Name') or '').lower()
            path = (d.get('PathName') or '').lower()
            display = (d.get('DisplayName') or '').lower()
            if any(sig in name or sig in path or sig in display for sig in vm_driver_sigs):
                findings.append({
                    "type": "vm_driver",
                    "name": d.get('Name'),
                    "display": d.get('DisplayName'),
                    "path": d.get('PathName'),
                    "state": d.get('State'),
                })
                print(f"  ⚠  VM driver: {d.get('DisplayName')} ({d.get('Name')})")
                print(f"      Path  : {d.get('PathName')}")
                print(f"      State : {d.get('State')}")
    except Exception as e:
        print(f"  Error: {e}")

    if not findings:
        print("  No VM drivers found.")
    return findings

def check_vm_network_adapters():
    """Look for VM-created virtual network adapters."""
    print(f"\n[{ts()}] Checking for VM network adapters ...")
    findings = []

    vm_adapter_sigs = [
        "vmware", "virtualbox", "vbox", "hyper-v", "hyperv",
        "tap", "qemu", "virtio", "loopback"
    ]

    # Exclude known legitimate TAP adapters
    known_legitimate = ["expressvpn", "openvpn", "nordvpn", "protonvpn"]

    adapters = parse_ps_json("""
Get-NetAdapter | Select-Object Name, InterfaceDescription, 
    MacAddress, Status, ifIndex | ConvertTo-Json
""")

    for a in adapters:
        desc = (a.get('InterfaceDescription') or '').lower()
        name = (a.get('Name') or '').lower()
        if any(sig in desc or sig in name for sig in vm_adapter_sigs):
            is_known = any(k in desc for k in known_legitimate)
            findings.append({
                "type": "vm_network_adapter",
                "name": a.get('Name'),
                "description": a.get('InterfaceDescription'),
                "mac": a.get('MacAddress'),
                "status": a.get('Status'),
                "known_legitimate": is_known,
            })
            icon = "OK" if is_known else "⚠ "
            print(f"  {icon} {a.get('Name')} — {a.get('InterfaceDescription')}")
            print(f"      MAC    : {a.get('MacAddress')}")
            print(f"      Status : {a.get('Status')}")

    if not findings:
        print("  No VM network adapters found.")
    return findings

def check_vm_disk_images():
    """Search for VM disk image files on the system."""
    print(f"\n[{ts()}] Searching for VM disk images ...")
    findings = []

    vm_extensions = ['.vmdk', '.vhd', '.vhdx', '.vdi', '.qcow', '.qcow2', '.ova', '.ovf']
    search_dirs = [
        os.path.expanduser("~"),
        "C:\\Users\\Public",
        "C:\\ProgramData",
        "D:\\" if os.path.exists("D:\\") else None,
    ]

    for search_dir in search_dirs:
        if not search_dir or not os.path.exists(search_dir):
            continue
        for root, dirs, files in os.walk(search_dir):
            # Skip known VM storage locations that are legitimate
            dirs[:] = [d for d in dirs if d.lower() not in 
                      ['windows', 'system32', 'syswow64', '$recycle.bin']]
            for f in files:
                if any(f.lower().endswith(ext) for ext in vm_extensions):
                    full_path = os.path.join(root, f)
                    try:
                        size = os.path.getsize(full_path)
                        size_gb = size / (1024**3)
                        findings.append({
                            "type": "vm_disk_image",
                            "path": full_path,
                            "size_gb": round(size_gb, 2),
                            "extension": os.path.splitext(f)[1],
                        })
                        print(f"  ⚠  VM disk image: {full_path}")
                        print(f"      Size: {size_gb:.2f} GB")
                    except:
                        pass

    if not findings:
        print("  No VM disk images found.")
    return findings

def check_hypervisor_cpuid():
    """
    Check CPUID hypervisor bit — if set, you may be running inside a VM
    or a hypervisor is active beneath your OS.
    """
    print(f"\n[{ts()}] Checking for hypervisor CPUID bit ...")

    result = run_ps("""
$code = @'
using System;
using System.Runtime.InteropServices;
public class CPUID {
    [DllImport("kernel32.dll")]
    public static extern bool IsProcessorFeaturePresent(uint feature);
}
'@
Add-Type -TypeDefinition $code
# Check if running in a VM (hypervisor present bit)
$hyperv = [CPUID]::IsProcessorFeaturePresent(39)
Write-Output $hyperv
""")
    
    # Alternative simpler check
    result2 = run_ps("""
(Get-WmiObject -Class Win32_ComputerSystem).HypervisorPresent
""")
    
    print(f"  Hypervisor present (WMI): {result2}")
    
    finding = {
        "type": "hypervisor_check",
        "hypervisor_present_wmi": result2,
        "note": "True means a hypervisor is active — could be Hyper-V, WSL2, or malicious"
    }
    
    if result2.strip().lower() == "true":
        print(f"  ⚠  Hypervisor detected — check Hyper-V and WSL2 status")
    else:
        print(f"  No hypervisor detected at CPU level.")
    
    return finding

def check_wsl():
    """Check for Windows Subsystem for Linux instances."""
    print(f"\n[{ts()}] Checking Windows Subsystem for Linux (WSL) ...")
    findings = []

    result = run_ps("wsl --list --verbose 2>&1")
    if "Windows Subsystem for Linux" in result or "NAME" in result:
        print(f"  WSL instances found:")
        print(f"  {result}")
        findings.append({"type": "wsl_instance", "output": result})
    else:
        print("  No WSL instances found.")

    return findings

def run():
    print("=" * 60)
    print(f"  Virtual Machine & Hypervisor Scanner")
    print(f"  Started: {ts()}")
    print("=" * 60)

    report = {
        "started": ts(),
        "hyperv_vms":           check_hyperv(),
        "vm_processes":         check_vm_processes(),
        "vm_drivers":           check_vm_drivers(),
        "vm_network_adapters":  check_vm_network_adapters(),
        "vm_disk_images":       check_vm_disk_images(),
        "hypervisor_cpu":       check_hypervisor_cpuid(),
        "wsl_instances":        check_wsl(),
    }

    total = sum(len(v) for v in report.values() if isinstance(v, list))
    report["finished"] = ts()
    report["total_findings"] = total

    print("\n" + "=" * 60)
    print(f"  SCAN COMPLETE | {ts()}")
    print(f"  Total findings: {total}")
    if total == 0:
        print("  No unauthorized virtual machines or hypervisors detected.")
    else:
        print("  Review findings above.")
    print("=" * 60)

    with open(LOG_FILE, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"\nFull report saved to {LOG_FILE}")

if __name__ == "__main__":
    run()
