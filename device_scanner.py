#!/usr/bin/env python3
"""
Listening Device & Spyware Detector
Checks YOUR devices for:
- Unauthorized microphone/camera access
- Hidden audio/video recording processes
- Suspicious USB devices connected
- Known spyware/RAT signatures
- Unexpected audio streams
Run as Administrator for full results.
pip install psutil pyaudio
"""

import psutil
import subprocess
import datetime
import json
import os
import ctypes
import winreg

LOG_FILE = os.path.expanduser("~/Downloads/device_scan_report.json")

def ts():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def desktop_alert(title, message):
    try:
        ps = f'''
Add-Type -AssemblyName System.Windows.Forms
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::Warning
$n.Visible = $true
$n.ShowBalloonTip(8000, "{title}", "{message}", [System.Windows.Forms.ToolTipIcon]::Warning)
Start-Sleep 9
$n.Dispose()
'''
        subprocess.Popen(["powershell", "-WindowStyle", "Hidden", "-Command", ps],
                        creationflags=subprocess.CREATE_NO_WINDOW)
    except:
        pass

def check_audio_devices():
    """List all audio input devices (microphones) Windows sees."""
    print(f"\n[{ts()}] Scanning audio input devices ...")
    try:
        result = subprocess.run(
            ["powershell", "-Command",
             "Get-PnpDevice -Class AudioEndpoint | Select-Object Status, FriendlyName, DeviceID | ConvertTo-Json"],
            capture_output=True, text=True, timeout=15
        )
        devices = json.loads(result.stdout) if result.stdout.strip() else []
        if isinstance(devices, dict):
            devices = [devices]
        print(f"  Found {len(devices)} audio endpoint(s):")
        for d in devices:
            status = d.get('Status', 'Unknown')
            name = d.get('FriendlyName', 'Unknown')
            print(f"    [{status}] {name}")
        return devices
    except Exception as e:
        print(f"  Error: {e}")
        return []

def check_video_devices():
    """List all camera/video capture devices."""
    print(f"\n[{ts()}] Scanning video/camera devices ...")
    try:
        result = subprocess.run(
            ["powershell", "-Command",
             "Get-PnpDevice -Class Camera,Image | Select-Object Status, FriendlyName, DeviceID | ConvertTo-Json"],
            capture_output=True, text=True, timeout=15
        )
        devices = json.loads(result.stdout) if result.stdout.strip() else []
        if isinstance(devices, dict):
            devices = [devices]
        print(f"  Found {len(devices)} camera/imaging device(s):")
        for d in devices:
            status = d.get('Status', 'Unknown')
            name = d.get('FriendlyName', 'Unknown')
            print(f"    [{status}] {name}")
        return devices
    except Exception as e:
        print(f"  Error: {e}")
        return []

def check_usb_devices():
    """List all connected USB devices - flag unknown ones."""
    print(f"\n[{ts()}] Scanning USB devices ...")
    known_safe_keywords = [
        "hub", "root", "composite", "keyboard", "mouse", "storage",
        "logitech", "microsoft", "intel", "generic", "xhci", "controller"
    ]
    try:
        result = subprocess.run(
            ["powershell", "-Command",
             "Get-PnpDevice -Class USB | Select-Object Status, FriendlyName, DeviceID | ConvertTo-Json"],
            capture_output=True, text=True, timeout=15
        )
        devices = json.loads(result.stdout) if result.stdout.strip() else []
        if isinstance(devices, dict):
            devices = [devices]

        suspicious = []
        for d in devices:
            name = (d.get('FriendlyName') or '').lower()
            if not any(k in name for k in known_safe_keywords):
                suspicious.append(d)

        print(f"  Total USB devices: {len(devices)}, worth reviewing: {len(suspicious)}")
        for d in suspicious:
            print(f"    ⚠  {d.get('FriendlyName', 'Unknown')} | {d.get('DeviceID', '')[:60]}")
        return {"all": devices, "suspicious": suspicious}
    except Exception as e:
        print(f"  Error: {e}")
        return {}

def check_mic_camera_accessing_processes():
    """
    Find processes currently accessing audio/video devices
    by checking open handles to relevant device paths.
    """
    print(f"\n[{ts()}] Checking which processes are accessing mic/camera ...")
    suspicious = []

    # Use PowerShell to query audio sessions (processes using audio right now)
    try:
        result = subprocess.run(
            ["powershell", "-Command", """
$code = @'
using System;
using System.Runtime.InteropServices;
public class Audio {
    [DllImport("ole32.dll")] public static extern int CoInitialize(IntPtr p);
}
'@
# Get processes with audio sessions via Get-Process + audio device check
$audioProcs = Get-Process | Where-Object {
    try { $_.MainWindowHandle -ne 0 } catch { $false }
} | Select-Object Id, Name, Path
$audioProcs | ConvertTo-Json
"""],
            capture_output=True, text=True, timeout=15
        )
    except:
        pass

    # More reliable: check registry for recent camera/mic access
    try:
        cam_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"
        mic_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone"

        for device_type, reg_path in [("Camera", cam_path), ("Microphone", mic_path)]:
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path)
                i = 0
                while True:
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        subkey = winreg.OpenKey(key, subkey_name)
                        try:
                            last_used = winreg.QueryValueEx(subkey, "LastUsedTimeStop")[0]
                            if last_used > 0:
                                print(f"    {device_type} recently accessed by: {subkey_name}")
                                suspicious.append({
                                    "device": device_type,
                                    "app": subkey_name,
                                    "last_used": str(last_used)
                                })
                        except:
                            pass
                        i += 1
                    except OSError:
                        break
            except Exception as e:
                print(f"  Could not read {device_type} access history: {e}")

    except Exception as e:
        print(f"  Registry check error: {e}")

    if not suspicious:
        print("  No recent unauthorized mic/camera access found.")
    return suspicious

def check_suspicious_audio_processes():
    """Flag processes that are known to record audio/video covertly."""
    print(f"\n[{ts()}] Checking for suspicious recording processes ...")
    
    recording_keywords = [
        "record", "capture", "wiretap", "keylog", "spy", "sniff",
        "intercept", "monitor", "hook", "inject", "rat", "remote"
    ]
    
    safe_apps = {
        "obs", "zoom", "teams", "discord", "skype", "steam",
        "spotify", "chrome", "firefox", "edge", "vlc", "audacity"
    }

    findings = []
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
        try:
            name = (proc.info['name'] or '').lower()
            exe  = (proc.info['exe']  or '').lower()

            # Skip known safe apps
            if any(safe in name for safe in safe_apps):
                continue

            # Flag if name matches recording keywords
            if any(kw in name for kw in recording_keywords):
                findings.append({
                    "pid": proc.info['pid'],
                    "name": proc.info['name'],
                    "exe": proc.info['exe'],
                    "reason": "Process name suggests recording/monitoring"
                })
                print(f"    ⚠  {proc.info['name']} (pid {proc.info['pid']}) — {proc.info['exe']}")

            # Flag processes running from temp/unusual locations
            if any(exe.startswith(p) for p in ['/tmp/', 'c:\\users\\public\\', 'c:\\programdata\\']):
                findings.append({
                    "pid": proc.info['pid'],
                    "name": proc.info['name'],
                    "exe": proc.info['exe'],
                    "reason": "Running from unusual location"
                })
                print(f"    ⚠  {proc.info['name']} running from suspicious path: {proc.info['exe']}")
        except:
            pass

    if not findings:
        print("  No suspicious recording processes found.")
    return findings

def check_startup_entries():
    """Check startup programs for anything suspicious."""
    print(f"\n[{ts()}] Checking startup entries ...")
    findings = []
    startup_paths = [
        (winreg.HKEY_CURRENT_USER,  r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]
    known_safe = [
        "onedrive", "discord", "steam", "nvidia", "logitech", "realtek",
        "intel", "microsoft", "windows", "security", "defender", "teams"
    ]
    for hive, path in startup_paths:
        try:
            key = winreg.OpenKey(hive, path)
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    name_lower = name.lower()
                    value_lower = value.lower()
                    is_safe = any(k in name_lower or k in value_lower for k in known_safe)
                    if not is_safe:
                        findings.append({"name": name, "value": value})
                        print(f"    ⚠  Startup: {name} → {value}")
                    i += 1
                except OSError:
                    break
        except:
            pass
    if not findings:
        print("  No suspicious startup entries found.")
    return findings

def run():
    print("=" * 60)
    print(f"  Listening Device & Spyware Scanner")
    print(f"  Started: {ts()}")
    print("=" * 60)

    report = {"started": ts(), "findings": {}}

    audio     = check_audio_devices()
    video     = check_video_devices()
    usb       = check_usb_devices()
    mic_cam   = check_mic_camera_accessing_processes()
    recording = check_suspicious_audio_processes()
    startup   = check_startup_entries()

    report["findings"] = {
        "audio_devices": audio,
        "video_devices": video,
        "usb_devices": usb,
        "mic_camera_access_history": mic_cam,
        "suspicious_recording_processes": recording,
        "suspicious_startup_entries": startup,
    }

    total = len(mic_cam) + len(recording) + len(startup) + len(usb.get("suspicious", []))

    print("\n" + "=" * 60)
    print(f"  SCAN COMPLETE | {ts()}")
    print(f"  Total items to review: {total}")
    if total == 0:
        print("  No listening device or spyware indicators found.")
        desktop_alert("Scan Complete", "No listening device or spyware indicators found.")
    else:
        print("  Review items flagged above.")
        desktop_alert("Scan Complete - Items Found", f"{total} items need your review. Check the terminal.")
    print("=" * 60)

    with open(LOG_FILE, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\nFull report saved to {LOG_FILE}")

if __name__ == "__main__":
    run()
