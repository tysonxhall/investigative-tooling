# Investigative Tooling

Lightweight Python scripts for host-based threat detection and investigative analysis. Built to automate surveillance detection, intrusion analysis, network anomaly monitoring, and device enumeration — tasks that would otherwise require manual review.

Developed as part of an independent OSINT and threat analysis practice. Each tool produces structured JSON output suitable for logging, reporting, or integration into broader investigative workflows.

AI-assisted development was used throughout — these tools were built iteratively using LLM assistance to accelerate scripting, validate logic, and stress-test detection coverage. That's intentional: the goal is investigative output, not unassisted code authorship.

---

## Tools by Category

---

### Host Security & Intrusion Detection

#### `security_assessment.py`
Comprehensive vulnerability audit of your own machine.

**What it catches:**
- Dangerous open ports exposed externally (SMB, RDP, Telnet, Metasploit defaults, database ports)
- RDP misconfiguration: NLA disabled, weak encryption levels
- SMBv1 enabled (WannaCry/EternalBlue attack vector)
- SMB signing disabled (relay attack risk)
- Windows Firewall disabled or permissive default inbound policy
- Pending Windows security updates
- Weak password policy and enabled Guest account
- AutoRun not fully disabled (USB attack vector)
- High-risk services running unnecessarily (Remote Registry, Telnet, SNMP, Computer Browser)

**Output:** `~/Downloads/security_assessment.json`

**Requirements:** `pip install psutil`

**Run:** `python security_assessment.py` — as Administrator for full results.

---

#### `intrusion_detector.py`
Deep scan for indicators of unauthorized access that basic tools miss.

**What it catches:**
- Hidden processes — cross-API discrepancy between psutil, tasklist, and WMI (rootkit indicator)
- Services running from suspicious paths (Temp, AppData, Public)
- Scheduled tasks executing from non-standard locations
- DLL injections from unusual filesystem paths
- Registry persistence across all common Run/RunOnce keys, Winlogon, and Image File Execution Options
- Recently created executables in System32/SysWOW64
- Connections visible in netstat but hidden from psutil (rootkit hiding behavior)

**Output:** `~/Downloads/intrusion_report.json`

**Requirements:** `pip install psutil`

**Run:** `python intrusion_detector.py` — as Administrator for full results.

---

### Surveillance & Spyware Detection

#### `surveillance_detector.py`
Detects indicators of surveillance or unauthorized monitoring on a host.

**What it catches:**
- Unexpected listening ports flagged against a configurable allowlist
- Known spyware and RAT process names (Remcos, NanoCore, AsyncRAT, Cobalt Strike beacon, etc.)
- Misnamed or mislocated system processes (e.g. `svchost.exe` running outside System32)
- Active connections to known suspicious IP ranges
- Beaconing behavior — processes repeatedly contacting the same external IP on a regular schedule

**Output:** `surveillance_report.json`

**Requirements:** `pip install psutil requests`

**Run:** `python surveillance_detector.py` — as Administrator/root for full visibility.

---

#### `device_scanner.py`
Focused spyware and listening device detector with Windows desktop alerts.

**What it catches:**
- Unauthorized microphone and camera access — checks registry consent store for recent access history by app
- Suspicious audio/video recording processes by name and execution path
- Unknown USB devices flagged against a safe-keyword allowlist
- Suspicious startup entries in common Run registry keys
- All audio endpoints and camera/imaging devices currently visible to Windows

**Also includes:**
- Windows desktop balloon notification on scan completion
- Flags processes running from Temp or Public paths

**Output:** `~/Downloads/device_scan_report.json`

**Requirements:** `pip install psutil`

**Run:** `python device_scanner.py` — as Administrator for full registry and device visibility.

---

### Network Monitoring

#### `network_monitor.py`
Continuous real-time monitoring for suspicious network activity. Lightweight, no desktop alerts.

**What it catches:**
- Connections to attacker-associated ports (Telnet, RDP brute-force, Metasploit defaults, Tor, IRC/botnet channels)
- New external IP connections with process attribution
- Port scanning behavior originating from local network devices
- High-frequency simultaneous connection counts from single remote IPs

**Also includes:**
- Local subnet scan on startup to enumerate all active network devices

**Output:** Timestamped alerts logged to `~/Downloads/network_alerts.log`

**Requirements:** `pip install psutil`

**Run:** `python network_monitor.py` — as Administrator in PowerShell. Ctrl+C to stop.

---

#### `network_monitor_alerts.py`
Enhanced version of network_monitor with Windows desktop popup alerts for real-time notification.

**Same detection coverage as network_monitor.py, plus:**
- Windows desktop balloon notifications for every alert (suspicious port, port scan, high connection count)
- Startup notification showing device count on local network
- Threaded alert delivery so monitoring is never blocked by the notification

**Output:** Timestamped alerts logged to `~/Downloads/network_alerts.log`

**Requirements:** `pip install psutil`

**Run:** `python network_monitor_alerts.py` — as Administrator in PowerShell. Ctrl+C to stop.

> Use `network_monitor.py` for headless/server environments. Use `network_monitor_alerts.py` on a desktop where you want real-time popup notifications.

---

### Device & Infrastructure Profiling

#### `vm_scanner.py`
Detects unauthorized virtual machines, hypervisors, and VM infrastructure on Windows hosts.

**What it catches:**
- Hyper-V virtual machines (running or stopped)
- VMware, VirtualBox, QEMU, Xen, and Parallels processes
- VM-associated drivers installed on the system
- VM virtual network adapters (with known-legitimate VPN adapter exclusions)
- VM disk image files (.vmdk, .vhd, .vhdx, .vdi, .qcow2, etc.)
- Hypervisor presence at the CPU/WMI level
- Windows Subsystem for Linux (WSL) instances

**Output:** `~/Downloads/vm_scan_report.json`

**Requirements:** `pip install psutil`

**Run:** `python vm_scanner.py` — as Administrator for full driver, WMI, and hypervisor visibility.

---

#### `device_profiler.py`
Full hardware enumeration and device intelligence for a Windows host.

**What it profiles:**
- Network adapters: MAC address, IP assignments, DNS servers, driver version and date
- USB devices: vendor/product IDs, manufacturer, instance IDs, connection status
- Audio devices: full hardware identity and driver details
- Bluetooth devices: paired and historically connected devices with BT addresses
- Camera devices: manufacturer, driver, and presence status
- ARP table: all devices the machine has recently communicated with on the local network

**Output:** `~/Downloads/device_profile_report.json`

**Requirements:** `pip install psutil`

**Run:** `python device_profiler.py` — as Administrator for full hardware and driver visibility.

---

## Design Philosophy

These tools are built for investigative use — not enterprise deployment. The goal is fast, readable output that a human analyst can act on, with structured JSON logs that can feed into broader reporting workflows.

Each script is intentionally self-contained with no external API dependencies beyond an optional free GeoIP lookup in the surveillance detector. Threat intelligence lists are embedded directly and documented for easy updating.

Windows-native tools (PowerShell, WMI, winreg) are used throughout for deeper system visibility than Python alone provides. Most scripts require Administrator privileges for full results.

---

## Analyst Notes

Detection signatures — suspicious ports, process names, IP ranges, registry keys — reflect public threat intelligence at time of writing and should be updated regularly. These tools are starting points for investigation, not definitive verdicts. All findings require analyst judgment and follow-up.

---

## License

MIT — free to use, modify, and adapt for your own investigative workflows.
