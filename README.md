# MR.ROBOT Network Scanner (CLI)

![Python](https://img.shields.io/badge/python-3.10+-blue)
![CLI](https://img.shields.io/badge/type-CLI-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-1.0.1-blue)

A fast, modular, and config-driven network scanner and monitoring tool built in Python.
Designed for sysadmins and developers to discover devices, scan ports, assess risk, and monitor networks in real-time directly from the terminal.

---


## Features

### **Configurable & Extensible**
####Network ranges, ports, critical endpoints, and risk thresholds defined in `/config/settings.py`.
####Easy to extend with new device classifiers, risk rules, and scan logic.

### **Network Discovery**
####ARP-based discovery across your subnet.
####MAC vendor resolution, DHCP fingerprinting, reverse DNS lookups.
####Device OS guessing and HTTP/printer service detection.

### **Port Scanning & Recon**
####Scans common and critical ports concurrently.
####Fingerprints devices, classifies types (iPhone, Mac, Printer, Router, etc.).
####Calculates device risk based on open ports and vendor database.

### **Analysis & Anomaly Detection**
####Maintains baseline of known devices.
####Detects new devices, IP changes, or unexpected open ports.
####Risk scoring and vendor risk lookup.

### **Live Monitoring**
####Real-time CLI console to inspect devices, watch IPs, and see top risky devices.
####Interactive commands: :help, :top, :new, :watch <IP>, :timeline <IP>.
####Live stats and ASCII visualizations of network activity.

### **Output & Visualization**
####Generates dynamic HTML network maps.
####Snapshots of scans saved for historical analysis.
####Color-coded risk, vendor-specific labeling, auto-refresh maps.

### **Terminal Animations**
####Thread-safe spinners and radar-style animations for long-running scans.
####Clean, responsive live progress updates.

### **Thread-safe Utilities**
####Safe printing and progress reporting for multi-threaded scans.
####Prevents console conflicts during live monitoring.

### **Cross-platform Batch Integration**
####Optional .bat file for Windows to run scans without opening VS Code.
####Virtualenv support included.

---

## Requirements

- Python 3.10+ (recommended)  
- A virtual environment is recommended but not required.

Install dependencies:

```bash
pip install -r requirements.txt
```

---


## Project structure

```bash
network_check/
├─ main.py
├─ analysis/
│   ├── anomalies.py
│   ├── baseline.py
│   ├── classifier.py
│   └── risk_engine.py
├─ config/
│   └── settings.py
├─ core/
│   ├── discovery.py
│   ├── ports.py
│   ├── recon.py
│   └── scanner.py
├─ monitor/
│   ├── console.py
│   ├── live_stats.py
│   └── watch_mode.py
├─ network/
│   ├── dhcp.py
│   ├── fingerprint.py
│   └── hostname.py
├─ output/
│   ├── html_map.py
│   ├── logger.py
│   └── snapshot.py
├─ ui/
│   ├── animations.py
│   ├── colors.py
│   └── spinner.py
├─ utils/
│   ├── helpers.py
│   └── threading_safe.py
├─ cinematic_network_check.py
├─ device_state.json
├─ network_check.py
├─ network_check.bat
├─ network_check.sh
├─ network_config.json
├─ network_map.html
├─ requirements.txt
├─ LICENSE
└─ README.md
```
---


## How it works (runtime flow)

### 1) **Start the tool**

```bash
  python3 -m venv venv
  source path/to/venv/bin/activate
  pip install -r requirements.txt
  sudo venv/bin/python -m main
```

Or on Windows, double‑click `network_check.bat` if you created it.

### 2) Network Discovery & Scan
•	Tool discovers devices on your subnet, resolves hostnames, and fingerprints services.**
•	Concurrent port scanning identifies open ports and potential risks.**

### 3) **Analysis & Classification**
•	Devices are classified and assigned risk scores.**
•	Baseline updates detect anomalies, new devices, and IP changes.**

### 4) **Live Monitoring (Optional)**
•	Interactive console allows inspection of devices in real-time.**
•	Watch mode updates live stats, ASCII graphs, and alerts for critical changes.**

### 5) **Output & Visualization**
•	Generates HTML network maps with color-coded risks and vendor info.**
•	Saves scan snapshots for historical tracking.**

---


## Batch integration (optional)

To run the server check tool without opening VS Code, you can add a simple `.bat` file next to `network_check.py`.

### Using system Python

Create `network_check.bat`:

```bat
@echo off
cd /d "%~dp0"
python network_check.py
pause
```

- `cd /d "%~dp0"` switches to the script directory.
- `pause` keeps the console open so you can read the report.

### Using a virtualenv

If you use a virtual environment named `venv`:

```bat
@echo off
cd /d "%~dp0"
call .\venv\Scripts\activate.bat
python network_check.py
pause
```

This activates the venv before running the script.

---


## Security notes
	•	Avoid hardcoding sensitive hostnames in public repos.
	•	If extending to authenticated HTTPS checks, treat credentials as secrets.

---


## Legacy & Cinematic Scripts

The project also includes two additional Python scripts that provide alternative ways to interact with the MR.ROBOT scanner:
1) `cinematic_network_check.py`
• A more “cinematic” version of the network scanner, designed for visual flair.
• Displays sequences reminiscent of classic hacker movie screens.
• Mostly for demonstration or entertainment purposes—less practical for actual network scanning.
2) `network_check.py`
• Contains the original, monolithic version of the MR.ROBOT scanner.
• All functionality is in a single script, prior to modularization into /core, /analysis, /monitor, /network, /output, and /utils.
• Useful for reference or for running a quick, self-contained scan without setup.

These scripts complement the modular project but are primarily provided for reference and cinematic demonstration rather than production use.

---


## Functionalities

### Config
This module contains global settings and configuration constants used across the MR.ROBOT network scanner.

1) **settings.py**
#### Key components:
	•	Network & scanning parameters
	•	NETWORK – the target network range (CIDR) for discovery.
	•	MAX_THREADS – maximum concurrent threads for scanning.
	•	COMMON_PORTS – list of common ports to scan.
	•	CRITICAL_PORTS – set of ports considered high-risk.
	•	PORT_TIMEOUT – timeout (seconds) for each port connection attempt.
	•	Logging & state management
	•	LOG_DIR – directory to store scan snapshots.
	•	BASELINE_FILE – JSON file storing baseline device info.
	•	STATE_FILE – JSON file to persist current console state.
	•	INSPECT_COOLDOWN – cooldown in seconds before re-inspecting the same device in the console.
	•	Vendor risk database
	•	VENDOR_RISK_DB – maps known vendors to their security risk levels, e.g., Hikvision = HIGH.
	•	Terminal colors & effects
	•	RESET, RED, BLINK_RED, YELLOW, GREEN, CYAN – ANSI codes for colored output.
	•	Animation frames
	•	SPINNER_FRAMES – frames for spinners during scanning.
	•	RADAR_FRAMES – frames for radar-style scanning animation.

#### Usage:
	•	Import constants directly to configure scanning behavior, logging paths, or console output.
	•	Colors and frames integrate with /animations/spinner.py and /monitor/live_stats.py for live terminal feedback.

#### Notes:
	•	Adjust MAX_THREADS based on network size to avoid overload.
	•	Update VENDOR_RISK_DB to include new devices or vendor vulnerabilities.
	•	INSPECT_COOLDOWN ensures that interactive console suggestions aren’t repeated too frequently.

---


### Analysis Module
The /analysis folder contains all scripts responsible for monitoring network devices, detecting anomalies, and assessing risk.

#### Files:

1) **anomalies.py**
#### Handles detection of new devices and network anomalies:
•	detect_anomalies(devices): Compares live devices against the baseline to detect:
•	New devices (🚨 NEW DEVICE)
•	Opened ports that were not previously registered (⚠️ ANOMALY)
•	IP changes (⚠️ IP CHANGE)
•	detect_new_devices(old, new): Returns devices present in the latest scan but not in the previous dataset.

2) **baseline.py**

#### Manages baseline storage and updates:
•	Stores device information in a JSON file defined in config/settings.py (BASELINE_FILE).
•	Functions:
•	load_baseline(): Reads the baseline JSON.
•	save_baseline(baseline): Persists the baseline to disk.
•	update_baseline(device): Updates a device entry, logs activity timestamps, and merges port info.

3) **classifier.py**

#### Responsible for device classification based on vendor, hostname, and open ports:
•	classify_device(vendor, ports, hostname="") returns device type:
•	iPhone, Mac, Smart TV, Printer, Apple device, Android device, Router, or Generic device.

4) **risk_engine.py**

#### Calculates security risk scores per device:
•	risk_score(ports, device): Determines risk level (✅ Low, ⚠️ Medium, 🔥 HIGH) based on open ports and unknown devices.
•	vendor_risk(vendor): Maps vendor names against a predefined risk database (VENDOR_RISK_DB) to identify known risk vendors.

#### Notes
•	All modules rely on JSON-based baseline and configurable risk tables.
•	Designed for continuous monitoring, integrated into the main watch_mode CLI.
•	Easily extendable: you can add custom device classifiers or new risk rules in classifier.py and risk_engine.py.

---


### Core Module
The `/core` folder contains the network discovery, port scanning, and device reconnaissance logic.
This is the heart of the CLI, responsible for detecting devices on your network, scanning open ports, and collecting information needed for analysis and risk assessment.

#### Files:

1) **discovery.py**

Performs ARP-based network discovery:
	•	`arp_discovery(network)`: Sends ARP requests across the specified subnet and collects live devices.
	•	Automatically resolves MAC vendor info using the mac-vendor-lookup cache.
	•	Returns a list of devices with the following fields:
	•	ip
	•	mac
	•	vendor

2) **ports.py**

Handles port scanning for discovered devices:
	•	`scan_ports(ip)`: Scans a predefined list of COMMON_PORTS (from `config/settings.py`) on the target IP.
	•	`check_port(ip, port)`: Attempts a TCP connection to a single port with timeout PORT_TIMEOUT.
	•	Uses ThreadPoolExecutor for concurrent scanning, speeding up results for multiple ports.

3) **recon.py**

Performs device reconnaissance and fingerprinting:
	•	recon_device(dev, dhcp_names): Enhances basic discovery data with:
	•	Hostname resolution (via DHCP or reverse DNS)
	•	Open ports (`scan_ports`)
	•	Device classification (`classifier.classify_device`)
	•	Risk assessment (`risk_engine.risk_score` & `vendor_risk`)
	•	Optional OS fingerprinting if device risk is above low
	•	Printer detection and HTTP service banners
	•	Returns a detailed dictionary with keys:
	•	ip, mac, vendor, hostname, os, ports, banner, device, risk, vendor_risk

4) **scanner.py**

Coordinates full network scans:
	•	`run_recon_scan(devices, dhcp_names, devices_ref=None, show_progress=True)`:
	•	Accepts a list of devices from discovery.py.
	•	Runs recon_device concurrently across all devices (threaded, max threads from `MAX_THREADS` in settings).
	•	Optionally updates a shared `devices_ref` dictionary with progress info.
	•	Uses `tqdm` to show a live progress bar if show_progress=True.
	•	Returns a list of fully scanned and analyzed devices.

#### Notes
	•	The core module is modular and reusable:
	•	Discovery (`discovery.py`) and scanning (`ports.py`) can be run independently.
	•	Recon (`recon.py`) enriches device data for the analysis engine.
	•	Designed for large networks: concurrency and progress tracking allow scanning dozens of devices efficiently.
	•	All output is compatible with the analysis module for anomaly detection and baseline tracking.

---


### Live Monitoring (/monitor)
The `/monitor` module provides real-time, interactive network monitoring.
It is designed for continuous observation of your network, giving live stats, interactive shell commands, and automatic baseline/anomaly detection.

#### Files:

1) **console.py**

Provides the interactive IP shell:
	•	Offers a real-time CLI where users can inspect discovered devices while scanning continues in the background.
	•	Features:
	•	Colored output for risk levels (High / Medium / Low).
	•	Sound alerts (`beep()`) for new devices.
	•	Commands:
	•	:disable / :enable → disable/enable the interactive console.
	•	:help → show the shell help message.
	•	:top → show top 10 risky devices.
	•	:new → list newly detected devices.
	•	:watch <IP> → watch a specific IP for changes.
	•	:timeline <IP> → show event history of a device.
	•	Suggests interesting IPs to inspect based on open critical ports and risk.

2) **live_stats.py**

Generates live network summaries:
	•	Computes quick stats:
	•	Number of Apple devices, printers, Raspberry Pi / microcontrollers.
	•	Top risky device.
	•	Builds simple ASCII visualizations:
	•	Marquee of active IPs.
	•	Mini activity graph showing ports per device.
	•	Provides hints for attention:
	•	Devices exposing critical ports (e.g., SSH, HTTP)
	•	Apple devices or microcontrollers that might need updates.
	•	Supports countdown to next scan with spinner/radar animations.

3) **watch_mode.py**

Orchestrates continuous network monitoring:
	•	`watch_mode(interval=600)`:
	•	Runs scheduled scans every interval seconds.
	•	Combines discovery (`arp_discovery`), DHCP fingerprinting, recon (`run_recon_scan`), baseline updates, and anomaly detection.
	•	Updates `devices_ref["current"]` for the live console.
	•	Generates HTML map snapshots (`generate_html_map`) and saves scans for history.
	•	Calls `live_wait()` to display live stats and countdown until next scan.

#### Workflow / Features:
  1)	Start Watch Mode: 
    ```bash
      from monitor.watch_mode import watch_mode
      watch_mode(interval=600)  # scan every 10 minutes
    ```
  2)	Background scanning & live stats
	  •	Devices are continuously discovered and scanned.
	  •	Stats, graphs, and IP marquee update in real-time.
	3)	Interactive inspection
	  •	Open a separate thread for the IP console:
	  •	Inspect a device’s ports, risk, vendor info, and timeline.
	  •	Set watches on specific IPs to get alerts when their state changes.
	4)	Alerts & anomaly detection
	  •	New devices or port changes trigger console beeps and messages.
	  •	Anomalies (e.g., IP change, new ports) are detected automatically via   the   analysis module.
	5)	Output & snapshots
	  •	HTML map generation (`output/html_map`) to visualize devices on a network layout.
	  •	Periodic scan snapshots for historical analysis.

#### Notes
	•	Designed for proactive network monitoring: keep an eye on live network changes without needing to manually run scans.
	•	Can run headless, in the background, while interactive inspection is optional.
	•	Works seamlessly with the analysis and core modules for anomaly detection and risk assessment.
	•	Thread-safe and safe-printing ensures that console input/output and progress bars don’t conflict.

---


### Network Discovery & Fingerprinting (/network)
This module provides low-level network discovery and device fingerprinting. It’s responsible for gathering hostnames, guessing operating systems, and detecting network services.

#### Files:

1) **dhcp.py**

Implements DHCP fingerprinting:
	•	Listens for DHCP traffic (UDP ports 67/68) to capture hostnames of devices.
	•	Returns a dictionary mapping MAC addresses to discovered hostnames.
	•	Timeout can be set with `dhcp_fingerprint(timeout=5)`.

2) **fingerprint.py**

Performs OS and service detection:
	•	guess_os(ip) → Estimates device OS via ICMP TTL.
	•	TTL ≤ 64 → Linux / macOS / iOS
	•	TTL ≤ 128 → Windows
	•	Else → Generic network device
	•	`detect_http_service(ip, port)` → Detects HTTP server banner for active web ports.
	•	`detect_printer(ip, ports)` → Identifies network printers (e.g., port 9100, Zebra RAW printers).

3) **hostname.py**

Resolves hostnames for discovered IPs:
	•	`resolve_hostname(ip)` → Reverse DNS lookup; returns "unknown" if not resolvable.

⸻

#### How it integrates:
	•	During scans (/core/scanner.py):
	•	DHCP fingerprinting provides hostnames (`dhcp_names`) to the recon module.
	•	Hostnames are combined with MAC and vendor info for richer device profiles.
	•	Recon module (`/core/recon.py`) uses this info to:
	•	Determine device type (`classify_device`)
	•	Assess risk (`risk_engine`)
	•	Record open ports and active services for each host.
	•	These `discovery/fingerprinting` results feed directly into live monitoring and anomaly detection, allowing the console and watch mode to display human-readable hostnames, OS guesses, and potential issues.

---


### Output & Visualization (/output)
This module handles storing scan results, generating snapshots, and visualizing the network.

#### Files:

1) **html_map.py**

Generates a dynamic HTML network map with nodes colored by:
	•	Risk level (High Risk → red)
	•	New device (orange)
	•	Vendor-specific colors:
	•	Apple → cyan
	•	Printers → yellow
	•	Routers / network devices → purple
	•	NAS (Synology/QNAP) → pink
	•	Raspberry Pi → turquoise
	•	Cameras (Hikvision) → red
	•	Labels include device type and last seen time.
	•	Click on nodes to view detailed device info in a modal popup.
	•	Map auto-refreshes every 10 minutes from `network_data.json`.

##### Usage:
```bash
  from output.html_map import generate_html_map
  generate_html_map(scan_results)
```

2) **snapshot.py**

Handles saving and loading scan results:
	•	`save_scan(results)` → Saves current scan to a timestamped JSON file in LOG_DIR.
	•	`load_last_scan()` → Loads the latest saved scan for review or comparison.

These snapshots feed into anomaly detection and historical analysis.

---


### Animations
This module provides terminal spinners and animated indicators for long-running operations, like network scans.

1) **spinner.py**

Key elements:
	•	Thread-safe printing: Uses print_lock to prevent console clashes.
	•	Spinner functions:
	•	`start_spinner(text="Scanning network")` → Starts an animated spinner with custom text.
	•	`stop_spinner()` → Stops the active spinner.
	•	`_spinner_worker(text)` → Internal function running the spinner animation in a separate thread.
	•	`spinner_loop(stop_event, msg="Scanning...")` → A looping spinner using Unicode frames, controllable with a threading.Event.
	•	Usage: Ideal for showing progress when waiting for scans, recon, or other background tasks. Works well with threads and stops cleanly when the task completes.

---


### Utils
This module provides thread-safe printing and progress reporting utilities for multi-threaded console applications.

1) **threading_safe.py**

#### Key components:
	• Locks for concurrency control:
    • `progress_lock = threading.Lock()`
    • `stdout_lock = threading.Lock()`
    • `print_lock = threading.Lock()`

These ensure that multiple threads don’t write over each other in the terminal.

#### Usage:
	•	Use safe_print instead of the normal print when multiple threads may output simultaneously.
	•	Use `safe_tqdm_write` to safely write messages while a `qdm` progress bar is active, preventing visual glitches.

#### Notes:
	•	The earlier duplicate safe_print definition can be removed—keep only the one with the lock.
	•	Integrates nicely with your `/monitor/console.py` or any multi-threaded scan to maintain clean terminal output.

---


## License

MIT License © 2026 Gabriele A. Tambellini  
See the [LICENSE](LICENSE) file for details.
