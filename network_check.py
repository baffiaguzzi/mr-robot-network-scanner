#!/usr/bin/env python3

import ipaddress
import socket
import platform
import json
import os
import sys
import time
import threading
import itertools
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
from scapy.all import ARP, Ether, srp, IP, ICMP, sr1
from mac_vendor_lookup import MacLookup
from scapy.all import sniff, DHCP
from http.server import SimpleHTTPRequestHandler, HTTPServer
from collections import defaultdict


DASHBOARD_SERVER_STARTED = False
NETWORK = "192.168.188.0/24"
MAX_THREADS = 80
COMMON_PORTS = [22, 80, 443, 445, 3389, 9100, 8080, 554]
PORT_TIMEOUT = 0.4
VENDOR_RISK_DB = {
    "hikvision": "🔥 HIGH (known IoT CVEs)",
    "d-link": "⚠️ Medium (router vulns)",
    "tp-link": "⚠️ Medium",
    "hp": "✅ Low",
    "apple": "✅ Low"
}

system = platform.system().lower()

print("\n🚀[MR.ROBOT] Initializing recon engine...\n")

# -------------------------
# MAC Vendor lookup
# -------------------------
mac_lookup = MacLookup()
if not os.path.exists(os.path.expanduser("~/.cache/mac-vendors.txt")):
    mac_lookup.update_vendors()


# -------------------------
# LOADER
# -------------------------
spinner_active = False
spinner_thread = None

def _spinner_worker(text):
    for c in itertools.cycle("|/-\\"):
        if not spinner_active:
            break
        sys.stdout.write(f"\r{CYAN}{text} {c}{RESET}")
        sys.stdout.flush()
        time.sleep(0.12)

    sys.stdout.write("\r" + " " * (len(text) + 5) + "\r")
    sys.stdout.flush()

def start_spinner(text="Scanning network"):
    global spinner_active, spinner_thread
    if spinner_active:
        return
    spinner_active = True
    spinner_thread = threading.Thread(
        target=_spinner_worker,
        args=(text,),
        daemon=True
    )
    spinner_thread.start()

def stop_spinner():
    global spinner_active
    spinner_active = False


# -------------------------
# ARP DISCOVERY (FAST AF)
# -------------------------
def arp_discovery(network):
    print("[PHASE 1] ARP sweep (Layer2 discovery)")

    arp = ARP(pdst=network)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    result = srp(packet, timeout=2, verbose=0)[0]

    devices = []

    for _, received in result:
        mac = received.hwsrc

        try:
            vendor = mac_lookup.lookup(mac)
        except:
            vendor = "Unknown vendor"

        devices.append({
            "ip": received.psrc,
            "mac": mac,
            "vendor": vendor
        })

    print(f"[INFO] Live devices detected: {len(devices)}\n")
    return devices


# -------------------------
# HOSTNAME
# -------------------------
def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return "unknown"
    

# -------------------------
# SNAPSHOT SAVING
# -------------------------
LOG_DIR = "network_logs"
os.makedirs(LOG_DIR, exist_ok=True)

BASELINE_FILE = os.path.join(LOG_DIR, "baseline.json")

def save_scan(results):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{LOG_DIR}/scan_{timestamp}.json"

    with open(filename, "w") as f:
        json.dump(results, f, indent=2)

    return filename


# -------------------------
# TTL OS GUESS
# -------------------------
def guess_os(ip):
    try:
        pkt = sr1(IP(dst=ip)/ICMP(), timeout=1, verbose=0)
        if not pkt:
            return "Unknown"

        ttl = pkt.ttl

        if ttl <= 64:
            return "Linux / macOS / iOS"
        elif ttl <= 128:
            return "Windows"
        else:
            return "Network device"
    except:
        return "Unknown"


# -------------------------
# PORT SCAN (FAST)
# -------------------------
def check_port(ip, port):
    try:
        s = socket.create_connection((ip, port), timeout=PORT_TIMEOUT)
        s.close()
        return port
    except:
        return None

def scan_ports(ip):
    open_ports = []

    with ThreadPoolExecutor(max_workers=len(COMMON_PORTS)) as executor:
        futures = {executor.submit(check_port, ip, p): p for p in COMMON_PORTS}

        for f in as_completed(futures):
            result = f.result()
            if result:
                open_ports.append(result)

    return open_ports


# -------------------------
# SERVICE FINGERPRINT
# -------------------------
def detect_http_service(ip, port):
    try:
        s = socket.create_connection((ip, port), timeout=1)
        s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        data = s.recv(512).decode(errors="ignore")
        s.close()

        for line in data.splitlines():
            if "Server:" in line:
                return line.replace("Server:", "").strip()

        return "HTTP service"
    except:
        return None
    

# -------------------------
# PRINTER DETECTION
# -------------------------
def detect_printer(ip, ports):
    if 9100 not in ports:
        return None

    try:
        s = socket.create_connection((ip, 9100), timeout=1)
        s.send(b"~HS\n")  # Zebra status command
        data = s.recv(200).decode(errors="ignore")
        s.close()

        if data:
            return "Zebra/RAW Printer"
    except:
        pass

    return "Network Printer"


# -------------------------
# NEW DEVICE DETECTION
# -------------------------
def load_last_scan():
    files = sorted(os.listdir(LOG_DIR))

    if not files:
        return []

    with open(os.path.join(LOG_DIR, files[-1])) as f:
        return json.load(f)
    
def detect_new_devices(old, new):
    old_macs = {d["mac"] for d in old}
    new_devices = [d for d in new if d["mac"] not in old_macs]
    return new_devices
    

# -------------------------
# DEVICE CLASSIFICATION
# -------------------------
def classify_device(vendor, ports, hostname=""):
    v = vendor.lower()
    h = hostname.lower()

    if "iphone" in h:
        return "iPhone"
    if "macbook" in h or "imac" in h:
        return "Mac"
    if "tv" in h or 554 in ports:
        return "Smart TV"
    if 9100 in ports:
        return "Printer"
    if "apple" in v:
        return "Apple device"
    if "samsung" in v:
        return "Android device"
    if "cisco" in v or "tp-link" in v:
        return "Router"

    return "Generic device"


# -------------------------
# DHCP LISTER
# -------------------------
def dhcp_fingerprint(timeout=5):
    discovered = {}

    def handle(pkt):
        if pkt.haslayer(DHCP):
            mac = pkt.src
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple) and opt[0] == "hostname":
                    discovered[mac] = opt[1].decode(errors="ignore")

    sniff(filter="udp and (port 67 or 68)", prn=handle, timeout=timeout, store=0)

    return discovered


# -------------------------
# RISK ENGINE 😈
# -------------------------
def risk_score(ports, device):
    risk = 0

    if 23 in ports:
        risk += 5

    if 3389 in ports:
        risk += 3

    if 445 in ports:
        risk += 2

    if 80 in ports and 443 not in ports:
        risk += 2

    if 9100 in ports:
        risk += 1

    if "unknown" in device.lower():
        risk += 1

    if risk >= 5:
        return "🔥 HIGH"
    elif risk >= 3:
        return "⚠️ Medium"
    return "✅ Low"


# -------------------------
# FULL RECON PER DEVICE
# -------------------------
def vendor_risk(vendor):
    v = vendor.lower()
    for key in VENDOR_RISK_DB:
        if key in v:
            return VENDOR_RISK_DB[key]
    return "Unknown"

def recon_device(dev, dhcp_names):
    ip = dev["ip"]

    hostname = dhcp_names.get(dev["mac"], resolve_hostname(ip))
    ports = scan_ports(ip)
    device_type = classify_device(dev["vendor"], ports, hostname)

    risk = risk_score(ports, device_type)

    if risk_score(ports, device_type) != "✅ Low":
        os_guess = guess_os(ip)
    else:
        os_guess = "Skipped (low risk)"

    printer = detect_printer(ip, ports)
    http_banner = None

    if 80 in ports:
        http_banner = detect_http_service(ip, 80)
    elif 8080 in ports:
        http_banner = detect_http_service(ip, 8080)    

    if printer:
        device_type = printer

    risk = risk_score(ports, device_type)

    return {
        "ip": ip,
        "mac": dev["mac"],
        "vendor": dev["vendor"],
        "hostname": hostname,
        "os": os_guess,
        "ports": ports,
        "banner": http_banner,
        "device": device_type,
        "risk": risk,
        "vendor_risk": vendor_risk(dev["vendor"]),
    }


# -------------------------
# BEHAVIORAL AI
# -------------------------
def load_baseline():
    if os.path.exists(BASELINE_FILE):
        with open(BASELINE_FILE) as f:
            return json.load(f)
    return {}

def save_baseline(baseline):
    with open(BASELINE_FILE, "w") as f:
        json.dump(baseline, f, indent=2)

def update_baseline(device):
    baseline = load_baseline()
    mac = device["mac"]
    now = datetime.now().isoformat()

    if mac not in baseline:
        baseline[mac] = {
            "ip": device["ip"],
            "hostname": device["hostname"],
            "device": device["device"],
            "vendor": device["vendor"],
            "ports": device["ports"],
            "first_seen": now,
            "last_seen": now,
            "activity": [now]
        }
    else:
        baseline[mac]["last_seen"] = now
        baseline[mac]["activity"].append(now)
        baseline[mac]["ports"] = list(set(baseline[mac]["ports"] + device["ports"]))
        baseline[mac]["ip"] = device["ip"] 

    save_baseline(baseline)

def detect_anomalies(devices):
    baseline = load_baseline()
    alerts = []

    for d in devices:
        mac = d["mac"]
        if mac not in baseline:
            alerts.append(f"🚨 NEW DEVICE → {d['ip']} | {d['device']} | {d['vendor']}")
        else:
            old_ports = set(baseline[mac]["ports"])
            new_ports = set(d["ports"])
            if new_ports - old_ports:
                alerts.append(f"⚠️ ANOMALY → {d['ip']} opened new ports: {new_ports - old_ports}")
            old_ip = baseline[mac]["ip"]
            if old_ip != d["ip"]:
                alerts.append(f"⚠️ IP CHANGE → {d['ip']} (was {old_ip})")
    return alerts


# -------------------------
# INTERACTIVE IP INSPECTOR - MINI SHELL
# -------------------------
STATE_FILE = "device_state.json"
CRITICAL_PORTS = {22, 23, 445, 3389, 8080, 9100}
INSPECT_COOLDOWN = 120 
RESET = "\033[0m"
RED = "\033[31m"
BLINK_RED = "\033[5;31m"
YELLOW = "\033[33m"
GREEN = "\033[32m"
CYAN = "\033[36m"
progress_lock = threading.Lock()
stdout_lock = threading.Lock()
print_lock = threading.Lock()

def safe_print(*args, **kwargs):
    with print_lock:
        print(*args, **kwargs, flush=True)

def safe_tqdm_write(msg):
    with progress_lock:
        tqdm.write(msg)

def beep():
    safe_print("\a", end='')

def print_shell_help():
    safe_print("""
💡 {CYAN}INTERACTIVE IP SHELL{RESET}

Sto monitorando la rete in background.
Mentre aspetti la prossima scansione puoi esplorare i dispositivi trovati 👇

👉 Digita un indirizzo IP per vedere i dettagli completi del device
👉 Analizza porte aperte, vendor, rischio e ultima attività

Comandi disponibili:
   :disable   → disabilita temporaneamente la console
   :enable    → riattiva la console
   :help      → mostra questo messaggio

🧠 Tip: prova ad analizzare uno degli IP appena rilevati mentre continuo a scansionare.
""")

def colorize_risk(risk_str):
    if "High" in risk_str:
        return f"{BLINK_RED}{risk_str}{RESET}"
    elif "Medium" in risk_str:
        return f"{YELLOW}{risk_str}{RESET}"
    else:
        return f"{GREEN}{risk_str}{RESET}"

def suggest_interesting_ips(devices, inspected=None, limit=5, cooldown=INSPECT_COOLDOWN):
    now = time.time()
    scored = []

    for d in devices:
        ip = d["ip"]
        if inspected:
            last_seen = inspected.get(ip, 0)
            if now - last_seen < cooldown:
                continue

        ports = set(d.get("ports") or [])
        score = len(ports & CRITICAL_PORTS) * 5 + len(ports)
        if d.get("risk") and d["risk"] != "✅ Low":
            score += 10
        if score > 0:
            scored.append((score, d))

    scored.sort(reverse=True, key=lambda x: x[0])
    return [d for _, d in scored[:limit]]

def print_suggestions(devices, inspected=None, limit=5):
    suggestions = suggest_interesting_ips(devices, inspected, limit=limit)
    if suggestions:
        safe_print(f"{CYAN}⚡ Dispositivi interessanti da analizzare:{RESET}")
        for device in suggestions: 
            ip = device["ip"]
            ports = device.get("ports") or []
            ports_str = ", ".join(map(str, ports)) if ports else "none"
            safe_print(f"   {ip} → Porte aperte: {ports_str} | Risk: {colorize_risk(device['risk'])}")
        safe_print()

def spinner_loop(stop_event, msg="Scanning..."):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    i = 0
    while not stop_event.is_set():
        with print_lock:
            sys.stdout.write(f"\r{frames[i % len(frames)]} {msg}".ljust(50))
            sys.stdout.flush()
        i += 1
        time.sleep(0.15)
    with print_lock:
        sys.stdout.write("\r" + " "*50 + "\r")
        sys.stdout.flush()

def ip_console_thread(devices_ref):
    recently_inspected = {}
    all_known_devices = set()
    watch_list = set()
    device_states = {} 
    devices_ref["console_enabled"] = True
    devices_ref.setdefault("scan_in_progress", False)
    devices_ref.setdefault("scan_progress", 0)
    devices_ref.setdefault("scan_total", 0)

    try:
        with open(STATE_FILE, "r") as f:
            devices_ref["current"] = json.load(f)
    except FileNotFoundError:
        devices_ref["current"] = []

    print_shell_help()
    last_devices_hash = None

    spinner_event = threading.Event()
    spinner_thread = None

    try:
        while True:
            devices = list(devices_ref.get("current", []))

            if not all_known_devices and devices:
                all_known_devices.update(d["ip"] for d in devices)

            if devices_ref.get("scan_in_progress"):
                done = devices_ref.get("scan_progress", 0)
                total = devices_ref.get("scan_total", 0)
                percent = int((done / max(total, 1)) * 100)
                safe_print(f"🛰 Scan attivo: {done}/{total} device analizzati ({percent}%)")

            if not devices:
                if not spinner_thread or not spinner_thread.is_alive():
                    spinner_event.clear()
                    spinner_thread = threading.Thread(target=spinner_loop, args=(spinner_event,))
                    spinner_thread.daemon = True
                    spinner_thread.start()
            else:
                spinner_event.set() 

            devices_hash = tuple(sorted(d["ip"] for d in devices))
            new_devices = [d for d in devices if d["ip"] not in all_known_devices]
            if new_devices:
                beep()
                safe_print("\n🚨 Nuovi IP da analizzare!!")
                for d in new_devices:
                    safe_print(f"   🆕 {d['ip']} ({d['device']})")
                    device_states[d['ip']] = d
                all_known_devices.update(d["ip"] for d in new_devices)
                safe_print()

            if devices_hash != last_devices_hash and devices:
                print_suggestions(devices, inspected=recently_inspected)
                last_devices_hash = devices_hash

            with print_lock:
                ip_input = input("> ").strip()

            if ip_input.startswith(":"):
                cmd_parts = ip_input[1:].split()
                cmd = cmd_parts[0].lower()

                if cmd == "disable":
                    devices_ref["console_enabled"] = False
                    safe_print("🛑 Console disabilitata (watch continua)")
                    continue
                elif cmd == "enable":
                    devices_ref["console_enabled"] = True
                    safe_print("✅ Console riattivata")
                    continue
                elif cmd == "help":
                    print_shell_help()
                    continue
                elif cmd == "top":
                    top_devices = suggest_interesting_ips(devices, recently_inspected, limit=10)
                    safe_print(f"{RED}🔥 Top 10 device più rischiosi:{RESET}")
                    for d in top_devices:
                        ports = ", ".join(map(str,d.get("ports") or [])) or "none"
                        safe_print(f"   {d['ip']} → Porte aperte: {ports} | Risk: {colorize_risk(d['risk'])}")
                    continue
                elif cmd == "new":
                    if new_devices:
                        safe_print("🆕 Nuovi device:")
                        for d in new_devices:
                            safe_print(f"   {d['ip']} ({d['device']})")
                    else:
                        safe_print("🔹 Nessun nuovo device trovato.")
                    continue
                elif cmd == "watch" and len(cmd_parts) == 2:
                    watch_ip = cmd_parts[1]
                    watch_list.add(watch_ip)
                    safe_print(f"👁 Watch attivo su {watch_ip}")
                    continue
                elif cmd == "timeline" and len(cmd_parts) == 2:
                    ip = cmd_parts[1]
                    events = devices_ref.get("timeline", {}).get(ip, [])
                    if events:
                        safe_print(f"📜 Timeline di {ip}:")
                        for e in events:
                            t_str = time.strftime("%H:%M:%S", time.localtime(e["time"]))
                            ports = ", ".join(map(str, e["ports"])) if e["ports"] else "none"
                            safe_print(f"  [{t_str}] Ports: {ports} | Risk: {e['risk']}")
                    else:
                        safe_print(f"🔹 Nessun evento storico per {ip}")
                    continue
                else:
                    safe_print(f"⚠️ Comando sconosciuto: {cmd} (digita :help)")
                    continue

            if not devices_ref.get("console_enabled", True):
                safe_print("🔒 Console disabilitata — digita ':enable' per riattivarla")
                safe_print("⏳ Still scanning... don't worry 😉\n")
                continue

            ip_map = {d["ip"]: d for d in devices}
            for w_ip in watch_list:
                if w_ip in ip_map and device_states.get(w_ip) != ip_map[w_ip]:
                    safe_print(f"👁 ALERT: stato di {w_ip} aggiornato!")
                    beep()
                    device_states[w_ip] = ip_map[w_ip]

            if ip_input in ip_map:
                d = ip_map[ip_input]
                recently_inspected[d["ip"]] = time.time()
                timeline = devices_ref.setdefault("timeline", {})
                timeline.setdefault(d["ip"], []).append({
                    "time": time.time(),
                    "ports": d.get("ports"),
                    "risk": d["risk"]
                })
                safe_print("\n" + "-"*40)
                for k in ["ip","mac","vendor","hostname","os","device","ports","banner","risk","vendor_risk","last_seen"]:
                    val = d.get(k,"—")
                    if k=="ports" and val != "—":
                        val = ", ".join(map(str,val))
                    safe_print(f"{k.capitalize():<11}: {val}")
                safe_print("-"*40 + "\n")
                safe_print("💡 Mentre aspetti la mia prossima scansione puoi analizzare un altro IP se vuoi, digitalo qui: se dico che è gratis magari ti convinco di più?! XD")
            else:
                safe_print("❌ IP non presente tra i dispositivi rilevati.")

            with open(STATE_FILE, "w") as f:
                json.dump(devices_ref.get("current", []), f, indent=2)

    except KeyboardInterrupt:
        safe_print("\n🛑 Uscita dalla console...")
        if spinner_thread and spinner_thread.is_alive():
            spinner_event.set()
            spinner_thread.join()



# -------------------------
# INTRUDER ALERT
# -------------------------
def intruder_alert(devices):
    if not devices:
        return

    print("\n🚨🚨 INTRUDER ALERT 🚨🚨")

    for d in devices:
        print(
            f"⚠️ NEW DEVICE DETECTED → {d['ip']} "
            f"| {d['vendor']} | {d['device']}"
        )


# -------------------------
# STATS & ANIMATIONS
# -------------------------
SPINNER_FRAMES = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
RADAR_FRAMES = [
    "🛰 scanning ·    ",
    "🛰 scanning  ·   ",
    "🛰 scanning   ·  ",
    "🛰 scanning    · ",
    "🛰 scanning   ·  ",
    "🛰 scanning  ·   ",
]
BLINK_RED = "\033[5;31m"
RESET = "\033[0m"


def safe_print(*args, **kwargs):
    print(*args, **kwargs, flush=True)

def build_live_stats(devices):
    apple = sum(1 for d in devices if "Apple" in d["vendor"])
    printers = sum(1 for d in devices if "Printer" in d["device"])
    raspberry = sum(1 for d in devices if "Raspberry" in d["vendor"])

    risky = sorted(
        devices,
        key=lambda d: (
            d["risk"] != "✅ Low",
            len(d.get("ports") or [])
        ),
        reverse=True
    )

    top = risky[0] if risky else None

    return {
        "apple": apple,
        "printers": printers,
        "raspberry": raspberry,
        "top": top
    }

def marquee_devices(devices, offset, width=60):
    ips = " | ".join(d["ip"] for d in devices[:10])
    if len(ips) < width:
        ips += " " * width
    scroll = ips + "   " + ips
    return scroll[offset % len(scroll):offset % len(scroll)+width]

def network_activity_graph(devices, width=40):
    lines = []
    for d in devices[:5]:
        bar = "█" * min(width, len(d.get("ports") or []))
        lines.append(f"{d['ip']:<15} | {bar}")
    return "\n".join(lines)

def network_hints(devices):
    hints = []
    for d in devices[:5]:
        if "Apple" in d["vendor"]:
            hints.append(f"{d['ip']} device Apple, controlla aggiornamenti")
        if "Raspberry" in d["vendor"]:
            hints.append(f"{d['ip']} microcontroller rilevato")
    return hints

def live_wait(interval, devices_ref, prev_risks=None):
    if prev_risks is None:
        prev_risks = {}

    devices = devices_ref.get("current", [])
    stats = build_live_stats(devices)

    safe_print("\033[2J\033[H", end="") 
    safe_print("💻 Latest scan results:\n")

    safe_print("📊 Network summary")
    safe_print(
        f"🍎 Apple: {stats['apple']}   "
        f"🖨 Printers: {stats['printers']}   "
        f"🎛 Raspberry: {stats['raspberry']}\n"
    )

    if stats["top"]:
        top = stats["top"]
        ports = ", ".join(map(str, top.get("ports") or [])) or "none"
        safe_print(f"🔥 Top device: {top['ip']} | {ports} | {top['risk']}\n")

    safe_print("📡 Live network devices:")
    safe_print(marquee_devices(devices, 0)[:60])

    safe_print("\n📈 Network activity graph:")
    graph_lines = network_activity_graph(devices, width=40).split("\n")
    for line in graph_lines:
        safe_print(line)

    hints_lines = network_hints(devices)[:2]
    for h in hints_lines:
        safe_print(f"🧠 {h}")

    def countdown_animation():
        spinner_i = radar_i = marquee_i = 0
        n_lines = 1 + 1 + len(graph_lines) + len(hints_lines) 
        start = time.time()

        while True:
            elapsed = time.time() - start
            remaining = int(interval - elapsed)
            if remaining <= 0:
                break

            spinner = SPINNER_FRAMES[spinner_i % len(SPINNER_FRAMES)]
            radar = RADAR_FRAMES[radar_i % len(RADAR_FRAMES)]
            marquee_line = marquee_devices(devices, marquee_i)[:60]

            safe_print(f"\033[{n_lines}F", end="")
            safe_print(f"{spinner} {radar} Next scan in {remaining}s ...".ljust(80))
            safe_print(marquee_line.ljust(80))
            for g in graph_lines:
                safe_print(g.ljust(80))
            for h in hints_lines:
                safe_print(f"🧠 {h}".ljust(80))

            spinner_i += 1
            radar_i += 1
            marquee_i += 1
            time.sleep(1)

    t = threading.Thread(target=countdown_animation)
    t.start()
    t.join()

    safe_print("\n💥 Starting new scan!\n")




# -------------------------
# WATCH MODE LOOP
# -------------------------
def watch_mode(interval=600):
    print("\n👁 WATCH MODE ACTIVE — continuous monitoring\n")

    devices_ref = {
        "current": [],
        "console_enabled": True
    }

    threading.Thread(target=ip_console_thread, args=(devices_ref,), daemon=True).start()
    devices_ref["scan_in_progress"] = False

    while True:
        print("\n[WATCH] Running scheduled scan...\n")
        devices = arp_discovery(NETWORK)
        dhcp_names = dhcp_fingerprint(timeout=3)

        results = run_recon_scan(devices, dhcp_names, devices_ref, show_progress=False)

        for dev in results:
            update_baseline(dev)

        alerts = detect_anomalies(results)
        for a in alerts:
            print(a)

        generate_html_map(results)
        save_scan(results)

        devices_ref["current"] = results

        print(f"\n⏱ Next scan in {interval}s...\n")
        live_wait(interval, devices_ref)

def network_activity_graph(devices, width=40):
    lines = []
    for d in devices[:5]: 
        ports = len(d.get("ports") or [])
        bar = "█" * min(ports, width)
        lines.append(f"{d['ip'][:15]:15} | {bar}")
    return "\n".join(lines)

def network_hints(devices):
    hints = []
    for d in devices:
        ports = set(d.get("ports") or [])
        if 22 in ports and 80 in ports and d["risk"] != "✅ Low":
            hints.append(f"🧠 {d['ip']} potrebbe esporre servizi critici")
        elif "Apple" in d["vendor"]:
            hints.append(f"🧠 {d['ip']} device Apple, controlla aggiornamenti")
        elif "Raspberry" in d["vendor"]:
            hints.append(f"🧠 {d['ip']} microcontroller rilevato")
    return hints[:5]


# -------------------------
# LIVE NETWORK MAP HTML 
# -------------------------
def generate_html_map(results):
    import json, os
    from datetime import datetime

    nodes_data = []
    baseline = load_baseline()         
    baseline_before = load_baseline()    

    now = datetime.now()
    date_folder = now.strftime("%d-%m-%Y")
    time_stamp = now.strftime("%H-%M-%S")
    os.makedirs(f"scans/{date_folder}", exist_ok=True)

    for r in results:
        r["is_new"] = r["mac"] not in baseline_before
        # update_baseline(r) 
        last_seen_iso = baseline.get(r["mac"], {}).get("last_seen")
        last_seen = datetime.fromisoformat(last_seen_iso).strftime("%H:%M:%S") if last_seen_iso else now.strftime("%H:%M:%S")
        r["last_seen"] = last_seen
        label_text = f"{r['device']}\\n({r['last_seen']})"

        def device_color(device, risk, vendor, is_new):
            if "HIGH" in risk: return "#ff2e2e"
            if is_new: return "#ff7b00"
            v, d = vendor.lower(), device.lower()
            if any(x in v for x in ["apple","iphone","mac","ipad"]): return "#00c8ff"
            if any(x in d for x in ["printer","canon","zebra","xerox"]): return "#ffaa00"
            if any(x in d for x in ["router","network","cisco","tp-link","ubiquiti"]): return "#b26bff"
            if any(x in v for x in ["synology","qnap","nas"]): return "#ff66cc"
            if "raspberry pi" in v: return "#00ffea"
            if any(x in v for x in ["d-link","tp-link"]): return "#ffcc00"
            if "hikvision" in v: return "#ff4444"
            return "#00ff9f"

        nodes_data.append({
            "id": r["ip"],
            "label": label_text,
            "title": json.dumps({
                "IP": r["ip"],
                "MAC": r["mac"],
                "Vendor": r["vendor"],
                "Hostname": r["hostname"],
                "OS": r["os"],
                "Ports": r["ports"] if r["ports"] else "none",
                "Risk": r["risk"],
                "Vendor Risk": r["vendor_risk"],
                "Last Seen": r["last_seen"]
            }),
            "color": device_color(r["device"], r["risk"], r["vendor"], r["is_new"])
        })

    with open(f"scans/{date_folder}/scan_{time_stamp}.json", "w") as f:
        json.dump(nodes_data, f, indent=2)

    with open("network_data.json", "w") as f:
        json.dump(nodes_data, f, indent=2)

    html = f"""
<html>
<head>
<meta charset="UTF-8">
<script src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
<style>
body {{ background:#0a0a0a; color:#0f0; font-family:monospace; margin:0; padding:0; }}
#network {{ width:100%; height:90vh; border:1px solid #0f0; border-radius:8px; margin-top:10px; }}
#legend {{ padding:8px;font-size:14px; }}
.legend-item {{ display:inline-block; margin-right:15px; }}
.legend-dot {{ display:inline-block; width:15px; height:15px; border-radius:50%; margin-right:5px; vertical-align:middle; }}
.modal {{ display:none; position:fixed; z-index:10; left:0; top:0; width:100%; height:100%; overflow:auto; background-color:rgba(0,0,0,0.85); }}
.modal-content {{ background-color:#111; margin:10% auto; padding:20px; border:1px solid #0f0; width:400px; color:#0f0; border-radius:8px; white-space: pre-wrap; }}
.close {{ color:#f00; float:right; font-size:28px; font-weight:bold; cursor:pointer; }}
</style>
</head>
<body>
<h2>🚀 MR.ROBOT NETWORK MAP</h2>
<div id="legend">
    <div class="legend-item"><span class="legend-dot" style="background:#00ff9f"></span> Generic Device</div>
    <div class="legend-item"><span class="legend-dot" style="background:#00c8ff"></span> Apple Device</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ffaa00"></span> Network Printer</div>
    <div class="legend-item"><span class="legend-dot" style="background:#b26bff"></span> Router / Network</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ff7b00"></span> New Device</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ff2e2e"></span> High Risk</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ff66cc"></span> NAS (Synology/QNAP)</div>
    <div class="legend-item"><span class="legend-dot" style="background:#00ffea"></span> Raspberry Pi</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ffcc00"></span> Router Vendor-specific</div>
    <div class="legend-item"><span class="legend-dot" style="background:#ff4444"></span> High-risk Cameras (Hikvision)</div>
</div>
<div id="network"></div>
<div id="myModal" class="modal">
  <div class="modal-content">
    <span class="close">&times;</span>
    <pre id="modal-text"></pre>
  </div>
</div>
<script>
var nodes = new vis.DataSet({json.dumps(nodes_data)});
var edges = new vis.DataSet([]);
var lastDevices = {{}};
var lastPositions = {{}};

var container = document.getElementById('network');
var data = {{ nodes: nodes, edges: edges }};
var options = {{
    nodes: {{ shape:'dot', size:20 }},
    edges: {{ smooth:true }},
    physics: {{ enabled:true, stabilization:{{ iterations:200, updateInterval:25 }} }},
    interaction: {{ hover:true }}
}};
var network = new vis.Network(container, data, options);

var modal = document.getElementById("myModal");
var modalText = document.getElementById("modal-text");
var span = document.getElementsByClassName("close")[0];
span.onclick = function() {{ modal.style.display = "none"; }}
window.onclick = function(event) {{ if(event.target == modal) modal.style.display = "none"; }}

network.on("click", function(params) {{
    if(params.nodes.length === 0) return;
    const node = nodes.get(params.nodes[0]);
    const info = JSON.parse(node.title);
    function format(value){{
        if(value === null || value === undefined || value === "" || value === "none") return "—";
        if(Array.isArray(value)) return value.length ? value.join(", ") : "—";
        return value;
    }}
    let text = "";
    Object.entries(info).forEach(([k,v]) => {{
        text += k.padEnd(14) + ": " + format(v) + "\\n";
    }});
    modalText.textContent = text;
    modal.style.display = "block";
}});

function getColor(device,risk,is_new){{
    if(risk && risk.toUpperCase().includes("HIGH")) return "#ff2e2e";
    if(is_new) return "#ff7b00";
    let d = device.toLowerCase();
    if(d.includes("apple")) return "#00c8ff";
    if(d.includes("printer")) return "#ffaa00";
    if(d.includes("router") || d.includes("network")) return "#b26bff";
    return "#00ff9f";
}}

function updateMap(newData){{
    newData.forEach(d => {{
        d.color = getColor(d.device,d.risk,d.is_new);
        var existing = nodes.get(d.id);
        if(existing){{
            if(existing.label !== d.label || existing.color !== d.color){{
                if(lastPositions[d.id]){{ d.x=lastPositions[d.id].x; d.y=lastPositions[d.id].y; d.fixed={{x:true,y:true}}; }}
                nodes.update(d);
            }}
        }} else {{
            if(lastPositions[d.id]){{ d.x=lastPositions[d.id].x; d.y=lastPositions[d.id].y; d.fixed={{x:true,y:true}}; }}
            nodes.add(d);
        }}
        lastDevices[d.id] = d;
    }});

    Object.keys(lastDevices).forEach(id => {{
        if(!newData.find(d=>d.id===id)){{
            nodes.remove(id);
            delete lastDevices[id];
            delete lastPositions[id];
        }}
    }});

    nodes.forEach(n=>lastPositions[n.id]={{x:n.x,y:n.y}});
    nodes.forEach(n=>{{ n.fixed=false; nodes.update(n); }});
}}

function fetchData(){{
    fetch("network_data.json")
        .then(res=>res.json())
        .then(data=>updateMap(data))
        .catch(err=>console.log(err));
}}

fetchData();
setInterval(fetchData, 10*60*1000);
</script>
</body>
</html>
"""

    with open("network_map.html", "w") as f:
        f.write(html)


# -------------------------
# SERVER DASHBOARD
# -------------------------
def start_dashboard():
    global DASHBOARD_SERVER_STARTED

    if DASHBOARD_SERVER_STARTED:
        return

    DASHBOARD_SERVER_STARTED = True

    def run():
        try:
            server = HTTPServer(
                ("0.0.0.0", 4040),
                SimpleHTTPRequestHandler
            )
            print("🌐 Dashboard live → http://localhost:4040/network_map.html")
            server.serve_forever()
        except OSError:
            print("⚠️ Dashboard server already running (port busy)")

    threading.Thread(target=run, daemon=True).start()


# -------------------------
# HACKER STYLE CONSOLE
# -------------------------
def risk_color(risk):
    if "HIGH" in risk:
        return "\033[91m" + risk + "\033[0m"
    if "Medium" in risk:
        return "\033[93m" + risk + "\033[0m"
    return "\033[92m" + risk + "\033[0m"


# -------------------------
# ENGINE CENTRALE
# -------------------------
def run_recon_scan(devices, dhcp_names, devices_ref=None, show_progress=True):
    results = []

    if devices_ref:
        devices_ref["scan_in_progress"] = True
        devices_ref["scan_total"] = len(devices)
        devices_ref["scan_progress"] = 0

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        futures = [
            executor.submit(recon_device, d, dhcp_names)
            for d in devices
        ]

        iterator = as_completed(futures)

        if show_progress:
            iterator = tqdm(iterator,
                            total=len(futures),
                            desc="Recon",
                            dynamic_ncols=True)

        for future in iterator:
            r = future.result()
            results.append(r)

            if devices_ref:
                devices_ref["scan_progress"] += 1
                devices_ref["scan_current_ip"] = r["ip"]

    if devices_ref:
        devices_ref["scan_in_progress"] = False

    return results


# -------------------------
# MAIN
# -------------------------
start_time = time.time()

def main():
    devices = arp_discovery(NETWORK)

    print("[PHASE 0] Passive DHCP fingerprinting...\n")
    dhcp_names = dhcp_fingerprint(timeout=4)

    print("[PHASE 2] Deep reconnaissance...\n")

    results = run_recon_scan(
        devices,
        dhcp_names,
        devices_ref=None,
        show_progress=True
    )

    print("\n========== NETWORK INTELLIGENCE ==========")
    for r in results:
        print(
            f"{r['ip']:15} | "
            f"{r['vendor'][:20]:20} | "
            f"{r['device']:18} | "
            f"{r['os']:18} | "
            f"{r['risk']}"
        )

    generate_html_map(results)
    start_dashboard()

    old = load_last_scan()
    save_scan(results)

    new_devices = detect_new_devices(old, results)
    intruder_alert(new_devices)

    print(f"\n⚡ Scan completed in {round(time.time()-start_time,2)}s")


if __name__ == "__main__":
    print("\n💻 Starting MR.ROBOT Network Recon...\n")

    start_dashboard()

    print("[INITIAL SCAN] Running first full network scan...\n")
    devices = arp_discovery(NETWORK)
    dhcp_names = dhcp_fingerprint(timeout=4)

    results = []
    results = run_recon_scan(
        devices,
        dhcp_names,
        devices_ref=None,
        show_progress=True
    )

    for r in results:
        update_baseline(r)
        print(f"🟢 {r['ip']} | {r['device']} | {r['os']} | {risk_color(r['risk'])}")

    generate_html_map(results)
    save_scan(results)

    old_scan = load_last_scan()
    new_devices = detect_new_devices(old_scan, results)
    intruder_alert(new_devices)

    print(f"\n⚡ Initial scan completed in {round(time.time() - start_time, 2)}s\n")

    watch_mode(interval=600) 