import json
import sys
import time
import threading
from tqdm import tqdm
from config.settings import CRITICAL_PORTS, STATE_FILE, INSPECT_COOLDOWN
from ui.colors import BLINK_RED, RESET, YELLOW, GREEN, CYAN, RED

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

