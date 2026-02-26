import time
import threading
from config.settings import SPINNER_FRAMES, RADAR_FRAMES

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
