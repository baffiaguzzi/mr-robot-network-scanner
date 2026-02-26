import threading
from monitor.console import ip_console_thread
from monitor.live_stats import live_wait
from output.html_map import generate_html_map
from output.snapshot import save_scan
from network.dhcp import dhcp_fingerprint
from core.discovery import arp_discovery
from analysis.baseline import update_baseline
from analysis.anomalies import detect_anomalies
from core.scanner import run_recon_scan
from config.settings import NETWORK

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
