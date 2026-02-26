
import os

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

LOG_DIR = "network_logs"
BASELINE_FILE = os.path.join(LOG_DIR, "baseline.json")

STATE_FILE = "device_state.json"
CRITICAL_PORTS = {22, 23, 445, 3389, 8080, 9100}
INSPECT_COOLDOWN = 120 

RESET = "\033[0m"
RED = "\033[31m"
BLINK_RED = "\033[5;31m"
YELLOW = "\033[33m"
GREEN = "\033[32m"
CYAN = "\033[36m"

SPINNER_FRAMES = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
RADAR_FRAMES = [
    "🛰 scanning ·    ",
    "🛰 scanning  ·   ",
    "🛰 scanning   ·  ",
    "🛰 scanning    · ",
    "🛰 scanning   ·  ",
    "🛰 scanning  ·   ",
]