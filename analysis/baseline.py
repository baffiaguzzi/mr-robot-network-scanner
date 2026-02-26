import json
import os
from datetime import datetime
from config.settings import BASELINE_FILE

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
