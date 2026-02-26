import json
import os
from datetime import datetime
from config.settings import LOG_DIR

def save_scan(results):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{LOG_DIR}/scan_{timestamp}.json"

    with open(filename, "w") as f:
        json.dump(results, f, indent=2)

    return filename

def load_last_scan():
    files = sorted(os.listdir(LOG_DIR))

    if not files:
        return []

    with open(os.path.join(LOG_DIR, files[-1])) as f:
        return json.load(f)
 