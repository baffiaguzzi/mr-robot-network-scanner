from .baseline import load_baseline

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

def detect_new_devices(old, new):
    old_macs = {d["mac"] for d in old}
    new_devices = [d for d in new if d["mac"] not in old_macs]
    return new_devices
 