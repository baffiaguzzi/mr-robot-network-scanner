from .baseline import load_baseline
from ui.messages import MESSAGES, Msg

def detect_anomalies(devices):
    baseline = load_baseline()
    alerts = []

    for d in devices:
        mac = d["mac"]
        if mac not in baseline:
            alerts.append(
                MESSAGES[Msg.NEW_DEVICE].format(
                    ip=d["ip"],
                    device=d["device"],
                    vendor=d["vendor"]
                )
            )
        else:
            old_ports = set(baseline[mac]["ports"])
            new_ports = set(d["ports"])
            opened_ports = new_ports - old_ports
            if new_ports - old_ports:
                alerts.append(
                    MESSAGES[Msg.ANOMALY_PORTS].format(
                        ip=d["ip"],
                        ports=opened_ports
                    )                    
                )
            old_ip = baseline[mac]["ip"]
            if old_ip != d["ip"]:
                alerts.append(
                    MESSAGES[Msg.IP_CHANGE].format(
                        ip=d["ip"],
                        old_ip=old_ip
                    )                    
                )
    return alerts

def detect_new_devices(old, new):
    old_macs = {d["mac"] for d in old}
    new_devices = [d for d in new if d["mac"] not in old_macs]
    return new_devices
 