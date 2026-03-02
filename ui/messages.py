class Msg:
    NEW_DEVICE = "new_device"
    ANOMALY_PORTS = "anomaly_ports"
    IP_CHANGE = "ip_change"
    NEW_DEVICES_DETECTED = "new_devices_detected"
    IP_NOT_FOUND = "ip_not_found"

MESSAGES = {
    Msg.NEW_DEVICE: "🚨 NEW DEVICE → {ip} | {device} | {vendor}",
    Msg.ANOMALY_PORTS: "⚠️ ANOMALY → {ip} opened new ports: {ports}",
    Msg.IP_CHANGE: "⚠️ IP CHANGE → {ip} (was {old_ip})",

    Msg.NEW_DEVICES_DETECTED: "🚨 New devices detected!",
    Msg.IP_NOT_FOUND: "❌ IP not found among detected devices."
}