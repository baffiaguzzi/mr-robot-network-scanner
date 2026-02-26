from network.hostname import resolve_hostname
from network.fingerprint import guess_os, detect_printer, detect_http_service
from core.ports import scan_ports
from analysis.risk_engine import risk_score, vendor_risk
from analysis.classifier import classify_device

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
