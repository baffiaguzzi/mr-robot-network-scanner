from config.settings import VENDOR_RISK_DB

def risk_score(ports, device):
    risk = 0

    if 23 in ports:
        risk += 5

    if 3389 in ports:
        risk += 3

    if 445 in ports:
        risk += 2

    if 80 in ports and 443 not in ports:
        risk += 2

    if 9100 in ports:
        risk += 1

    if "unknown" in device.lower():
        risk += 1

    if risk >= 5:
        return "🔥 HIGH"
    elif risk >= 3:
        return "⚠️ Medium"
    return "✅ Low"

def vendor_risk(vendor):
    v = vendor.lower()
    for key in VENDOR_RISK_DB:
        if key in v:
            return VENDOR_RISK_DB[key]
    return "Unknown"
