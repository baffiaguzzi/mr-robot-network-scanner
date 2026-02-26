def classify_device(vendor, ports, hostname=""):
    v = vendor.lower()
    h = hostname.lower()

    if "iphone" in h:
        return "iPhone"
    if "macbook" in h or "imac" in h:
        return "Mac"
    if "tv" in h or 554 in ports:
        return "Smart TV"
    if 9100 in ports:
        return "Printer"
    if "apple" in v:
        return "Apple device"
    if "samsung" in v:
        return "Android device"
    if "cisco" in v or "tp-link" in v:
        return "Router"

    return "Generic device"
