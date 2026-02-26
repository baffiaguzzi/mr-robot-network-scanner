
import os
from scapy.all import ARP, Ether, srp
from mac_vendor_lookup import MacLookup

mac_lookup = MacLookup()
if not os.path.exists(os.path.expanduser("~/.cache/mac-vendors.txt")):
    mac_lookup.update_vendors()

def arp_discovery(network):
    print("[PHASE 1] ARP sweep (Layer2 discovery)")

    arp = ARP(pdst=network)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    result = srp(packet, timeout=2, verbose=0)[0]

    devices = []

    for _, received in result:
        mac = received.hwsrc

        try:
            vendor = mac_lookup.lookup(mac)
        except:
            vendor = "Unknown vendor"

        devices.append({
            "ip": received.psrc,
            "mac": mac,
            "vendor": vendor
        })

    print(f"[INFO] Live devices detected: {len(devices)}\n")
    return devices
