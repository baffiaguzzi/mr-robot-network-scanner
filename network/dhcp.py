from scapy.all import sniff, DHCP

def dhcp_fingerprint(timeout=5):
    discovered = {}

    def handle(pkt):
        if pkt.haslayer(DHCP):
            mac = pkt.src
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple) and opt[0] == "hostname":
                    discovered[mac] = opt[1].decode(errors="ignore")

    sniff(filter="udp and (port 67 or 68)", prn=handle, timeout=timeout, store=0)

    return discovered
