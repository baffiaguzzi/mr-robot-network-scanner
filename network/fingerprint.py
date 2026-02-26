import socket
from scapy.all import IP, ICMP, sr1

def guess_os(ip):
    try:
        pkt = sr1(IP(dst=ip)/ICMP(), timeout=1, verbose=0)
        if not pkt:
            return "Unknown"

        ttl = pkt.ttl

        if ttl <= 64:
            return "Linux / macOS / iOS"
        elif ttl <= 128:
            return "Windows"
        else:
            return "Network device"
    except:
        return "Unknown"

def detect_http_service(ip, port):
    try:
        s = socket.create_connection((ip, port), timeout=1)
        s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        data = s.recv(512).decode(errors="ignore")
        s.close()

        for line in data.splitlines():
            if "Server:" in line:
                return line.replace("Server:", "").strip()

        return "HTTP service"
    except:
        return None
    
def detect_printer(ip, ports):
    if 9100 not in ports:
        return None

    try:
        s = socket.create_connection((ip, 9100), timeout=1)
        s.send(b"~HS\n")  # Zebra status command
        data = s.recv(200).decode(errors="ignore")
        s.close()

        if data:
            return "Zebra/RAW Printer"
    except:
        pass

    return "Network Printer"
