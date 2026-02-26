import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from config.settings import PORT_TIMEOUT, COMMON_PORTS

def check_port(ip, port):
    try:
        s = socket.create_connection((ip, port), timeout=PORT_TIMEOUT)
        s.close()
        return port
    except:
        return None

def scan_ports(ip):
    open_ports = []

    with ThreadPoolExecutor(max_workers=len(COMMON_PORTS)) as executor:
        futures = {executor.submit(check_port, ip, p): p for p in COMMON_PORTS}

        for f in as_completed(futures):
            result = f.result()
            if result:
                open_ports.append(result)

    return open_ports
