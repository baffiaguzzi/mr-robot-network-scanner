from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
from core.recon import recon_device
from config.settings import MAX_THREADS

def run_recon_scan(devices, dhcp_names, devices_ref=None, show_progress=True):
    results = []

    if devices_ref:
        devices_ref["scan_in_progress"] = True
        devices_ref["scan_total"] = len(devices)
        devices_ref["scan_progress"] = 0

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        futures = [
            executor.submit(recon_device, d, dhcp_names)
            for d in devices
        ]

        iterator = as_completed(futures)

        if show_progress:
            iterator = tqdm(iterator,
                            total=len(futures),
                            desc="Recon",
                            dynamic_ncols=True)

        for future in iterator:
            r = future.result()
            results.append(r)

            if devices_ref:
                devices_ref["scan_progress"] += 1
                devices_ref["scan_current_ip"] = r["ip"]

    if devices_ref:
        devices_ref["scan_in_progress"] = False

    return results
