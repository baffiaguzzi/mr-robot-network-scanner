import sys
import time
import threading
import itertools
from config.settings import CYAN, RESET

spinner_active = False
spinner_thread = None
print_lock = threading.Lock()

def _spinner_worker(text):
    for c in itertools.cycle("|/-\\"):
        if not spinner_active:
            break
        sys.stdout.write(f"\r{CYAN}{text} {c}{RESET}")
        sys.stdout.flush()
        time.sleep(0.12)

    sys.stdout.write("\r" + " " * (len(text) + 5) + "\r")
    sys.stdout.flush()

def start_spinner(text="Scanning network"):
    global spinner_active, spinner_thread
    if spinner_active:
        return
    spinner_active = True
    spinner_thread = threading.Thread(
        target=_spinner_worker,
        args=(text,),
        daemon=True
    )
    spinner_thread.start()

def stop_spinner():
    global spinner_active
    spinner_active = False

def spinner_loop(stop_event, msg="Scanning..."):
    frames = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]
    i = 0
    while not stop_event.is_set():
        with print_lock:
            sys.stdout.write(f"\r{frames[i % len(frames)]} {msg}".ljust(50))
            sys.stdout.flush()
        i += 1
        time.sleep(0.15)
    with print_lock:
        sys.stdout.write("\r" + " "*50 + "\r")
        sys.stdout.flush()
