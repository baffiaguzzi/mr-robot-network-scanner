import threading
from tqdm import tqdm

progress_lock = threading.Lock()
stdout_lock = threading.Lock()
print_lock = threading.Lock()

def safe_print(*args, **kwargs):
    print(*args, **kwargs, flush=True)

def safe_print(*args, **kwargs):
    with print_lock:
        print(*args, **kwargs, flush=True)

def safe_tqdm_write(msg):
    with progress_lock:
        tqdm.write(msg)
