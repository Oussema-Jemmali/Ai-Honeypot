# honeypot/auth.py: decides whether a login attempt is accepted.
# The counter is kept PER SOURCE IP (not per connection), because bots like hydra
# open a brand-new connection for every password they try.
import threading
import time
from honeypot.config import CFG

ACCEPT_AFTER = CFG["auth"]["accept_after_attempts"]   # N-th attempt from an IP succeeds
WINDOW = 600            # seconds: if an IP is silent this long, its counter restarts
MAX_TRACKED_IPS = 10000 # memory protection against floods from many source IPs

_lock = threading.Lock()   # SSH runs in threads, Telnet in asyncio: protect the shared dict
_attempts = {}             # ip -> (attempt_count, timestamp_of_last_attempt)


def check_login(ip: str) -> bool:
    """Call once per login attempt. Returns True if the attacker gets in."""
    now = time.time()
    with _lock:
        if len(_attempts) > MAX_TRACKED_IPS:
            _attempts.clear()
        count, last = _attempts.get(ip, (0, now))
        if now - last > WINDOW:
            count = 0
        count += 1
        if count >= ACCEPT_AFTER:
            _attempts.pop(ip, None)        # success: restart the cycle for this IP
            return True
        _attempts[ip] = (count, now)
        return False
