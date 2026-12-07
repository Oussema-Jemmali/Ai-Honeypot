# honeypot/db.py: SQLite storage for every attacker event
import sqlite3
from datetime import datetime, timezone

def init_db(path: str) -> None:
    """Create the events table if it doesn't exist yet."""
    with sqlite3.connect(path, timeout=10) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                ts        TEXT NOT NULL,   -- UTC timestamp (ISO format)
                src_ip    TEXT NOT NULL,   -- attacker IP
                src_port  INTEGER,
                service   TEXT NOT NULL,   -- ssh / telnet / http
                event     TEXT NOT NULL,   -- connect / login / command
                data      TEXT             -- username:password, command, etc.
            )
        """)

def log_event(path: str, ip: str, port: int, service: str, event: str, data: str = "") -> None:
    """Insert one event. Sync sqlite is fine at lab scale (short writes)."""
    with sqlite3.connect(path, timeout=10) as conn:
        conn.execute(
            "INSERT INTO events (ts, src_ip, src_port, service, event, data) VALUES (?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), ip, port, service, event, data),
        )
