import os
import sqlite3
from datetime import datetime


def _default_db_path() -> str:
    if os.getenv("IDS_DB_PATH"):
        return os.environ["IDS_DB_PATH"]
    if os.getenv("VERCEL"):
        return "/tmp/ids_logs.db"
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "ids_logs.db")


DB_PATH = _default_db_path()


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            action_type TEXT NOT NULL,
            filename TEXT,
            threat_level TEXT,
            details TEXT
        )
        """
    )
    conn.commit()
    conn.close()


def add_log(action_type: str, filename: str, threat_level: str, details: str) -> None:
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(
            "INSERT INTO scan_logs (timestamp, action_type, filename, threat_level, details) VALUES (?, ?, ?, ?, ?)",
            (timestamp, action_type, filename, threat_level, details),
        )
        conn.commit()
        conn.close()
    except Exception as exc:
        print(f"Database Log Error: {exc}")


def get_logs() -> list[dict[str, object]]:
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, timestamp, action_type, filename, threat_level, details "
            "FROM scan_logs ORDER BY id DESC LIMIT 500"
        )
        rows = cursor.fetchall()
        conn.close()

        results = []
        for row in rows:
            results.append(
                {
                    "id": row[0],
                    "timestamp": row[1],
                    "action": row[2],
                    "target": row[3],
                    "threat_level": row[4],
                    "details": row[5],
                }
            )
        return results
    except Exception as exc:
        print(f"Database Fetch Error: {exc}")
        return []
