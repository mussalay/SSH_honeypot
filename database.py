"""SQLite upserts keyed by session ID, with JSON arrays stored as text."""
import sqlite3
from contextlib import closing
from pathlib import Path

import pandas as pd


def save_sessions(frame, path="data/honeypot.db"):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = list(frame.columns)
    types = {c: "REAL" if pd.api.types.is_numeric_dtype(frame[c]) else "TEXT" for c in columns}
    declaration = ", ".join(f'"{c}" {types[c]}' + (" PRIMARY KEY" if c == "session_id" else "") for c in columns)
    names = ", ".join(f'"{c}"' for c in columns)
    updates = ", ".join(f'"{c}"=excluded."{c}"' for c in columns if c != "session_id")
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute(f"CREATE TABLE IF NOT EXISTS sessions ({declaration})")
        connection.executemany(f"INSERT INTO sessions ({names}) VALUES ({','.join('?' for _ in columns)}) "
                               f"ON CONFLICT(session_id) DO UPDATE SET {updates}",
                               frame.astype(object).where(frame.notna(), None).itertuples(index=False, name=None))


def load_sessions(path="data/honeypot.db"):
    with closing(sqlite3.connect(path)) as connection:
        return pd.read_sql_query("SELECT * FROM sessions ORDER BY started_at", connection)
