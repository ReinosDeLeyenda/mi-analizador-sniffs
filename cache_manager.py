import os
import sqlite3
import threading


class CacheManager:
    """Gestiona la caché persistente en SQLite con escritura por lotes."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.lock = threading.Lock()
        self._init_tables()

    def _init_tables(self):
        with self.lock, self.conn:
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.execute("PRAGMA synchronous=NORMAL;")
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS sniff_cache (
                    filepath TEXT PRIMARY KEY,
                    size INTEGER NOT NULL,
                    mtime REAL NOT NULL,
                    build INTEGER
                )
            """)
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS app_state (
                    key TEXT PRIMARY KEY,
                    value TEXT
                )
            """)

    def get_state(self, key: str, default: str = "") -> str:
        with self.lock:
            cur = self.conn.execute("SELECT value FROM app_state WHERE key = ?", (key,))
            row = cur.fetchone()
            return row[0] if row else default

    def set_state(self, key: str, value: str):
        with self.lock, self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO app_state (key, value) VALUES (?, ?)",
                (key, value),
            )

    def load_all_cache_map(self) -> dict:
        with self.lock:
            cur = self.conn.execute("SELECT filepath, size, mtime, build FROM sniff_cache")
            return {row[0]: (row[1], row[2], row[3]) for row in cur.fetchall()}

    def upsert_batch(self, records: list):
        if not records:
            return
        with self.lock, self.conn:
            self.conn.executemany(
                "INSERT OR REPLACE INTO sniff_cache (filepath, size, mtime, build) VALUES (?, ?, ?, ?)",
                records,
            )

    def move_entry(self, old_path: str, new_path: str):
        old_norm = os.path.normpath(old_path)
        new_norm = os.path.normpath(new_path)
        try:
            st = os.stat(new_norm)
            with self.lock:
                cur = self.conn.execute("SELECT build FROM sniff_cache WHERE filepath = ?", (old_norm,))
                row = cur.fetchone()
                build = row[0] if row else None
                with self.conn:
                    self.conn.execute("DELETE FROM sniff_cache WHERE filepath = ?", (old_norm,))
                    self.conn.execute(
                        "INSERT OR REPLACE INTO sniff_cache (filepath, size, mtime, build) VALUES (?, ?, ?, ?)",
                        (new_norm, st.st_size, st.st_mtime, build),
                    )
        except Exception:
            pass

    def prune_missing_under(self, root_dir: str):
        norm_root = os.path.normpath(root_dir) + os.sep
        with self.lock:
            cur = self.conn.execute(
                "SELECT filepath FROM sniff_cache WHERE filepath LIKE ?", (norm_root + "%",)
            )
            to_delete = [r[0] for r in cur.fetchall() if not os.path.exists(r[0])]
            if to_delete:
                with self.conn:
                    self.conn.executemany("DELETE FROM sniff_cache WHERE filepath = ?", [(p,) for p in to_delete])

    def clear_sniff_cache(self):
        with self.lock, self.conn:
            self.conn.execute("DELETE FROM sniff_cache")

    def close(self):
        with self.lock:
            self.conn.close()
