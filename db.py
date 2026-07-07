"""
db.py
------
All SQLite database access for the password manager.

Two tables:
  - config: a single row holding the salt (for key derivation) and an
            encrypted "verifier" string used to check the master password.
  - entries: the actual saved accounts (service, username, encrypted password).

The database file (vault.db) is created in the same folder as the app,
so everything stays local to your computer. Nothing is sent anywhere.
"""

import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vault.db")

VERIFIER_TEXT = "vault-ok"  # known plaintext used only to check the master password


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            salt BLOB NOT NULL,
            verifier TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service TEXT NOT NULL,
            username TEXT NOT NULL,
            encrypted_password TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def vault_exists() -> bool:
    """True if a master password / vault has already been set up."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM config")
    count = cur.fetchone()[0]
    conn.close()
    return count > 0


def create_vault(salt: bytes, encrypted_verifier: str):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO config (id, salt, verifier) VALUES (1, ?, ?)",
        (salt, encrypted_verifier),
    )
    conn.commit()
    conn.close()


def get_salt_and_verifier():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT salt, verifier FROM config WHERE id = 1")
    row = cur.fetchone()
    conn.close()
    if row is None:
        return None, None
    return row[0], row[1]


def update_verifier_and_reencrypt(new_salt: bytes, new_verifier: str, re_encrypted_entries):
    """
    Used when changing the master password:
    - stores the new salt/verifier
    - overwrites every entry's encrypted_password with a version re-encrypted
      under the new key
    re_encrypted_entries: list of (id, new_encrypted_password) tuples
    """
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("UPDATE config SET salt = ?, verifier = ? WHERE id = 1", (new_salt, new_verifier))
    cur.executemany(
        "UPDATE entries SET encrypted_password = ? WHERE id = ?",
        [(pw, entry_id) for entry_id, pw in re_encrypted_entries],
    )
    conn.commit()
    conn.close()


def add_entry(service: str, username: str, encrypted_password: str):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO entries (service, username, encrypted_password, created_at) VALUES (?, ?, ?, ?)",
        (service, username, encrypted_password, datetime.now().isoformat(timespec="seconds")),
    )
    conn.commit()
    conn.close()


def get_all_entries():
    """Returns list of (id, service, username, encrypted_password, created_at)."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, service, username, encrypted_password, created_at FROM entries ORDER BY service COLLATE NOCASE")
    rows = cur.fetchall()
    conn.close()
    return rows


def delete_entry(entry_id: int):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
    conn.commit()
    conn.close()


def update_entry(entry_id: int, service: str, username: str, encrypted_password: str):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "UPDATE entries SET service = ?, username = ?, encrypted_password = ? WHERE id = ?",
        (service, username, encrypted_password, entry_id),
    )
    conn.commit()
    conn.close()
