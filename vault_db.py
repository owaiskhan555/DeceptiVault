"""SQLite Persistence & Silent SOC Intrusion Telemetry for DeceptiVault Pro v2.

Manages two tables in ``deceptivault_pro.db``:
- ``vaults``: Encrypted multi-block H-DNA-X packets plus non-secret mode/filename metadata.
- ``soc_intrusion_logs``: Silent Blue-Team audit trail capturing key hashes and decoy triggers.
"""

import hashlib
import sqlite3
from contextlib import closing
from datetime import datetime

DB_PATH = "deceptivault_pro.db"


def get_connection() -> sqlite3.Connection:
    """Opens a SQLite connection configured with dict-like Row access."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


# =====================================================================
# SCHEMA INITIALIZATION & SAFE V2 MIGRATION
# =====================================================================
def init_db() -> None:
    """Creates tables if missing and safely migrates legacy V1 vault schemas."""
    with closing(get_connection()) as conn, conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vaults (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vault_name TEXT UNIQUE NOT NULL,
                category TEXT NOT NULL,
                block_count INTEGER NOT NULL,
                cipher_packet_b64 TEXT NOT NULL,
                payload_type TEXT NOT NULL DEFAULT 'records',
                original_filename TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(vaults)").fetchall()}
        if "payload_type" not in cols:
            conn.execute("ALTER TABLE vaults ADD COLUMN payload_type TEXT NOT NULL DEFAULT 'records'")
        if "original_filename" not in cols:
            conn.execute("ALTER TABLE vaults ADD COLUMN original_filename TEXT NOT NULL DEFAULT ''")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS soc_intrusion_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                vault_name TEXT NOT NULL,
                source_type TEXT NOT NULL,
                resolution_mode TEXT NOT NULL,
                threat_severity TEXT NOT NULL,
                key_sha256_prefix TEXT NOT NULL,
                payload_fingerprint TEXT NOT NULL,
                soc_action TEXT NOT NULL
            )
        """)


# =====================================================================
# VAULT CRUD OPERATIONS
# =====================================================================
def save_vault(
    vault_name: str,
    category: str,
    block_count: int,
    cipher_packet_b64: str,
    payload_type: str = "records",
    original_filename: str = "",
) -> None:
    """Inserts or updates an encrypted H-DNA-X vault record in SQLite."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with closing(get_connection()) as conn, conn:
        conn.execute(
            """
            INSERT INTO vaults (
                vault_name, category, block_count, cipher_packet_b64,
                payload_type, original_filename, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(vault_name) DO UPDATE SET
                category = excluded.category,
                block_count = excluded.block_count,
                cipher_packet_b64 = excluded.cipher_packet_b64,
                payload_type = excluded.payload_type,
                original_filename = excluded.original_filename,
                updated_at = excluded.updated_at
            """,
            (vault_name, category, block_count, cipher_packet_b64, payload_type, original_filename, now, now),
        )


def list_vaults() -> list[dict]:
    """Returns summary metadata for all stored vaults ordered by latest update."""
    with closing(get_connection()) as conn, conn:
        rows = conn.execute(
            "SELECT id, vault_name, category, payload_type, original_filename, block_count, created_at, updated_at "
            "FROM vaults ORDER BY updated_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def get_vault_by_name(vault_name: str) -> dict | None:
    """Fetches a full vault row (including ciphertext packet) by unique name."""
    with closing(get_connection()) as conn, conn:
        row = conn.execute("SELECT * FROM vaults WHERE vault_name = ?", (vault_name,)).fetchone()
        return dict(row) if row else None


def delete_vault(vault_name: str) -> None:
    """Deletes a stored vault by name."""
    with closing(get_connection()) as conn, conn:
        conn.execute("DELETE FROM vaults WHERE vault_name = ?", (vault_name,))


# =====================================================================
# SILENT SOC INTRUSION TELEMETRY
# =====================================================================
def log_soc_event(
    vault_name: str,
    source_type: str,
    candidate_password: str,
    is_authentic: bool,
    payload_fingerprint: str,
    payload_type: str = "records",
) -> None:
    """Silently logs vault unlock attempts without exposing an oracle to the front end."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    key_prefix = hashlib.sha256(candidate_password.encode("utf-8")).hexdigest()[:12]
    if is_authentic:
        mode, severity = "AUTHENTIC_VAULT_UNLOCKED", "INFO - VERIFIED"
        action = "Valid DTE+CRC32 header verified; authentic multi-block payload released."
    else:
        mode, severity = "HONEY_TRAP_DECOY_SERVED", "HIGH - UNAUTHORIZED / BRUTE-FORCE"
        action = (
            "Wrong key detected; served format-matched synthetic decoy file with zero error oracle."
            if payload_type == "file"
            else "Wrong key detected; served synthetic 8-12 row decoy DB with zero error oracle."
        )
    with closing(get_connection()) as conn, conn:
        conn.execute(
            """
            INSERT INTO soc_intrusion_logs (
                timestamp, vault_name, source_type, resolution_mode,
                threat_severity, key_sha256_prefix, payload_fingerprint, soc_action
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now, vault_name, source_type, mode, severity, key_prefix, payload_fingerprint, action),
        )


def get_soc_logs(limit: int = 100) -> list[dict]:
    """Returns the most recent SOC intrusion telemetry records."""
    with closing(get_connection()) as conn, conn:
        rows = conn.execute("SELECT * FROM soc_intrusion_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def clear_soc_logs() -> None:
    """Clears all recorded SOC telemetry events."""
    with closing(get_connection()) as conn, conn:
        conn.execute("DELETE FROM soc_intrusion_logs")
