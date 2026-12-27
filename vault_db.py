import hashlib
import sqlite3
from contextlib import closing
from datetime import datetime

DB_PATH = "deceptivault_pro.db"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with closing(get_connection()) as conn, conn:
        conn.execute(
            """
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
            """
        )
        # Safe migration for existing deceptivault_pro.db databases
        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(vaults)").fetchall()
        }
        if "payload_type" not in existing_cols:
            conn.execute(
                "ALTER TABLE vaults ADD COLUMN payload_type TEXT NOT NULL DEFAULT 'records'"
            )
        if "original_filename" not in existing_cols:
            conn.execute(
                "ALTER TABLE vaults ADD COLUMN original_filename TEXT NOT NULL DEFAULT ''"
            )
        conn.execute(
            """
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
            """
        )
        conn.commit()


def save_vault(
    vault_name: str,
    category: str,
    block_count: int,
    cipher_packet_b64: str,
    payload_type: str = "records",
    original_filename: str = "",
) -> None:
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
        conn.commit()


def list_vaults() -> list[dict]:
    with closing(get_connection()) as conn, conn:
        rows = conn.execute(
            "SELECT id, vault_name, category, payload_type, original_filename, block_count, created_at, updated_at "
            "FROM vaults ORDER BY updated_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def get_vault_by_name(vault_name: str) -> dict | None:
    with closing(get_connection()) as conn, conn:
        row = conn.execute("SELECT * FROM vaults WHERE vault_name = ?", (vault_name,)).fetchone()
        return dict(row) if row else None


def delete_vault(vault_name: str) -> None:
    with closing(get_connection()) as conn, conn:
        conn.execute("DELETE FROM vaults WHERE vault_name = ?", (vault_name,))
        conn.commit()


def log_soc_event(
    vault_name: str,
    source_type: str,
    candidate_password: str,
    is_authentic: bool,
    payload_fingerprint: str,
    payload_type: str = "records",
) -> None:
    """
    Silently records vault unlock attempts into SOC telemetry without alerting
    the user or attacker on the front-end unlock screen.
    """
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    key_hash_prefix = hashlib.sha256(candidate_password.encode("utf-8")).hexdigest()[:12]

    if is_authentic:
        mode = "AUTHENTIC_VAULT_UNLOCKED"
        severity = "INFO - VERIFIED"
        action = "Valid DTE+CRC32 header verified; authentic multi-block payload released."
    else:
        mode = "HONEY_TRAP_DECOY_SERVED"
        severity = "HIGH - UNAUTHORIZED / BRUTE-FORCE"
        if payload_type == "file":
            action = "Wrong key detected; served format-matched synthetic decoy file with zero error oracle."
        else:
            action = "Wrong key detected; served synthetic 8-12 row decoy DB with zero error oracle."

    with closing(get_connection()) as conn, conn:
        conn.execute(
            """
            INSERT INTO soc_intrusion_logs (
                timestamp, vault_name, source_type, resolution_mode,
                threat_severity, key_sha256_prefix, payload_fingerprint, soc_action
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now, vault_name, source_type, mode, severity, key_hash_prefix, payload_fingerprint, action),
        )
        conn.commit()


def get_soc_logs(limit: int = 100) -> list[dict]:
    with closing(get_connection()) as conn, conn:
        rows = conn.execute(
            "SELECT * FROM soc_intrusion_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def clear_soc_logs() -> None:
    with closing(get_connection()) as conn, conn:
        conn.execute("DELETE FROM soc_intrusion_logs")
        conn.commit()
