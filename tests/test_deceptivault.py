import base64
import csv
import io
import json
import sqlite3
import sys
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import hdnax_engine
import vault_db


def test_sqlite_migration_preserves_existing_vaults(tmp_path, monkeypatch):
    db_file = tmp_path / "legacy.db"
    monkeypatch.setattr(vault_db, "DB_PATH", str(db_file))

    # Create pre-v2 schema without payload_type or original_filename
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            """
            CREATE TABLE vaults (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vault_name TEXT UNIQUE NOT NULL,
                category TEXT NOT NULL,
                block_count INTEGER NOT NULL,
                cipher_packet_b64 TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        pkt = hdnax_engine.encrypt_multiblock_hdnax(
            "Karachi@2026",
            json.dumps({"vault_type": "records", "records": [{"a": 1}]}).encode("utf-8"),
        )["packet_b64"]
        conn.execute(
            "INSERT INTO vaults (vault_name, category, block_count, cipher_packet_b64, created_at, updated_at) "
            "VALUES ('LegacyVault', 'Finance', 4, ?, '2026-12-01 00:00:00', '2026-12-01 00:00:00')",
            (pkt,),
        )
        conn.commit()

    vault_db.init_db()
    migrated = vault_db.get_vault_by_name("LegacyVault")
    assert migrated is not None
    assert migrated["payload_type"] == "records"
    assert migrated["original_filename"] == ""

    # Save a file vault and verify metadata roundtrip
    vault_db.save_vault("FileVault", "Confidential Document", 6, pkt, payload_type="file", original_filename="audit.pdf")
    fv = vault_db.get_vault_by_name("FileVault")
    assert fv["payload_type"] == "file"
    assert fv["original_filename"] == "audit.pdf"


@pytest.mark.parametrize(
    ("filename", "raw_content"),
    [
        ("salaries.csv", b"id,name,salary\n1,Ali,1200\n"),
        ("secrets.json", b'{"api_key": "live_999"}\n'),
        ("board_memo.pdf", b"%PDF-1.4\n%fake-authentic\n"),
        ("notes.txt", b"Top secret deployment instructions.\n"),
        ("runbook.md", b"# Secret Runbook\n\nStep 1: Rotate keys.\n"),
    ],
)
def test_file_vault_right_and_wrong_password_standalone_hdnax(filename, raw_content):
    envelope = json.dumps({
        "vault_type": "file",
        "filename": filename,
        "content_b64": base64.b64encode(raw_content).decode("ascii"),
    }).encode("utf-8")

    enc = hdnax_engine.encrypt_multiblock_hdnax(
        "RightPass@2026",
        envelope,
        payload_type="file",
        original_filename=filename,
    )

    # 1. Right password recovers exact original file
    dec_ok, is_auth_ok, _ = hdnax_engine.decrypt_multiblock_hdnax("RightPass@2026", enc["packet_b64"])
    assert is_auth_ok is True
    parsed_ok = json.loads(dec_ok.decode("utf-8"))
    assert parsed_ok["vault_type"] == "file"
    assert parsed_ok["filename"] == filename
    assert base64.b64decode(parsed_ok["content_b64"]) == raw_content

    # 2. Wrong password on standalone packet (no DB metadata) returns format-matched decoy file
    dec_bad_1, is_auth_bad, fp1 = hdnax_engine.decrypt_multiblock_hdnax("WrongPass@1", enc["packet_b64"])
    dec_bad_2, _, fp2 = hdnax_engine.decrypt_multiblock_hdnax("WrongPass@1", enc["packet_b64"])
    dec_other, _, fp_other = hdnax_engine.decrypt_multiblock_hdnax("WrongPass@2", enc["packet_b64"])

    assert is_auth_bad is False
    assert fp1 == fp2
    assert dec_bad_1 == dec_bad_2
    assert fp1 != fp_other

    parsed_bad = json.loads(dec_bad_1.decode("utf-8"))
    assert parsed_bad["vault_type"] == "file"
    assert parsed_bad["filename"] == filename
    decoy_bytes = base64.b64decode(parsed_bad["content_b64"])
    assert decoy_bytes != raw_content

    if filename.endswith(".csv"):
        rows = list(csv.reader(io.StringIO(decoy_bytes.decode("utf-8"))))
        assert len(rows) == 11  # header + 10 rows
    elif filename.endswith(".json"):
        obj = json.loads(decoy_bytes.decode("utf-8"))
        assert isinstance(obj, dict) and len(obj) >= 5
    elif filename.endswith(".pdf"):
        _assert_valid_pdf(decoy_bytes)
    else:
        text = decoy_bytes.decode("utf-8")
        assert len(text.splitlines()) >= 5


def _assert_valid_pdf(pdf_bytes: bytes) -> None:
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert pdf_bytes.rstrip().endswith(b"%%EOF")
    startxref_pos = pdf_bytes.rfind(b"startxref\n")
    assert startxref_pos != -1
    xref_offset = int(pdf_bytes[startxref_pos + len(b"startxref\n") :].split()[0])
    assert pdf_bytes[xref_offset : xref_offset + 4] == b"xref"

    xref_lines = pdf_bytes[xref_offset:].decode("ascii").splitlines()
    assert xref_lines[1] == "0 6"
    for obj_num in range(1, 6):
        entry = xref_lines[2 + obj_num]
        offset = int(entry.split()[0])
        assert pdf_bytes[offset : offset + len(f"{obj_num} 0 obj".encode("ascii"))] == f"{obj_num} 0 obj".encode("ascii")


def test_soc_logging_message_for_file_decoy(tmp_path, monkeypatch):
    monkeypatch.setattr(vault_db, "DB_PATH", str(tmp_path / "soc.db"))
    vault_db.init_db()
    vault_db.log_soc_event("FileVault", "SQLite Stored Vault", "badpw", False, "abcd1234", payload_type="file")
    logs = vault_db.get_soc_logs()
    assert len(logs) == 1
    assert logs[0]["resolution_mode"] == "HONEY_TRAP_DECOY_SERVED"
    assert "decoy file" in logs[0]["soc_action"].lower()


def test_cryptanalysis_lab_works_on_file_vault():
    file_env = json.dumps({
        "vault_type": "file",
        "filename": "report.pdf",
        "content_b64": base64.b64encode(b"%PDF-1.4\nhello").decode("ascii"),
    }).encode("utf-8")
    enc = hdnax_engine.encrypt_multiblock_hdnax(
        "Karachi@2026",
        file_env,
        payload_type="file",
        original_filename="report.pdf",
    )
    report = hdnax_engine.run_cryptanalysis_lab("Karachi@2026", file_env, enc["packet_b64"])
    assert report["errors_leaked"] == 0
    assert len(report["sample_decoys"]) == 6
    assert report["tamper_authentic"] is False
    assert report["tamper_vault_type"] == "file"
    assert report["tamper_filename"] == "report.pdf"


def test_app_tab2_file_vault_right_and_wrong_password(tmp_path, monkeypatch):
    test_db = tmp_path / "app_test.db"
    monkeypatch.setattr(vault_db, "DB_PATH", str(test_db))
    vault_db.init_db()

    secret_csv = b"user,token\nalice,tok_secret_123\n"
    file_env = json.dumps({
        "vault_type": "file",
        "filename": "tokens.csv",
        "content_b64": base64.b64encode(secret_csv).decode("ascii"),
    }).encode("utf-8")
    enc = hdnax_engine.encrypt_multiblock_hdnax(
        "Karachi@2026",
        file_env,
        payload_type="file",
        original_filename="tokens.csv",
    )
    vault_db.save_vault(
        "CSV_Test_Vault",
        "Confidential Document",
        enc["block_count"],
        enc["packet_b64"],
        payload_type="file",
        original_filename="tokens.csv",
    )

    at = AppTest.from_file(ROOT / "app.py", default_timeout=15).run()
    assert not at.exception

    # Unlock with right password in Tab 2
    at.selectbox[1].select("CSV_Test_Vault").run()
    at.text_input(key="unlock_pw").set_value("Karachi@2026").run()
    at.button[2].click().run()  # "Unlock Vault"
    assert not at.exception
    assert any("tokens.csv" in info.value for info in at.info)

    # Unlock with wrong password in Tab 2 -> still shows Decrypted File Ready + Download for tokens.csv!
    at.text_input(key="unlock_pw").set_value("WrongPassword!").run()
    at.button[2].click().run()
    assert not at.exception
    assert any("tokens.csv" in info.value for info in at.info)

    logs = vault_db.get_soc_logs()
    assert len(logs) == 2
    assert logs[0]["resolution_mode"] == "HONEY_TRAP_DECOY_SERVED"
    assert "decoy file" in logs[0]["soc_action"].lower()
    assert logs[1]["resolution_mode"] == "AUTHENTIC_VAULT_UNLOCKED"


def test_malformed_packet_rejected_cleanly():
    with pytest.raises(ValueError):
        hdnax_engine.decrypt_multiblock_hdnax("Karachi@2026", "not-valid-b64!!!")
    with pytest.raises(ValueError):
        hdnax_engine.decrypt_multiblock_hdnax("Karachi@2026", base64.b64encode(b"short").decode("ascii"))


def test_whiteboard_mathematical_example_verifier():
    wb = hdnax_engine.verify_whiteboard_example(
        dibits_str="10 10",
        x0=0.4,
        r=3.9,
        iv="C",
    )
    assert wb["x_values"] == [0.936, 0.2336256]
    assert wb["rule_indices"] == ["R1", "R2"]
    assert wb["plaintext_dna"] == "CT"
    assert wb["key_dna"] == "TG"
    assert wb["ciphertext"] == "TG"
    assert wb["recovered_dibits"] == "10 10"
    assert wb["decrypted_secret"] == "PIN: 9482"


def test_app_tab2_paste_ciphertext_string(tmp_path, monkeypatch):
    monkeypatch.setattr(vault_db, "DB_PATH", str(tmp_path / "paste_test.db"))
    vault_db.init_db()

    records = [{"Record ID": "REC-9", "Service / Asset": "Demo", "Username / Identity": "u", "Secret / Token / PIN": "s", "Environment": "Prod", "Last Rotated": "2026-12-30"}]
    pkt = hdnax_engine.encrypt_multiblock_hdnax(
        "Karachi@2026",
        json.dumps({"vault_type": "records", "records": records}).encode("utf-8"),
        payload_type="records",
    )["packet_b64"]

    at = AppTest.from_file(ROOT / "app.py", default_timeout=15).run()
    assert not at.exception

    at.radio[1].set_value("Paste Ciphertext String").run()
    at.text_area(key="pasted_ciphertext_input").set_value(pkt).run()
    at.text_input(key="unlock_pw").set_value("Karachi@2026").run()
    at.button[2].click().run()
    assert not at.exception
    assert at.session_state["last_unlock_result"]["target_label"] == "Manual Ciphertext Input"
    assert at.session_state["last_unlock_result"]["envelope"]["records"] == records
