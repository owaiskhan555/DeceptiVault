import sys
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hdnax import compute_security_metrics, decrypt_hdnax, encrypt_hdnax


def test_encrypt_decrypt_roundtrip_short_and_long():
    for secret in ["UBL-Pin-9482", "A", "1234567890123", "12345678901234", "X" * 29]:
        res = encrypt_hdnax("Karachi@2026", secret)
        assert decrypt_hdnax("Karachi@2026", res["packet_b64"]) == secret


def test_utf8_multibyte_truncation_preserves_valid_secret():
    # 10 emoji = 40 UTF-8 bytes; must truncate cleanly on codepoint boundary (7 emoji = 28 bytes)
    secret = "🔐" * 10
    res = encrypt_hdnax("Karachi@2026", secret)
    recovered = decrypt_hdnax("Karachi@2026", res["packet_b64"])
    assert recovered == "🔐" * 7


def test_wrong_password_returns_deterministic_decoy():
    res = encrypt_hdnax("Karachi@2026", "UBL-Pin-9482")
    decoy_1 = decrypt_hdnax("Karachi@2025", res["packet_b64"])
    decoy_2 = decrypt_hdnax("Karachi@2025", res["packet_b64"])
    assert decoy_1 == decoy_2
    assert decoy_1 != "UBL-Pin-9482"


def test_validation_rejects_invalid_inputs():
    with pytest.raises(ValueError):
        encrypt_hdnax("", "secret")
    with pytest.raises(ValueError):
        encrypt_hdnax("pass", "")
    with pytest.raises(ValueError):
        encrypt_hdnax("pass", "line1\nline2")
    with pytest.raises(ValueError):
        encrypt_hdnax("pass", "secret", custom_salt=b"short")
    with pytest.raises(ValueError):
        decrypt_hdnax("", "AAAA")
    with pytest.raises(ValueError):
        decrypt_hdnax("pass", "not-valid-base64!!!")
    with pytest.raises(ValueError):
        decrypt_hdnax("pass", "QUJDRA==")  # Only 4 bytes (< 32)
    with pytest.raises(ValueError):
        decrypt_hdnax("pass", "ümlaut")  # Non-ASCII


def test_security_metrics_structure():
    metrics = compute_security_metrics("Karachi@2026", "UBL-Pin-9482")
    assert 7.0 <= metrics["entropy"] <= 8.0
    assert 0.0 <= metrics["avalanche_pct"] <= 100.0
    assert 0.0 <= metrics["ind_cpa_pct"] <= 100.0
    assert len(metrics["byte_distribution"]) == 256
    assert sum(metrics["byte_distribution"]) == 1024


def test_app_encrypt_decrypt_and_bad_packet():
    app_path = ROOT / "app.py"
    at = AppTest.from_file(app_path, default_timeout=10).run()
    assert not at.exception

    # Encrypt default secret
    at.button(key="encrypt_btn").click().run()
    assert not at.exception
    assert at.session_state["vault_packet"] is not None
    assert at.success

    # Decrypt with valid password
    at.button(key="decrypt_btn").click().run()
    assert not at.exception
    assert at.session_state["last_decrypted"] == "UBL-Pin-9482"

    # Decrypt with wrong password yields believable decoy without error
    at.text_input(key="try_pass").set_value("WrongPass123").run()
    at.button(key="decrypt_btn").click().run()
    assert not at.exception
    assert not at.error
    assert at.session_state["last_decrypted"] != "UBL-Pin-9482"

    # Decrypt with malformed Base64 shows clean error alert instead of uncaught exception
    at.text_area(key="packet_input").set_value("bad-packet!!!").run()
    at.button(key="decrypt_btn").click().run()
    assert not at.exception
    assert at.error
