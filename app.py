"""DeceptiVault Pro v2 — Streamlit Console for Multi-Block H-DNA-X Honey Encryption.

Provides four operational views backed by ``hdnax_engine`` and ``vault_db``:
1. Vault Builder & File Encryptor (multi-record tables and arbitrary files)
2. Stealth Vault Unlock (zero-oracle authentic or format-matched decoy resolution)
3. Silent SOC Threat Monitor (Blue-Team intrusion telemetry)
4. 4-Test Cryptanalysis Attack Lab (Entropy/Chi-Square, Differential, Dictionary, Tamper)
"""

import base64
import json
import streamlit as st

import vault_db
from hdnax_engine import (
    decrypt_multiblock_hdnax,
    encrypt_multiblock_hdnax,
    run_cryptanalysis_lab,
    verify_whiteboard_example,
)
from vault_db import (
    clear_soc_logs,
    delete_vault,
    get_soc_logs,
    get_vault_by_name,
    init_db,
    list_vaults,
    log_soc_event,
    save_vault,
)

st.set_page_config(
    page_title="DeceptiVault Pro v2 | H-DNA-X Security Platform",
    page_icon="🛡️",
    layout="wide",
)


# =====================================================================
# INITIALIZATION & SINGLE-QUERY BOOTSTRAP
# =====================================================================
@st.cache_resource
def _cached_init_db(db_path: str) -> None:
    """Initializes and migrates the SQLite schema once per database path."""
    init_db()


_cached_init_db(vault_db.DB_PATH)

for key in ("last_encrypt_result", "last_unlock_result", "lab_report"):
    if key not in st.session_state:
        st.session_state[key] = None

all_vaults = list_vaults()
if not all_vaults:
    seed_records = [
        {
            "Record ID": "REC-001",
            "Service / Asset": "AWS Production Root",
            "Username / Identity": "root-ops@enterprise.io",
            "Secret / Token / PIN": "AKIA99482710XM",
            "Environment": "Production",
            "Last Rotated": "2026-12-15",
        },
        {
            "Record ID": "REC-002",
            "Service / Asset": "UBL Corporate Treasury",
            "Username / Identity": "treasury.lead@fin.pk",
            "Secret / Token / PIN": "PIN-9482 (Auth: 774)",
            "Environment": "Finance",
            "Last Rotated": "2026-12-20",
        },
        {
            "Record ID": "REC-003",
            "Service / Asset": "Production PostgreSQL",
            "Username / Identity": "pg_master_cluster",
            "Secret / Token / PIN": "pg_live_99a4f81c20e1",
            "Environment": "Core-DB",
            "Last Rotated": "2026-12-22",
        },
    ]
    seed_env = json.dumps({"vault_type": "records", "records": seed_records}).encode(
        "utf-8"
    )
    seed_enc = encrypt_multiblock_hdnax(
        "Karachi@2026", seed_env, payload_type="records"
    )
    save_vault(
        "Enterprise_Prod_Vault",
        "Cloud & DevOps",
        seed_enc["block_count"],
        seed_enc["packet_b64"],
        payload_type="records",
    )
    all_vaults = list_vaults()

vault_names = [v["vault_name"] for v in all_vaults]

st.title("🛡️ DeceptiVault Pro v2 — Multi-Block Hyperchaotic Honey-Encryption Platform")
st.caption(
    "Engine: **Multi-Block H-DNA-X** | Storage: **Persistent SQLite3** | Defense: **Synthetic Decoy Engine & Silent SOC Telemetry**"
)

tab1, tab2, tab3, tab4 = st.tabs(
    [
        "1. Vault Builder & File Encryptor",
        "2. Stealth Vault Unlock (Zero-Oracle)",
        "3. Silent SOC Threat Monitor",
        "4. 4-Test Cryptanalysis Attack Lab",
    ]
)

# =====================================================================
# TAB 1: Multi-Record Vault Builder & Arbitrary File Encryptor
# =====================================================================
with tab1:
    st.subheader("Create & Encrypt Multi-Block SQLite Vaults or Sensitive Files")
    c_left, c_right = st.columns([1.35, 1])

    with c_left:
        vault_name = (
            st.text_input("Vault Identifier Name", value="Corp_Secrets_2026") or ""
        )
        vault_cat = (
            st.selectbox(
                "Security Classification",
                [
                    "Cloud & DevOps",
                    "Financial & Banking",
                    "Enterprise Credentials",
                    "Confidential Document",
                ],
            )
            or "Cloud & DevOps"
        )
        payload_mode = st.radio(
            "Payload Type",
            [
                "Multi-Record Credential Table",
                "Arbitrary File Upload (.txt, .csv, .json, .pdf)",
            ],
            horizontal=True,
        )

        raw_envelope_bytes = b""
        payload_type = "records"
        original_filename = ""
        if payload_mode == "Multi-Record Credential Table":
            st.markdown(
                "**Add / Edit Multiple Credential Records (Arbitrary Length):**"
            )
            default_rows = [
                {
                    "Record ID": "REC-101",
                    "Service / Asset": "Cloudflare Production WAF",
                    "Username / Identity": "secops@domain.com",
                    "Secret / Token / PIN": "cf_tok_88a19c44e01b22",
                    "Environment": "Edge-Sec",
                    "Last Rotated": "2026-12-26",
                },
                {
                    "Record ID": "REC-102",
                    "Service / Asset": "Stripe Live Payment Gateway",
                    "Username / Identity": "billing_gateway",
                    "Secret / Token / PIN": "whsec_7190ab34cd88ef12",
                    "Environment": "Payments",
                    "Last Rotated": "2026-12-25",
                },
            ]
            edited_rows = st.data_editor(
                default_rows, num_rows="dynamic", width="stretch"
            )
            raw_envelope_bytes = json.dumps(
                {"vault_type": "records", "records": edited_rows}
            ).encode("utf-8")
        else:
            payload_type = "file"
            uploaded_doc = st.file_uploader(
                "Upload Any File to Encrypt with Multi-Block H-DNA-X"
            )
            if uploaded_doc is not None:
                file_bytes = uploaded_doc.read()
                original_filename = uploaded_doc.name
                raw_envelope_bytes = json.dumps(
                    {
                        "vault_type": "file",
                        "filename": original_filename,
                        "content_b64": base64.b64encode(file_bytes).decode("ascii"),
                    }
                ).encode("utf-8")
                st.info(f"Loaded `{original_filename}` ({len(file_bytes):,} bytes)")

        master_pw = (
            st.text_input(
                "Master Vault Password", value="Karachi@2026", type="password"
            )
            or ""
        )

        if st.button(
            "Encrypt & Commit to SQLite Vault", type="primary", width="stretch"
        ):
            if not vault_name.strip() or not master_pw or not raw_envelope_bytes:
                st.warning("Provide a vault name, master password, and payload data.")
            else:
                res = encrypt_multiblock_hdnax(
                    master_pw,
                    raw_envelope_bytes,
                    payload_type=payload_type,
                    original_filename=original_filename,
                )
                save_vault(
                    vault_name.strip(),
                    vault_cat,
                    res["block_count"],
                    res["packet_b64"],
                    payload_type=payload_type,
                    original_filename=original_filename,
                )
                st.session_state.last_encrypt_result = {
                    "vault_name": vault_name.strip(),
                    "res": res,
                }
                st.rerun()

        if st.session_state.last_encrypt_result:
            enc_info = st.session_state.last_encrypt_result
            res = enc_info["res"]
            st.success(
                f"Vault `{enc_info['vault_name']}` encrypted into **{res['block_count']} blocks ({res['cipher_len']} bytes)** and saved to SQLite!"
            )
            st.markdown("**128-bit Salt (Hex):**")
            st.code(res["salt_hex"])
            st.markdown("**Leading DNA-CBC Cipher Strand Preview:**")
            st.code(res["dna_preview"])
            st.markdown("**Encrypted Ciphertext (Copy for Manual Decryption):**")
            st.code(res["packet_b64"], language="text")
            st.download_button(
                label="Export Portable .hdnax Encrypted Vault File",
                data=res["packet_b64"].encode("ascii"),
                file_name=f"{enc_info['vault_name']}.hdnax",
                mime="text/plain",
            )

    with c_right:
        st.subheader("Persistent SQLite Vault Registry")
        if all_vaults:
            st.dataframe(all_vaults, width="stretch", hide_index=True)
            del_target = st.selectbox("Select Vault to Remove", vault_names)
            if st.button("Delete Selected Vault", width="stretch") and del_target:
                delete_vault(del_target)
                st.rerun()
        else:
            st.info("No vaults stored in SQLite yet.")

    with st.expander("Whiteboard Mathematical Example Verifier (Requirement #6)"):
        wb_c1, wb_c2, wb_c3, wb_c4, wb_c5 = st.columns([1.2, 1.0, 0.9, 0.8, 0.7])
        wb_secret = wb_c1.text_input("Secret", value="PIN: 9482", key="wb_secret") or ""
        wb_dibits = (
            wb_c2.text_input("Mapped Dibits", value="10 10", key="wb_dibits") or ""
        )
        wb_x0 = float(
            wb_c3.number_input(
                "Seed x0",
                min_value=0.0001,
                max_value=0.9999,
                value=0.4,
                step=0.05,
                format="%.4f",
                key="wb_x0",
            )
            or 0.4
        )
        wb_r = float(
            wb_c4.number_input(
                "Logistic r",
                min_value=0.1,
                max_value=4.0,
                value=3.9,
                step=0.05,
                format="%.2f",
                key="wb_r",
            )
            or 3.9
        )
        wb_iv = str(
            wb_c5.selectbox("IV", ["A", "C", "G", "T"], index=1, key="wb_iv") or "C"
        )

        try:
            wb = verify_whiteboard_example(
                dibits_text=wb_dibits,
                x0=wb_x0,
                secret_label=wb_secret,
                r=wb_r,
                iv=wb_iv,
            )

            m_cols = st.columns(5)
            m_cols[0].metric("x1, x2", ", ".join(str(v) for v in wb["x_values"][:2]))
            m_cols[1].metric("Rules", ", ".join(wb["rule_indices"]))
            m_cols[2].metric(
                "Plaintext / Key DNA", f"{wb['plaintext_dna']} / {wb['key_dna']}"
            )
            m_cols[3].metric("Ciphertext", wb["ciphertext"])
            m_cols[4].metric(
                "Decrypted Plaintext",
                f"{wb['recovered_dibits']} -> {wb['decrypted_secret']}",
            )
            st.dataframe(wb["steps"], width="stretch", hide_index=True)
        except ValueError as exc:
            st.error(str(exc))

# =====================================================================
# TAB 2: Stealth Vault Unlock (Zero-Error Honey-Trap Resolution)
# =====================================================================
with tab2:
    st.subheader("Stealth Vault Unlock Portal (Zero-Oracle Architecture)")
    st.write(
        "Enter the **correct password** to retrieve your real records/files, or enter **any wrong password** "
        "to observe how the front-end seamlessly serves a **format-matched synthetic decoy** with zero error hints "
        "while silently logging an intrusion alert in Tab 3."
    )

    unlock_source = st.radio(
        "Ciphertext Source",
        ["SQLite Stored Vault", "Upload .hdnax Vault File", "Paste Ciphertext String"],
        horizontal=True,
    )
    target_packet, target_label, target_type, target_filename = "", "", "records", ""

    if unlock_source == "SQLite Stored Vault":
        if vault_names:
            selected_name = st.selectbox("Select Encrypted Vault", vault_names)
            v_obj = get_vault_by_name(selected_name) if selected_name else None
            if v_obj and selected_name:
                target_packet = v_obj["cipher_packet_b64"]
                target_label = selected_name
                target_type = v_obj.get("payload_type", "records")
                target_filename = v_obj.get("original_filename", "")
                st.caption(
                    f"Category: `{v_obj['category']}` | Encrypted Size: `{v_obj['block_count']} blocks ({v_obj['block_count'] * 16} bytes)`"
                )
    elif unlock_source == "Upload .hdnax Vault File":
        hdnax_file = st.file_uploader(
            "Upload .hdnax Encrypted File", type=["hdnax", "txt"]
        )
        if hdnax_file is not None:
            try:
                target_packet = hdnax_file.read().decode("ascii").strip()
                target_label = hdnax_file.name
            except UnicodeDecodeError:
                st.error(
                    "Uploaded file is not a valid ASCII Base64 .hdnax vault packet."
                )
    else:
        pasted_pkt = (
            st.text_area(
                "Paste Encrypted Ciphertext (Base64)",
                height=110,
                placeholder="Paste the Base64 ciphertext copied from Tab 1...",
                key="pasted_ciphertext_input",
            )
            or ""
        )
        if pasted_pkt.strip():
            target_packet = pasted_pkt.strip()
            target_label = "Manual Ciphertext Input"

    candidate_pw = (
        st.text_input(
            "Enter Vault Password",
            value="Karachi@2026",
            type="password",
            key="unlock_pw",
        )
        or ""
    )

    if st.button("Unlock Vault", type="primary"):
        if not target_packet or not candidate_pw:
            st.warning("Select a vault and enter a password.")
        else:
            try:
                decoded_bytes, is_authentic, fp = decrypt_multiblock_hdnax(
                    candidate_pw,
                    target_packet,
                    payload_type=target_type,
                    original_filename=target_filename,
                )
                envelope = json.loads(decoded_bytes.decode("utf-8"))
                resolved_type = envelope.get("vault_type", target_type)
                log_soc_event(
                    target_label,
                    unlock_source,
                    candidate_pw,
                    is_authentic,
                    fp,
                    payload_type=resolved_type,
                )
                st.session_state.last_unlock_result = {
                    "target_label": target_label,
                    "resolved_type": resolved_type,
                    "envelope": envelope,
                }
            except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
                st.session_state.last_unlock_result = None
                st.error(f"Unable to process ciphertext packet: {exc}")

    if st.session_state.last_unlock_result:
        unlocked = st.session_state.last_unlock_result
        envelope = unlocked["envelope"]
        st.success(f"Vault `{unlocked['target_label']}` Unlocked — Session Active")
        if unlocked["resolved_type"] == "file":
            restored_bytes = base64.b64decode(envelope["content_b64"].encode("ascii"))
            st.info(
                f"Decrypted File Ready: **{envelope['filename']}** ({len(restored_bytes):,} bytes)"
            )
            st.download_button(
                label=f"Download {envelope['filename']}",
                data=restored_bytes,
                file_name=envelope["filename"],
            )
        else:
            st.dataframe(envelope.get("records", []), width="stretch", hide_index=True)

# =====================================================================
# TAB 3: Silent SOC Threat Monitor (Blue-Team Telemetry)
# =====================================================================
with tab3:
    st.subheader("Silent Security Operations Center (SOC) Intrusion Telemetry")
    st.write(
        "Every unlock attempt is silently audited here. When an attacker triggers a Honey-Trap Decoy in Tab 2, "
        "the front-end reveals nothing—while this SOC console captures the intrusion event."
    )

    logs = get_soc_logs()
    total_events = len(logs)
    decoy_alerts = sum(
        1 for row in logs if row["resolution_mode"] == "HONEY_TRAP_DECOY_SERVED"
    )

    m1, m2, m3 = st.columns(3)
    m1.metric("Total Vault Access Events", total_events)
    m2.metric(
        "Honey-Trap Intrusions Caught",
        decoy_alerts,
        delta="Silent Decoy Served" if decoy_alerts else None,
        delta_color="inverse",
    )
    m3.metric("Verified Authentic Unlocks", total_events - decoy_alerts)

    if logs:
        st.dataframe(logs, width="stretch", hide_index=True)
        if st.button("Clear SOC Audit Logs"):
            clear_soc_logs()
            st.rerun()
    else:
        st.info(
            "No vault unlock telemetry recorded yet. Try unlocking a vault with right and wrong passwords in Tab 2."
        )

# =====================================================================
# TAB 4: 4-Test Cryptanalysis Attack Lab
# =====================================================================
with tab4:
    st.subheader("Empirical Cryptanalysis & Adversarial Attack Bench")
    st.write(
        "Run 4 formal security tests directly against your Multi-Block H-DNA-X cipher engine."
    )

    if not vault_names:
        st.warning("Create at least one vault in Tab 1 first.")
    else:
        lab_vault_name = st.selectbox(
            "Target Vault for Cryptanalysis", vault_names, key="lab_v"
        )
        lab_pw = (
            st.text_input(
                "Reference Password for Differential & Tamper Tests",
                value="Karachi@2026",
                type="password",
                key="lab_pw",
            )
            or ""
        )

        if st.button("Execute Full 4-Test Cryptanalysis Suite", type="primary"):
            v_record = get_vault_by_name(lab_vault_name) if lab_vault_name else None
            if not v_record or not lab_vault_name or not lab_pw:
                st.warning("Select an existing vault and provide a reference password.")
            else:
                with st.spinner("Running 4-Test Cryptanalysis Suite..."):
                    try:
                        probe_bytes = json.dumps(
                            {"vault": lab_vault_name, "probe": "H-DNA-X-BENCHMARK"}
                        ).encode("utf-8")
                        report = run_cryptanalysis_lab(
                            lab_pw, probe_bytes, v_record["cipher_packet_b64"]
                        )
                        st.session_state.lab_report = {
                            "vault_name": lab_vault_name,
                            "report": report,
                        }
                    except Exception as exc:
                        st.session_state.lab_report = None
                        st.error(f"Cryptanalysis suite failed: {exc}")

        if st.session_state.lab_report:
            saved_lab = st.session_state.lab_report
            report = saved_lab["report"]
            k1, k2, k3, k4 = st.columns(4)
            k1.metric("Shannon Entropy", f"{report['entropy']} / 8.00", "Ideal ~7.99")
            k2.metric(
                "Chi-Square (χ²) Uniformity",
                f"{report['chi_square']}",
                "PASS (< 293.25)" if report["chi_passed"] else "HIGH",
            )
            k3.metric(
                "1-Bit Key Avalanche", f"{report['avalanche_pct']}%", "Target ~50.0%"
            )
            k4.metric(
                "NPCR / UACI",
                f"{report['npcr_pct']}% / {report['uaci_pct']}%",
                "Ideal 99.6% / 33.4%",
            )

            st.markdown("---")
            col_a, col_b = st.columns(2)
            with col_a:
                st.markdown(
                    "**Test 1 — Byte Frequency Distribution (0–255 Uniformity):**"
                )
                st.bar_chart(report["byte_hist"])
            with col_b:
                st.markdown(
                    "**Test 4 — Active Ciphertext Bit-Flip Tamper Simulation:**"
                )
                tamper_msg = (
                    f"Released a format-matched synthetic decoy file (`{report.get('tamper_filename', '')}`, Fingerprint `{report['tamper_fp']}`) with **zero parser crash**."
                    if report.get("tamper_vault_type") == "file"
                    else f"Released a `{report['tamper_decoy_rows']}`-row synthetic decoy table (Fingerprint `{report['tamper_fp']}`) with **zero parser crash**."
                )
                st.info(
                    f"Flipped 1 bit inside the first ciphertext block of `{saved_lab['vault_name']}` and decrypted with the **real** password:\n\n"
                    f"- **Authentic Header Survived?** `{report['tamper_authentic']}` (DNA-CBC error propagation invalidated CRC)\n"
                    f"- **System Response:** {tamper_msg}"
                )

            st.markdown("---")
            st.markdown(
                f"**Test 3 — Automated Offline Dictionary Attack ({report['guesses_tested']} Guesses Tested, `{report['errors_leaked']}` Error Oracles Leaked):**"
            )
            st.dataframe(report["sample_decoys"], width="stretch", hide_index=True)
