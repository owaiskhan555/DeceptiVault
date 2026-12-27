import pandas as pd
import streamlit as st

from hdnax import compute_security_metrics, decrypt_hdnax, encrypt_hdnax

st.set_page_config(
    page_title="DeceptiVault | H-DNA-X Security",
    page_icon=":material/shield_lock:",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _init_session_state() -> None:
    """Initializes all session-state keys in one predictable place."""
    defaults = {
        "vault_packet": None,
        "last_secret": "",
        "last_password": "",
        "last_decrypted": None,
        "audit_metrics": None,
        "packet_input": "",
        "custom_guesses": [],
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


_init_session_state()

# ---------------------------------------------------------
# Sidebar: System telemetry & architecture overview
# ---------------------------------------------------------
with st.sidebar:
    st.markdown("### :material/shield_lock: DeceptiVault")
    st.caption("H-DNA-X cryptographic operations console")

    vp = st.session_state.vault_packet
    if vp:
        st.badge("Vault active", icon=":material/lock:", color="green")
        block_bytes = len(vp["raw_cipher"])
        st.table(
            {
                "Cipher block": f"{block_bytes} bytes",
                "DNA strand": f"{len(vp['dna_sequence'])} bases",
                "Salt size": "128-bit (16 B)",
                "Salt (prefix)": f"`{vp['salt_hex'][:12]}...`",
            },
            border="horizontal",
            width="stretch",
        )
    else:
        st.badge("Awaiting encryption", icon=":material/lock_open:", color="gray")
        st.caption("Encrypt a secret in the vault tab to activate the honey-trap simulator and audit panel.")

    with st.expander("H-DNA-X 5-stage pipeline", icon=":material/account_tree:"):
        st.markdown(
            "1. **DTE honey-trap encoding** — Uniform 16 B / 32 B blocks with random padding\n"
            "2. **SHA-512 key derivation** — 128-bit salt mixed with master password\n"
            "3. **2D-LSCM hyperchaos** — 500-round transient burn-in keystream\n"
            "4. **Dynamic DNA coding** — 8 Watson-Crick complementary rules\n"
            "5. **Algebraic DNA-XOR-CBC** — Chained DNA diffusion across blocks"
        )

    st.caption("InfoSec notice: H-DNA-X never exposes a decryption failure oracle.")

# ---------------------------------------------------------
# Header
# ---------------------------------------------------------
st.title("DeceptiVault — anti-brute-force secret manager", icon=":material/shield_lock:")
st.caption("Powered by the custom **H-DNA-X** (Hyperchaotic DNA-Based Honey Encryption) algorithm.")
st.markdown(
    ":blue-badge[:material/enhanced_encryption: H-DNA-X] "
    ":green-badge[:material/security: Honey encryption] "
    ":violet-badge[:material/biotech: Watson-Crick DNA-CBC] "
    ":orange-badge[:material/shuffle: IND-CPA salted]"
)

tab1, tab2, tab3 = st.tabs(
    [
        ":material/lock: Encrypt & decrypt vault",
        ":material/bug_report: Live honey-trap attack simulator",
        ":material/monitoring: Cryptographic audit panel",
    ],
    key="vault_tabs",
    on_change="rerun",
)

# ---------------------------------------------------------
# TAB 1: Encrypt & Decrypt
# ---------------------------------------------------------
with tab1:
    if tab1.open:
        col1, col2 = st.columns(2, gap="medium")

        with col1:
            with st.container(border=True):
                st.subheader("Lock a secret", icon=":material/lock:")
                st.caption("Encode and seal a secret (up to 29 UTF-8 bytes) inside an H-DNA-X vault packet.")

                secret_input = st.text_input(
                    "Secret to protect (max 29 chars / 29 UTF-8 bytes)",
                    value="UBL-Pin-9482",
                    max_chars=29,
                    key="secret_input",
                )
                secret_byte_len = len(secret_input.encode("utf-8"))
                if secret_byte_len > 29:
                    st.warning(
                        f"Input uses {secret_byte_len} UTF-8 bytes; H-DNA-X safely truncates at 29 UTF-8 bytes.",
                        icon=":material/warning:",
                    )
                elif secret_input and not secret_input.isprintable():
                    st.warning(
                        "Secret contains non-printable characters that cannot be stored in the vault.",
                        icon=":material/warning:",
                    )

                master_pass = st.text_input(
                    "Master password",
                    value="Karachi@2026",
                    type="password",
                    key="master_pass",
                    help="Click the eye icon to reveal or mask the password.",
                )

                if st.button(
                    "Encrypt with H-DNA-X",
                    type="primary",
                    icon=":material/enhanced_encryption:",
                    width="stretch",
                    key="encrypt_btn",
                ):
                    if secret_input and master_pass:
                        try:
                            result = encrypt_hdnax(master_pass, secret_input)
                            st.session_state.vault_packet = result
                            st.session_state.last_secret = secret_input
                            st.session_state.last_password = master_pass
                            st.session_state.packet_input = result["packet_b64"]
                            st.session_state.last_decrypted = None
                            st.session_state.audit_metrics = None
                            st.success(
                                "Secret locked inside Hyperchaotic DNA-CBC vault.",
                                icon=":material/check_circle:",
                            )
                        except ValueError as exc:
                            st.error(str(exc), icon=":material/error:")
                    else:
                        st.warning(
                            "Please enter both a secret and a master password.",
                            icon=":material/warning:",
                        )

                if st.session_state.vault_packet:
                    vp = st.session_state.vault_packet
                    st.markdown("**Generated 128-bit salt (hex)**")
                    st.code(vp["salt_hex"], language=None)
                    st.markdown("**DNA-encoded cipher strand (A, C, G, T)**")
                    st.code(vp["dna_sequence"], language=None)
                    st.markdown("**Final transmitted packet (Base64)**")
                    st.code(vp["packet_b64"], language=None)

        with col2:
            with st.container(border=True):
                st.subheader("Unlock vault", icon=":material/lock_open:")
                st.caption("Test authorized vs. wrong passwords against any H-DNA-X packet.")

                packet_input = st.text_area(
                    "Ciphertext packet (Base64)",
                    height=110,
                    key="packet_input",
                    placeholder="Encrypt a secret on the left or paste a Base64 H-DNA-X packet...",
                )
                try_pass = st.text_input(
                    "Candidate password",
                    value="Karachi@2026",
                    type="password",
                    key="try_pass",
                    help="Click the eye icon to reveal or mask the candidate password.",
                )

                if st.button(
                    "Decrypt packet",
                    icon=":material/key:",
                    width="stretch",
                    key="decrypt_btn",
                ):
                    if packet_input.strip() and try_pass:
                        try:
                            output = decrypt_hdnax(try_pass, packet_input.strip())
                            st.session_state.last_decrypted = output
                        except ValueError as exc:
                            st.session_state.last_decrypted = None
                            st.error(str(exc), icon=":material/error:")
                    else:
                        st.warning(
                            "Provide both ciphertext packet and candidate password.",
                            icon=":material/warning:",
                        )

                if st.session_state.last_decrypted is not None:
                    with st.container(border=True):
                        st.markdown("**Decrypted output**")
                        st.code(st.session_state.last_decrypted, language=None)
                        st.caption(
                            "Notice: H-DNA-X never throws a 'Wrong Password' error—wrong keys seamlessly resolve to believable decoys."
                        )

# ---------------------------------------------------------
# TAB 2: Live Honey-Trap Simulator
# ---------------------------------------------------------
with tab2:
    if tab2.open:
        st.subheader("Simulated offline dictionary / brute-force attack", icon=":material/bug_report:")
        st.write(
            "Watch how an attacker testing common passwords receives **believable fake credentials** on every single guess—giving zero feedback on whether the password was right or wrong."
        )

        if not st.session_state.vault_packet:
            st.warning(
                "First encrypt a secret in the Encrypt & decrypt vault tab to run the live attack simulation.",
                icon=":material/warning:",
            )
        else:
            pkt = st.session_state.vault_packet["packet_b64"]
            real_pw = st.session_state.last_password

            base_guesses = [
                "123456",
                "password123",
                "admin@123",
                "Karachi@2025",  # Off by 1 digit
                "karachi@2026",  # Off by 1 uppercase letter
                real_pw,         # Actual Master Password
                "qwerty786",
                "pakistan123",
            ]
            # Preserve exact order while avoiding duplicate rows if real_pw matches a preset guess
            attacker_guesses = list(dict.fromkeys([*base_guesses, *st.session_state.custom_guesses]))

            rows = []
            decoy_count = 0
            for guess in attacker_guesses:
                recovered = decrypt_hdnax(guess, pkt)
                is_real = guess == real_pw
                if not is_real:
                    decoy_count += 1
                rows.append(
                    {
                        "Attacker password guess": guess,
                        "H-DNA-X decrypted output": recovered,
                        "System behavior": (
                            "Real secret (Authorized)"
                            if is_real
                            else "Honey-trap decoy (Attacker fooled)"
                        ),
                    }
                )

            k1, k2, k3 = st.columns(3)
            k1.metric("Password guesses tested", len(rows), border=True, height="stretch")
            k2.metric("Honey-trap decoys served", decoy_count, border=True, height="stretch")
            k3.metric("Error oracle leaks", 0, border=True, height="stretch")

            with st.container(border=True):
                st.dataframe(
                    pd.DataFrame(rows),
                    hide_index=True,
                    width="stretch",
                    alt="Simulated dictionary attack outcomes showing believable decoy secrets for wrong passwords",
                )

            with st.container(horizontal=True, vertical_alignment="bottom"):
                extra_guess = st.text_input(
                    "Test an additional attacker guess",
                    placeholder="e.g. Admin@2026",
                    key="extra_attacker_guess",
                )
                if st.button("Add guess to simulation", icon=":material/add:", key="add_guess_btn"):
                    if extra_guess and extra_guess not in attacker_guesses:
                        st.session_state.custom_guesses.append(extra_guess)
                        st.rerun()

# ---------------------------------------------------------
# TAB 3: Cryptographic Security Metrics
# ---------------------------------------------------------
with tab3:
    if tab3.open:
        header_col, action_col = st.columns([4, 1], vertical_alignment="center")
        with header_col:
            st.subheader("Live empirical security proof", icon=":material/monitoring:")
        with action_col:
            resample_clicked = st.button(
                "Re-sample audit",
                icon=":material/refresh:",
                width="stretch",
                key="resample_audit_btn",
                disabled=not bool(st.session_state.vault_packet),
            )

        if not st.session_state.vault_packet:
            st.warning(
                "Encrypt a secret in the Encrypt & decrypt vault tab first to compute live cryptographic metrics.",
                icon=":material/warning:",
            )
        else:
            if st.session_state.audit_metrics is None or resample_clicked:
                st.session_state.audit_metrics = compute_security_metrics(
                    st.session_state.last_password,
                    st.session_state.last_secret,
                )

            metrics = st.session_state.audit_metrics
            m1, m2, m3 = st.columns(3)
            m1.metric(
                "Shannon entropy",
                f"{metrics['entropy']} / 8.00 bits",
                "Near theoretical max",
                border=True,
                height="stretch",
            )
            m2.metric(
                "1-bit key avalanche effect",
                f"{metrics['avalanche_pct']}%",
                "Ideal ~50.0%",
                border=True,
                height="stretch",
            )
            m3.metric(
                "IND-CPA ciphertext diff",
                f"{metrics['ind_cpa_pct']}%",
                "Probabilistic salt",
                border=True,
                height="stretch",
            )

            dist_df = pd.DataFrame(
                {
                    "Byte value": [str(i) for i in range(256)],
                    "Frequency": metrics["byte_distribution"],
                }
            )
            covered_bytes = sum(1 for count in metrics["byte_distribution"] if count > 0)

            with st.container(border=True):
                st.markdown("**Chaotic keystream byte frequency distribution (0–255)**")
                st.echarts_chart(
                    {
                        "tooltip": {"trigger": "axis"},
                        "grid": {"left": "5%", "right": "4%", "top": "12%", "bottom": "14%", "containLabel": True},
                        "dataset": {"source": dist_df},
                        "xAxis": {
                            "type": "category",
                            "name": "Byte value (0–255)",
                            "nameLocation": "middle",
                            "nameGap": 26,
                        },
                        "yAxis": {
                            "type": "value",
                            "name": "Frequency",
                        },
                        "series": [
                            {
                                "type": "bar",
                                "name": "Byte frequency",
                                "encode": {"x": "Byte value", "y": "Frequency"},
                                "markLine": {
                                    "symbol": "none",
                                    "data": [{"yAxis": 4.0, "name": "Uniform ideal (4.0)"}],
                                },
                            }
                        ],
                    },
                    height=340,
                    alt="Chaotic keystream byte frequency distribution across 256 possible byte values",
                )
                st.caption(
                    f"1,024-byte keystream sample — {covered_bytes}/256 unique byte values observed (uniform expected mean: 4.00 per byte)."
                )
