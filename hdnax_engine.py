import base64
import hashlib
import json
import math
import os
import random
import zlib
from collections import Counter

# 8 Watson-Crick Complementary DNA Rules (00, 01, 10, 11 -> A, C, G, T)
DNA_RULES = [
    {0: "A", 1: "C", 2: "G", 3: "T"},
    {0: "A", 1: "G", 2: "C", 3: "T"},
    {0: "C", 1: "A", 2: "T", 3: "G"},
    {0: "G", 1: "A", 2: "T", 3: "C"},
    {0: "C", 1: "T", 2: "A", 3: "G"},
    {0: "G", 1: "T", 2: "A", 3: "C"},
    {0: "T", 1: "C", 2: "G", 3: "A"},
    {0: "T", 1: "G", 2: "C", 3: "A"},
]

INV_DNA_RULES = [{v: k for k, v in rule.items()} for rule in DNA_RULES]

BASE_TO_INT = {"A": 0, "C": 1, "G": 2, "T": 3}
INT_TO_BASE = ["A", "C", "G", "T"]

DTE_MAGIC = b"HDNX"  # 32-bit authentic DTE header marker
BLOCK_SIZE = 16      # 128-bit blocks
MIN_BLOCKS = 4       # Minimum 64 bytes (4 blocks) for statistical uniformity


# =====================================================================
# STAGE 1: Multi-Block Distribution-Transforming Encoder (DTE)
# =====================================================================
def dte_encode_multiblock(raw_payload: bytes) -> bytes:
    """
    Packs arbitrary-length payload with magic header, length, and CRC32,
    then pads to a 16-byte block boundary (minimum 64 bytes) with CSPRNG bytes.
    """
    length = len(raw_payload)
    checksum = zlib.crc32(raw_payload) & 0xFFFFFFFF
    header = DTE_MAGIC + length.to_bytes(4, "big") + checksum.to_bytes(4, "big")
    core = header + raw_payload

    min_bytes = BLOCK_SIZE * MIN_BLOCKS
    if len(core) <= min_bytes:
        target_len = min_bytes
    else:
        target_len = ((len(core) + BLOCK_SIZE - 1) // BLOCK_SIZE) * BLOCK_SIZE

    pad_len = target_len - len(core)
    return core + os.urandom(pad_len)


def generate_synthetic_decoy_vault(seed_bytes: bytes) -> dict:
    """
    Deterministically synthesizes an 8-to-12 row realistic credential database
    from wrong-key output bytes. Same wrong key -> consistent decoy table;
    different wrong key -> completely new plausible decoy table.
    """
    digest = hashlib.sha256(seed_bytes).digest()
    seed_int = int.from_bytes(digest, "big")
    rng = random.Random(seed_int)

    services = [
        ("AWS Production IAM", "Infra-Cloud", lambda r: f"AKIA{r.randint(10000000, 99999999)}{r.choice(['XK', 'QP', 'ZM'])}"),
        ("UBL Corporate Banking", "Finance", lambda r: f"PK{r.randint(10, 99)}UNIL000{r.randint(10000000, 99999999)}"),
        ("HBL Treasury PIN", "Finance", lambda r: f"PIN-{r.randint(1000, 9999)} (Auth: {r.randint(100, 999)})"),
        ("Production PostgreSQL", "Core-DB", lambda r: f"pg_live_{r.randbytes(6).hex()}"),
        ("Cloudflare Root DNS", "Edge-Sec", lambda r: f"cf_tok_{r.randbytes(8).hex()}"),
        ("GitHub Enterprise PAT", "DevOps", lambda r: f"ghp_{r.randbytes(10).hex()}"),
        ("Stripe Live Webhook", "Payments", lambda r: f"whsec_{r.randbytes(9).hex()}"),
        ("SSH Bastion Gateway", "NetOps", lambda r: f"Root@{r.choice(['Khi', 'Lhr', 'Isb'])}_{r.randint(1000, 9999)}!"),
        ("ERP Admin Console", "Enterprise", lambda r: f"Erp#Sec{r.randint(10000, 99999)}"),
        ("S3 Backup Bucket Key", "Storage", lambda r: f"s3_bk_{r.randbytes(8).hex()}"),
        ("Redis Session Cluster", "Cache", lambda r: f"rds_{r.randbytes(7).hex()}"),
        ("VPN Concentrator PSK", "Network", lambda r: f"IPSec-{r.randint(100000, 999999)}"),
    ]

    usernames = [
        "ops.admin@corp-sec.io",
        "svc_deploy_prod",
        "treasury.auth@fin-ops.pk",
        "db_replicator_01",
        "netsec_lead",
        "cloud_architect",
        "audit_gateway",
        "sys_backup_agent",
    ]

    num_rows = rng.randint(8, 12)
    chosen = rng.sample(services, k=num_rows)
    records = []

    for idx, (svc_name, env_tag, key_fn) in enumerate(chosen, start=1):
        day = rng.randint(1, 28)
        month = rng.randint(1, 12)
        records.append({
            "Record ID": f"REC-{1000 + rng.randint(10, 899)}",
            "Service / Asset": svc_name,
            "Username / Identity": rng.choice(usernames),
            "Secret / Token / PIN": key_fn(rng),
            "Environment": env_tag,
            "Last Rotated": f"2026-{month:02d}-{day:02d}",
        })

    return {
        "vault_type": "records",
        "records": records,
        "decoy_fingerprint": digest[:8].hex(),
    }


def dte_decode_multiblock(recovered_bytes: bytes) -> tuple[bytes, bool, str]:
    """
    Resolves recovered bytes without ever raising a decryption failure.
    Returns (decoded_payload_bytes, is_authentic, fingerprint_hex).
    """
    if len(recovered_bytes) >= 16 and recovered_bytes[:4] == DTE_MAGIC:
        length = int.from_bytes(recovered_bytes[4:8], "big")
        stored_crc = int.from_bytes(recovered_bytes[8:12], "big")
        if 1 <= length <= len(recovered_bytes) - 12:
            candidate = recovered_bytes[12 : 12 + length]
            if (zlib.crc32(candidate) & 0xFFFFFFFF) == stored_crc:
                fp = hashlib.sha256(candidate).hexdigest()[:16]
                return candidate, True, fp

    # Wrong password or tampered ciphertext -> deterministic synthetic decoy vault
    decoy_obj = generate_synthetic_decoy_vault(recovered_bytes[:64])
    decoy_bytes = json.dumps(decoy_obj).encode("utf-8")
    return decoy_bytes, False, decoy_obj["decoy_fingerprint"]


# =====================================================================
# STAGE 2 & 3: SHA-512 Key Derivation + 2D-LSCM Hyperchaotic Map
# =====================================================================
def _derive_chaotic_seeds(password: str, salt: bytes) -> tuple[float, float, float, int]:
    digest = hashlib.sha512(password.encode("utf-8") + salt).digest()
    h1 = int.from_bytes(digest[0:16], "big")
    h2 = int.from_bytes(digest[16:32], "big")
    h3 = int.from_bytes(digest[32:48], "big")
    h4 = int.from_bytes(digest[48:64], "big")

    x0 = ((h1 % ((1 << 53) - 2)) + 1) / (1 << 53)
    y0 = ((h2 % ((1 << 53) - 2)) + 1) / (1 << 53)
    theta = 0.95 + 0.049 * ((h3 % (1 << 32)) / (1 << 32))
    iv0 = h4 % 256
    return x0, y0, theta, iv0


def _lscm_step(x: float, y: float, theta: float) -> tuple[float, float]:
    x_next = math.sin(math.pi * (4.0 * theta * x * (1.0 - x) + (1.0 - theta) * math.sin(math.pi * y))) % 1.0
    if x_next == 0.0:
        x_next = 1e-12
    y_next = math.sin(math.pi * (4.0 * theta * y * (1.0 - y) + (1.0 - theta) * math.sin(math.pi * x_next))) % 1.0
    if y_next == 0.0:
        y_next = 1e-12
    return x_next, y_next


# =====================================================================
# STAGE 4 & 5: Dynamic DNA Coding (8 Rules) + Multi-Block DNA-CBC
# =====================================================================
def _encode_dna(byte_val: int, rule_idx: int) -> list[str]:
    rule = DNA_RULES[rule_idx]
    dibits = [
        (byte_val >> 6) & 0b11,
        (byte_val >> 4) & 0b11,
        (byte_val >> 2) & 0b11,
        byte_val & 0b11,
    ]
    return [rule[d] for d in dibits]


def _decode_dna(codons: list[str], rule_idx: int) -> int:
    inv_rule = INV_DNA_RULES[rule_idx]
    dibits = [inv_rule[b] for b in codons]
    return (dibits[0] << 6) | (dibits[1] << 4) | (dibits[2] << 2) | dibits[3]


def _dna_xor(codon_a: list[str], codon_b: list[str]) -> list[str]:
    return [INT_TO_BASE[BASE_TO_INT[a] ^ BASE_TO_INT[b]] for a, b in zip(codon_a, codon_b)]


def encrypt_multiblock_hdnax(password: str, raw_payload: bytes, custom_salt: bytes | None = None) -> dict:
    """Encrypts arbitrary-length bytes across N 128-bit blocks using H-DNA-X."""
    dte_stream = dte_encode_multiblock(raw_payload)
    num_blocks = len(dte_stream) // BLOCK_SIZE
    salt = custom_salt if custom_salt is not None else os.urandom(16)

    x, y, theta, iv0 = _derive_chaotic_seeds(password, salt)

    # 500-round transient burn-in
    for _ in range(500):
        x, y = _lscm_step(x, y, theta)

    r_k0 = int((x + y) * (1 << 32)) % 8
    d_prev = _encode_dna(iv0, r_k0)

    cipher_bytes = bytearray()
    dna_preview = []

    for idx, m_byte in enumerate(dte_stream):
        # Block-counter phase perturbation every 16 bytes to prevent finite-precision cycles
        if idx > 0 and idx % BLOCK_SIZE == 0:
            block_num = idx // BLOCK_SIZE
            x = (x + ((block_num % 251) * 1e-9)) % 1.0
            if x == 0.0:
                x = 1e-12
            x, y = _lscm_step(x, y, theta)

        k_byte = int(x * (1 << 32)) % 256
        r_p = int(y * (1 << 32)) % 8
        r_k = int((x + y) * (1 << 32)) % 8
        r_c = (r_p + r_k) % 8

        d_p = _encode_dna(m_byte, r_p)
        d_k = _encode_dna(k_byte, r_k)
        d_c = _dna_xor(_dna_xor(d_p, d_k), d_prev)

        if idx < 24:
            dna_preview.extend(d_c)

        cipher_bytes.append(_decode_dna(d_c, r_c))
        d_prev = d_c
        x, y = _lscm_step(x, y, theta)

    packet = salt + bytes(cipher_bytes)
    return {
        "packet_b64": base64.b64encode(packet).decode("ascii"),
        "salt_hex": salt.hex(),
        "block_count": num_blocks,
        "cipher_len": len(cipher_bytes),
        "dna_preview": "".join(dna_preview) + "...",
        "raw_cipher": bytes(cipher_bytes),
        "raw_salt": salt,
    }


def decrypt_multiblock_hdnax(candidate_password: str, packet_b64: str) -> tuple[bytes, bool, str]:
    """
    Decrypts an arbitrary-length H-DNA-X packet.
    Returns (payload_bytes, is_authentic, fingerprint_hex).
    """
    packet = base64.b64decode(packet_b64.encode("ascii"))
    salt = packet[:16]
    cipher_bytes = packet[16:]

    x, y, theta, iv0 = _derive_chaotic_seeds(candidate_password, salt)

    for _ in range(500):
        x, y = _lscm_step(x, y, theta)

    r_k0 = int((x + y) * (1 << 32)) % 8
    d_prev = _encode_dna(iv0, r_k0)

    recovered = bytearray()

    for idx, c_byte in enumerate(cipher_bytes):
        if idx > 0 and idx % BLOCK_SIZE == 0:
            block_num = idx // BLOCK_SIZE
            x = (x + ((block_num % 251) * 1e-9)) % 1.0
            if x == 0.0:
                x = 1e-12
            x, y = _lscm_step(x, y, theta)

        k_byte = int(x * (1 << 32)) % 256
        r_p = int(y * (1 << 32)) % 8
        r_k = int((x + y) * (1 << 32)) % 8
        r_c = (r_p + r_k) % 8

        d_c = _encode_dna(c_byte, r_c)
        d_k = _encode_dna(k_byte, r_k)
        d_p = _dna_xor(_dna_xor(d_c, d_k), d_prev)

        recovered.append(_decode_dna(d_p, r_p))
        d_prev = d_c
        x, y = _lscm_step(x, y, theta)

    return dte_decode_multiblock(bytes(recovered))


# =====================================================================
# 4-TEST CRYPTANALYSIS ATTACK LAB
# =====================================================================
def run_cryptanalysis_lab(password: str, payload_bytes: bytes, packet_b64: str) -> dict:
    # -----------------------------------------------------------------
    # TEST 1: Statistical Randomness (Shannon Entropy + Chi-Square Test)
    # -----------------------------------------------------------------
    sample_size = 4096  # 256 blocks
    large_probe = (payload_bytes * ((sample_size // max(1, len(payload_bytes))) + 2))[:sample_size]
    c_sample = encrypt_multiblock_hdnax(password, large_probe)["raw_cipher"]
    n_bytes = len(c_sample)

    counts = Counter(c_sample)
    entropy = -sum((c / n_bytes) * math.log2(c / n_bytes) for c in counts.values())

    expected = n_bytes / 256.0
    chi_square = sum(((counts.get(i, 0) - expected) ** 2) / expected for i in range(256))
    # Critical value for df=255 at alpha=0.05 is 293.25
    chi_passed = chi_square < 293.25

    # -----------------------------------------------------------------
    # TEST 2: Differential Attack (1-Bit Key Avalanche, NPCR & UACI)
    # -----------------------------------------------------------------
    fixed_salt = os.urandom(16)
    c1 = encrypt_multiblock_hdnax(password, large_probe[:1024], custom_salt=fixed_salt)["raw_cipher"]
    alt_char = chr(ord(password[0]) ^ 1) if password else "X"
    alt_password = alt_char + password[1:]
    c2 = encrypt_multiblock_hdnax(alt_password, large_probe[:1024], custom_salt=fixed_salt)["raw_cipher"]

    length = min(len(c1), len(c2))
    diff_bits = sum(bin(a ^ b).count("1") for a, b in zip(c1[:length], c2[:length]))
    avalanche_pct = (diff_bits / (length * 8)) * 100.0

    diff_bytes = sum(1 for a, b in zip(c1[:length], c2[:length]) if a != b)
    npcr_pct = (diff_bytes / length) * 100.0
    uaci_pct = (sum(abs(a - b) for a, b in zip(c1[:length], c2[:length])) / (length * 255.0)) * 100.0

    # -----------------------------------------------------------------
    # TEST 3: Automated 100-Guess Offline Dictionary / Brute-Force Attack
    # -----------------------------------------------------------------
    base_wordlist = [
        "123456", "password", "admin123", "qwerty", "pakistan123", "karachi2026",
        "letmein", "welcome1", "masterkey", "root@123", "dragon", "iloveyou",
        "secret123", "pass@1234", "admin@2026", "sunshine", "football", "monkey",
        "shadow", "superman", "trustno1", "access14", "hunter2", "charlie",
        "donald", "password1", "qwerty123", "zxcvbnm", "123456789", "111111",
    ]
    guesses = list(base_wordlist)
    while len(guesses) < 100:
        idx = len(guesses)
        guesses.append(f"{password[:-1]}{idx}" if len(password) > 1 else f"guess_{idx}")

    errors_leaked = 0
    sample_decoys = []
    for i, g in enumerate(guesses):
        if g == password:
            continue
        try:
            dec_bytes, is_real, fp = decrypt_multiblock_hdnax(g, packet_b64)
            parsed = json.loads(dec_bytes.decode("utf-8"))
            rows = parsed.get("records", [])
            if len(sample_decoys) < 6 and rows:
                first_row = rows[0]
                sample_decoys.append({
                    "Attacker Guess": g,
                    "Rows Returned": f"{len(rows)} Valid Rows",
                    "Row #1 Extracted Asset": first_row.get("Service / Asset", ""),
                    "Row #1 Extracted Secret": first_row.get("Secret / Token / PIN", ""),
                    "Oracle Status": "Zero Error (Fooled)",
                })
        except Exception:
            errors_leaked += 1

    # -----------------------------------------------------------------
    # TEST 4: Active Ciphertext Tamper & Bit-Flip Corruption Test
    # -----------------------------------------------------------------
    raw_pkt = bytearray(base64.b64decode(packet_b64.encode("ascii")))
    # Flip 1 bit in the middle of the ciphertext payload
    target_idx = 16 + (len(raw_pkt) - 16) // 2
    raw_pkt[target_idx] ^= 0x01
    tampered_b64 = base64.b64encode(bytes(raw_pkt)).decode("ascii")

    tamper_bytes, tamper_auth, tamper_fp = decrypt_multiblock_hdnax(password, tampered_b64)
    tamper_parsed = json.loads(tamper_bytes.decode("utf-8"))

    return {
        "entropy": round(entropy, 4),
        "chi_square": round(chi_square, 2),
        "chi_passed": chi_passed,
        "byte_hist": [counts.get(i, 0) for i in range(256)],
        "avalanche_pct": round(avalanche_pct, 2),
        "npcr_pct": round(npcr_pct, 2),
        "uaci_pct": round(uaci_pct, 2),
        "guesses_tested": len(guesses),
        "errors_leaked": errors_leaked,
        "sample_decoys": sample_decoys,
        "tamper_authentic": tamper_auth,
        "tamper_decoy_rows": len(tamper_parsed.get("records", [])),
        "tamper_fp": tamper_fp,
    }
