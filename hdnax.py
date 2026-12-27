import base64
import hashlib
import math
import os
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

DTE_MAGIC = b"\xd7\xe0"  # 16-bit marker for authentic message space


# ---------------------------------------------------------
# STAGE 1: Distribution-Transforming Encoder (Honey Trap)
# ---------------------------------------------------------
def dte_encode(secret: str) -> bytes:
    """Encodes secret (up to 29 UTF-8 bytes) into uniform 16-byte or 32-byte DTE blocks."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("Secret must be a non-empty string.")
    if not secret.isprintable():
        raise ValueError("Secret must contain only printable characters.")

    # Truncate on UTF-8 character boundaries so multi-byte characters never split mid-codepoint.
    encoded_chars = bytearray()
    for ch in secret:
        ch_bytes = ch.encode("utf-8")
        if len(encoded_chars) + len(ch_bytes) > 29:
            break
        encoded_chars.extend(ch_bytes)

    raw = bytes(encoded_chars)
    length = len(raw)
    if length == 0:
        raise ValueError("Secret must be at least 1 byte after UTF-8 encoding.")

    block_size = 16 if length <= 13 else 32
    pad_len = block_size - (3 + length)
    random_padding = os.urandom(pad_len)  # Adds IND-CPA semantic randomness
    return DTE_MAGIC + bytes([length]) + raw + random_padding


def _generate_believable_decoy(seed_int: int) -> str:
    """Deterministically maps any wrong-key integer into a plausible fake secret."""
    templates = [
        lambda n: f"UBL-ATM-PIN: {1000 + (n % 9000)}",
        lambda n: f"HBL-Mobile-PIN: {1000 + ((n >> 8) % 9000)}",
        lambda n: f"EasyPaisa-MPIN: {10000 + ((n >> 16) % 90000)}",
        lambda n: f"AWS-Key: AKIA{10000000 + ((n >> 24) % 90000000)}",
        lambda n: f"Portal-Pass: Admin@{1000 + ((n >> 32) % 9000)}",
        lambda n: f"WiFi-WPA2: FiberNet_{1000 + ((n >> 40) % 9000)}",
        lambda n: f"GitHub-PAT: ghp_{format((n >> 48) & 0xFFFFFFFFFF, '010x')}",
        lambda n: f"MCB-IBAN-Code: PK{10 + (n % 89)}MUCB{10000000 + ((n >> 12) % 90000000)}",
    ]
    picker = templates[seed_int % len(templates)]
    return picker(seed_int)


def dte_decode(recovered_bytes: bytes) -> tuple[str, bool]:
    """
    Decodes recovered bytes without ever throwing a decryption error.
    Returns (text, is_real_header_match).
    """
    if len(recovered_bytes) >= 16 and recovered_bytes[:2] == DTE_MAGIC:
        length = recovered_bytes[2]
        if 1 <= length <= min(29, len(recovered_bytes) - 3):
            try:
                text = recovered_bytes[3 : 3 + length].decode("utf-8")
                if text.isprintable():
                    return text, True
            except UnicodeDecodeError:
                pass

    # Wrong password path: map integer seed to a realistic fake secret
    seed_int = int.from_bytes(recovered_bytes[:16], "big")
    return _generate_believable_decoy(seed_int), False


# ---------------------------------------------------------
# STAGE 2 & 3: SHA-512 Key Derivation + 2D-LSCM Hyperchaos
# ---------------------------------------------------------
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


# ---------------------------------------------------------
# STAGE 4 & 5: Dynamic DNA Coding & Algebraic DNA-XOR-CBC
# ---------------------------------------------------------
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


def encrypt_hdnax(password: str, secret: str, custom_salt: bytes | None = None) -> dict:
    """Encrypts a secret using the 5-stage H-DNA-X algorithm."""
    if not isinstance(password, str) or not password:
        raise ValueError("Master password must not be empty.")
    if custom_salt is not None and len(custom_salt) != 16:
        raise ValueError("custom_salt must be exactly 16 bytes.")

    dte_bytes = dte_encode(secret)
    salt = custom_salt if custom_salt is not None else os.urandom(16)

    x, y, theta, iv0 = _derive_chaotic_seeds(password, salt)

    # 500-round transient burn-in
    for _ in range(500):
        x, y = _lscm_step(x, y, theta)

    r_k0 = int((x + y) * (1 << 32)) % 8
    d_prev = _encode_dna(iv0, r_k0)

    cipher_bytes = bytearray()
    dna_stream = []

    for m_byte in dte_bytes:
        k_byte = int(x * (1 << 32)) % 256
        r_p = int(y * (1 << 32)) % 8
        r_k = int((x + y) * (1 << 32)) % 8
        r_c = (r_p + r_k) % 8

        d_p = _encode_dna(m_byte, r_p)
        d_k = _encode_dna(k_byte, r_k)
        d_c = _dna_xor(_dna_xor(d_p, d_k), d_prev)

        dna_stream.extend(d_c)
        cipher_bytes.append(_decode_dna(d_c, r_c))
        d_prev = d_c

        x, y = _lscm_step(x, y, theta)

    packet = salt + bytes(cipher_bytes)
    return {
        "packet_b64": base64.b64encode(packet).decode("ascii"),
        "salt_hex": salt.hex(),
        "cipher_hex": cipher_bytes.hex(),
        "dna_sequence": "".join(dna_stream),
        "raw_cipher": bytes(cipher_bytes),
        "raw_salt": salt,
    }


def decrypt_hdnax(candidate_password: str, packet_b64: str) -> str:
    """Decrypts an H-DNA-X packet; wrong passwords yield believable honey-trap decoys."""
    if not isinstance(candidate_password, str) or not candidate_password:
        raise ValueError("Candidate password must not be empty.")
    if not isinstance(packet_b64, str) or not packet_b64.strip():
        raise ValueError("Ciphertext packet must not be empty.")

    cleaned_b64 = "".join(packet_b64.split())
    try:
        raw_ascii = cleaned_b64.encode("ascii")
        packet = base64.b64decode(raw_ascii, validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise ValueError("Invalid ciphertext packet: malformed Base64 encoding.") from exc

    if len(packet) < 32:
        raise ValueError("Invalid ciphertext packet: expected at least 32 decoded bytes.")

    salt = packet[:16]
    cipher_bytes = packet[16:]

    x, y, theta, iv0 = _derive_chaotic_seeds(candidate_password, salt)

    for _ in range(500):
        x, y = _lscm_step(x, y, theta)

    r_k0 = int((x + y) * (1 << 32)) % 8
    d_prev = _encode_dna(iv0, r_k0)

    recovered = bytearray()

    for c_byte in cipher_bytes:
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

    decrypted_text, _ = dte_decode(bytes(recovered))
    return decrypted_text


# ---------------------------------------------------------
# Cryptographic Audit Metrics (Avalanche, Entropy, IND-CPA)
# ---------------------------------------------------------
def compute_security_metrics(password: str, secret: str) -> dict:
    """Computes Shannon entropy, 1-bit key avalanche, IND-CPA diff, and byte distribution."""
    if not isinstance(password, str) or not password:
        raise ValueError("Master password must not be empty.")

    # 1. Sample 1,024-byte stream for statistical Shannon Entropy
    sample_salt = os.urandom(16)
    x, y, theta, _ = _derive_chaotic_seeds(password, sample_salt)
    for _ in range(500):
        x, y = _lscm_step(x, y, theta)
    stream = bytearray()
    for _ in range(1024):
        stream.append(int(x * (1 << 32)) % 256)
        x, y = _lscm_step(x, y, theta)

    counts = Counter(stream)
    entropy = -sum((c / 1024) * math.log2(c / 1024) for c in counts.values())

    # 2. Key Avalanche Effect (flip 1 bit in password with identical salt)
    fixed_salt = os.urandom(16)
    c1 = encrypt_hdnax(password, secret, custom_salt=fixed_salt)["raw_cipher"]
    flipped_char = chr(ord(password[0]) ^ 1) if password else "A"
    alt_password = flipped_char + password[1:]
    c2 = encrypt_hdnax(alt_password, secret, custom_salt=fixed_salt)["raw_cipher"]

    min_len = min(len(c1), len(c2))
    diff_bits = sum(bin(b1 ^ b2).count("1") for b1, b2 in zip(c1[:min_len], c2[:min_len]))
    avalanche_pct = (diff_bits / (min_len * 8)) * 100.0

    # 3. Semantic Security (IND-CPA: same secret + password encrypted twice with fresh salts)
    run_a = encrypt_hdnax(password, secret)["raw_cipher"]
    run_b = encrypt_hdnax(password, secret)["raw_cipher"]
    ind_bits = sum(bin(a ^ b).count("1") for a, b in zip(run_a, run_b))
    ind_cpa_pct = (ind_bits / (len(run_a) * 8)) * 100.0

    return {
        "entropy": round(entropy, 4),
        "avalanche_pct": round(avalanche_pct, 2),
        "ind_cpa_pct": round(ind_cpa_pct, 2),
        "byte_distribution": [counts.get(i, 0) for i in range(256)],
    }
