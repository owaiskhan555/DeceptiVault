"""Multi-Block H-DNA-X (Hyperchaotic DNA-Based Honey Encryption) Engine.

Implements a 5-stage anti-brute-force cryptographic pipeline:
1. Multi-Block DTE: Wraps payloads with magic/length/CRC32 and CSPRNG padding;
   wrong keys or tampered ciphertexts deterministically resolve to believable decoys.
2. SHA-512 Key Derivation: Mixes master password with a 128-bit random salt.
3. 2D-LSCM Hyperchaos: Generates keystream bytes and dynamic rule selectors.
4. 8-Rule DNA Coding: Precomputed 256-entry LUTs map bytes to Watson-Crick codons.
5. DNA-XOR-CBC: Chains 4-base DNA codons across blocks for full error propagation.
"""

import base64
import csv
import hashlib
import io
import json
import math
import os
import random
import zlib
from collections import Counter

# 8 Watson-Crick Complementary DNA Rules (00, 01, 10, 11 -> A, C, G, T)
DNA_RULES: tuple[dict[int, str], ...] = (
    {0: "A", 1: "C", 2: "G", 3: "T"},
    {0: "A", 1: "G", 2: "C", 3: "T"},
    {0: "C", 1: "A", 2: "T", 3: "G"},
    {0: "G", 1: "A", 2: "T", 3: "C"},
    {0: "C", 1: "T", 2: "A", 3: "G"},
    {0: "G", 1: "T", 2: "A", 3: "C"},
    {0: "T", 1: "C", 2: "G", 3: "A"},
    {0: "T", 1: "G", 2: "C", 3: "A"},
)
_BASE_TO_INT = {"A": 0, "C": 1, "G": 2, "T": 3}
_INT_TO_BASE = ("A", "C", "G", "T")

DTE_MAGIC = b"HDNX"          # 32-bit authentic DTE header marker
V2_ENVELOPE_MAGIC = b"HDX2"  # Lightweight non-secret V2 metadata envelope header
BLOCK_SIZE = 16              # 128-bit cipher block size
MIN_BLOCKS = 4               # Minimum 64 bytes (4 blocks) for statistical uniformity


def _build_dna_luts() -> tuple[tuple[bytes, ...], tuple[bytes, ...], tuple[str, ...]]:
    """Precomputes 256-entry encode/decode byte LUTs and 4-base codon strings for 8 rules."""
    enc_tables: list[bytes] = []
    dec_tables: list[bytes] = []
    for rule in DNA_RULES:
        d2b = [_BASE_TO_INT[rule[d]] for d in range(4)]
        b2d = [0] * 4
        for d, b in enumerate(d2b):
            b2d[b] = d
        enc_tables.append(bytes(
            (d2b[(v >> 6) & 3] << 6) | (d2b[(v >> 4) & 3] << 4) | (d2b[(v >> 2) & 3] << 2) | d2b[v & 3]
            for v in range(256)
        ))
        dec_tables.append(bytes(
            (b2d[(c >> 6) & 3] << 6) | (b2d[(c >> 4) & 3] << 4) | (b2d[(c >> 2) & 3] << 2) | b2d[c & 3]
            for c in range(256)
        ))
    codon_strs = tuple(
        _INT_TO_BASE[(c >> 6) & 3] + _INT_TO_BASE[(c >> 4) & 3] + _INT_TO_BASE[(c >> 2) & 3] + _INT_TO_BASE[c & 3]
        for c in range(256)
    )
    return tuple(enc_tables), tuple(dec_tables), codon_strs


_DNA_ENC_LUT, _DNA_DEC_LUT, _CODON_STR_LUT = _build_dna_luts()


# =====================================================================
# STAGE 1: Multi-Block DTE & Format-Matched Synthetic Decoy Engine
# =====================================================================
def dte_encode_multiblock(raw_payload: bytes) -> bytes:
    """Packs payload with magic, length, and CRC32, padded to 16B blocks (min 64B)."""
    checksum = zlib.crc32(raw_payload) & 0xFFFFFFFF
    core = DTE_MAGIC + len(raw_payload).to_bytes(4, "big") + checksum.to_bytes(4, "big") + raw_payload
    min_bytes = BLOCK_SIZE * MIN_BLOCKS
    target_len = min_bytes if len(core) <= min_bytes else ((len(core) + BLOCK_SIZE - 1) // BLOCK_SIZE) * BLOCK_SIZE
    return core + os.urandom(target_len - len(core))


def generate_synthetic_decoy_vault(seed_bytes: bytes) -> dict:
    """Deterministically synthesizes an 8-to-12 row believable credential table."""
    digest = hashlib.sha256(seed_bytes).digest()
    rng = random.Random(int.from_bytes(digest, "big"))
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
        "ops.admin@corp-sec.io", "svc_deploy_prod", "treasury.auth@fin-ops.pk", "db_replicator_01",
        "netsec_lead", "cloud_architect", "audit_gateway", "sys_backup_agent",
    ]
    records = [
        {
            "Record ID": f"REC-{1000 + rng.randint(10, 899)}",
            "Service / Asset": svc_name,
            "Username / Identity": rng.choice(usernames),
            "Secret / Token / PIN": key_fn(rng),
            "Environment": env_tag,
            "Last Rotated": f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
        }
        for svc_name, env_tag, key_fn in rng.sample(services, k=rng.randint(8, 12))
    ]
    return {"vault_type": "records", "records": records, "decoy_fingerprint": digest[:8].hex()}


def _build_valid_pdf(lines: list[str]) -> bytes:
    """Builds a valid single-page PDF 1.4 binary with exact xref byte offsets."""
    esc = lambda t: t.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    cmds = ["BT", "/F1 14 Tf", "72 720 Td", f"({esc(lines[0])}) Tj", "/F1 10 Tf", "0 -24 Td"]
    for line in lines[1:]:
        cmds.extend((f"({esc(line)}) Tj", "0 -16 Td"))
    cmds.append("ET")
    stream = "\n".join(cmds).encode("latin-1", errors="replace")

    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(buf)


def generate_synthetic_decoy_file(seed_bytes: bytes, filename: str) -> dict:
    """Deterministically synthesizes valid decoy file bytes matching the original extension."""
    safe_name = filename.strip() if filename and filename.strip() else "vault_document.txt"
    ext = os.path.splitext(safe_name)[1].lower()
    digest = hashlib.sha256(seed_bytes + safe_name.encode("utf-8")).digest()
    rng = random.Random(int.from_bytes(digest, "big"))

    doc_id = f"DOC-{rng.randint(10000, 99999)}"
    report_date = f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
    depts = ["Treasury Ops", "Cloud Infrastructure", "Security Architecture", "Finance Audit", "Core Banking"]
    owners = ["ops.lead@corp-sec.io", "sec.audit@fin-ops.pk", "infra.admin@enterprise.io", "compliance@corp.net"]
    dept, owner = rng.choice(depts), rng.choice(owners)

    if ext == ".csv":
        sio = io.StringIO()
        writer = csv.writer(sio, lineterminator="\n")
        writer.writerow(["record_id", "account_ref", "department", "region", "amount_usd", "status", "owner", "audit_date"])
        for _ in range(10):
            writer.writerow([
                f"TXN-{rng.randint(100000, 999999)}",
                f"ACCT-{rng.randint(1000, 9999)}-{rng.choice(['OPS', 'FIN', 'SEC'])}",
                rng.choice(depts),
                rng.choice(["ap-south-1", "eu-west-1", "us-east-1", "pk-khi-01"]),
                f"{rng.uniform(450.0, 24500.0):.2f}",
                rng.choice(["VERIFIED", "SETTLED", "RECONCILED", "APPROVED"]),
                rng.choice(owners),
                f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
            ])
        decoy_bytes = sio.getvalue().encode("utf-8")
    elif ext == ".json":
        decoy_bytes = (json.dumps({
            "service": rng.choice(["payment-gateway-prod", "auth-token-broker", "settlement-api", "vault-sync-worker"]),
            "environment": rng.choice(["production", "staging-dr", "compliance-enclave"]),
            "api_version": f"v{rng.randint(2, 4)}.{rng.randint(0, 9)}.{rng.randint(0, 15)}",
            "region": rng.choice(["ap-south-1", "eu-central-1", "us-east-1"]),
            "gateway_endpoint": f"https://api-{rng.randint(10, 99)}.internal-corp.net/v2",
            "client_id": f"cli_{rng.randbytes(6).hex()}",
            "signing_secret": f"whsec_{rng.randbytes(12).hex()}",
            "rotation_policy_days": rng.choice([30, 60, 90]),
            "tls_min_version": "1.3",
            "audit_reference": doc_id,
            "updated_at": f"{report_date}T{rng.randint(8, 20):02d}:{rng.randint(10, 59):02d}:00Z",
        }, indent=2) + "\n").encode("utf-8")
    elif ext == ".pdf":
        decoy_bytes = _build_valid_pdf([
            f"INTERNAL SECURITY & OPERATIONS MEMO ({doc_id})",
            f"Date: {report_date}   |   Department: {dept}",
            f"Custodian: {owner}   |   Classification: CONFIDENTIAL",
            "------------------------------------------------------------------------",
            "1. Executive Summary:",
            f"Quarterly key rotation and access verification completed for {dept}.",
            f"Active gateway reference token verified under batch KEY-{rng.randbytes(4).hex().upper()}.",
            "2. Control Findings:",
            f"- Perimeter firewall ruleset revision R{rng.randint(100, 999)} synced without drift.",
            f"- Dual-control authorization threshold confirmed at {rng.randint(2, 4)} signers.",
            f"- Off-site encrypted snapshot checksum: {rng.randbytes(8).hex()}.",
            "3. Action Items:",
            "Retain signed compliance attestation in archival storage for 365 days.",
        ])
    elif ext == ".md":
        decoy_bytes = (
            f"# Internal Operations Briefing - {doc_id}\n\n"
            f"- **Date:** {report_date}\n- **Department:** {dept}\n- **Custodian:** {owner}\n\n"
            f"## Summary\n\nAudit for `{dept}` completed; key `{rng.randbytes(6).hex()}` verified.\n\n"
            f"## Checklist\n\n- Rotate `SVC-{rng.randint(1000, 9999)}`\n"
            f"- Retain logs for {rng.choice([90, 180, 365])} days\n- Verify `snap-{rng.randbytes(4).hex()}`\n"
        ).encode("utf-8")
    else:
        decoy_bytes = (
            f"INTERNAL MEMORANDUM [{doc_id}]\nDate: {report_date}\nDepartment: {dept}\n"
            f"Custodian: {owner}\nClassification: INTERNAL / CONFIDENTIAL\n{'=' * 60}\n\n"
            f"1. Summary\nOperational review for {dept} finalized.\n"
            f"Batch Auth Code: AUTH-{rng.randint(100000, 999999)} | Digest: tok_{rng.randbytes(8).hex()}\n\n"
            f"2. Verification Notes\n- Cluster sync verified across {rng.randint(3, 7)} zones.\n"
            f"- Reconciliation variance: $0.00 | Next rotation: 2027-{rng.randint(1, 6):02d}-15.\n"
        ).encode("utf-8")

    return {
        "vault_type": "file",
        "filename": safe_name,
        "content_b64": base64.b64encode(decoy_bytes).decode("ascii"),
        "decoy_fingerprint": digest[:8].hex(),
    }


def _wrap_v2_envelope(body_bytes: bytes, payload_type: str, original_filename: str) -> bytes:
    """Prepends a non-secret V2 metadata header so standalone .hdnax files retain mode and filename."""
    ptype = payload_type if payload_type in ("records", "file") else "records"
    meta_bytes = json.dumps({"v": 2, "payload_type": ptype, "original_filename": original_filename or ""}, separators=(",", ":")).encode("utf-8")
    return V2_ENVELOPE_MAGIC + len(meta_bytes).to_bytes(2, "big") + meta_bytes + body_bytes


def _unwrap_v2_envelope(packet: bytes, fallback_type: str = "records", fallback_filename: str = "") -> tuple[str, str, bytes, int]:
    """Parses optional V2 envelope header; supports legacy V1 packets transparently."""
    if len(packet) >= 22 and packet[:4] == V2_ENVELOPE_MAGIC:
        meta_len = int.from_bytes(packet[4:6], "big")
        if 2 <= meta_len <= 4096 and 6 + meta_len + 16 <= len(packet):
            try:
                meta = json.loads(packet[6 : 6 + meta_len].decode("utf-8"))
                if isinstance(meta, dict) and meta.get("v") == 2 and meta.get("payload_type") in ("records", "file"):
                    hdr_len = 6 + meta_len
                    return meta["payload_type"], str(meta.get("original_filename", "")), packet[hdr_len:], hdr_len
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass
    return fallback_type, fallback_filename, packet, 0


def dte_decode_multiblock(recovered_bytes: bytes, payload_type: str = "records", original_filename: str = "") -> tuple[bytes, bool, str]:
    """Resolves recovered bytes without errors; invalid headers return deterministic decoys."""
    if len(recovered_bytes) >= 16 and recovered_bytes[:4] == DTE_MAGIC:
        length = int.from_bytes(recovered_bytes[4:8], "big")
        stored_crc = int.from_bytes(recovered_bytes[8:12], "big")
        if 1 <= length <= len(recovered_bytes) - 12:
            candidate = recovered_bytes[12 : 12 + length]
            if (zlib.crc32(candidate) & 0xFFFFFFFF) == stored_crc:
                return candidate, True, hashlib.sha256(candidate).hexdigest()[:16]

    decoy = generate_synthetic_decoy_file(recovered_bytes[:64], original_filename) if payload_type == "file" else generate_synthetic_decoy_vault(recovered_bytes[:64])
    return json.dumps(decoy).encode("utf-8"), False, decoy["decoy_fingerprint"]


# =====================================================================
# STAGE 2 & 3: SHA-512 Key Derivation + 2D-LSCM Hyperchaotic Map
# =====================================================================
def _derive_chaotic_seeds(password: str, salt: bytes) -> tuple[float, float, float, int]:
    """Derives initial 2D-LSCM states (x0, y0, theta) and DNA IV from password + 128-bit salt."""
    digest = hashlib.sha512(password.encode("utf-8") + salt).digest()
    h1, h2 = int.from_bytes(digest[0:16], "big"), int.from_bytes(digest[16:32], "big")
    h3, h4 = int.from_bytes(digest[32:48], "big"), int.from_bytes(digest[48:64], "big")
    return (
        ((h1 % ((1 << 53) - 2)) + 1) / (1 << 53),
        ((h2 % ((1 << 53) - 2)) + 1) / (1 << 53),
        0.95 + 0.049 * ((h3 % (1 << 32)) / (1 << 32)),
        h4 % 256,
    )


def _lscm_step(x: float, y: float, theta: float) -> tuple[float, float]:
    """Advances the 2D Logistic-Sine-Coupling Map by one hyperchaotic iteration."""
    sin, pi = math.sin, math.pi
    x_next = sin(pi * (4.0 * theta * x * (1.0 - x) + (1.0 - theta) * sin(pi * y))) % 1.0 or 1e-12
    y_next = sin(pi * (4.0 * theta * y * (1.0 - y) + (1.0 - theta) * sin(pi * x_next))) % 1.0 or 1e-12
    return x_next, y_next


# =====================================================================
# STAGE 4 & 5: LUT-Accelerated 8-Rule DNA Coding & Multi-Block DNA-CBC
# =====================================================================
def encrypt_multiblock_hdnax(
    password: str,
    raw_payload: bytes,
    custom_salt: bytes | None = None,
    payload_type: str = "records",
    original_filename: str = "",
) -> dict:
    """Encrypts arbitrary-length bytes across N 128-bit blocks using LUT-accelerated H-DNA-X."""
    dte_stream = dte_encode_multiblock(raw_payload)
    salt = custom_salt if custom_salt is not None else os.urandom(16)
    x, y, theta, iv0 = _derive_chaotic_seeds(password, salt)

    sin, pi = math.sin, math.pi
    for _ in range(500):
        x = sin(pi * (4.0 * theta * x * (1.0 - x) + (1.0 - theta) * sin(pi * y))) % 1.0 or 1e-12
        y = sin(pi * (4.0 * theta * y * (1.0 - y) + (1.0 - theta) * sin(pi * x))) % 1.0 or 1e-12

    enc_lut, dec_lut = _DNA_ENC_LUT, _DNA_DEC_LUT
    d_prev = enc_lut[int((x + y) * 4294967296.0) & 7][iv0]
    cipher_bytes = bytearray(len(dte_stream))
    preview_codons: list[str] = []

    for idx, m_byte in enumerate(dte_stream):
        if idx and (idx & 15) == 0:
            x = (x + (((idx >> 4) % 251) * 1e-9)) % 1.0 or 1e-12
            x = sin(pi * (4.0 * theta * x * (1.0 - x) + (1.0 - theta) * sin(pi * y))) % 1.0 or 1e-12
            y = sin(pi * (4.0 * theta * y * (1.0 - y) + (1.0 - theta) * sin(pi * x))) % 1.0 or 1e-12

        kx = int(x * 4294967296.0)
        ky = int(y * 4294967296.0)
        kxy = int((x + y) * 4294967296.0)
        r_p, r_k = ky & 7, kxy & 7
        d_c = enc_lut[r_p][m_byte] ^ enc_lut[r_k][kx & 255] ^ d_prev
        if idx < 24:
            preview_codons.append(_CODON_STR_LUT[d_c])

        cipher_bytes[idx] = dec_lut[(r_p + r_k) & 7][d_c]
        d_prev = d_c
        x = sin(pi * (4.0 * theta * x * (1.0 - x) + (1.0 - theta) * sin(pi * y))) % 1.0 or 1e-12
        y = sin(pi * (4.0 * theta * y * (1.0 - y) + (1.0 - theta) * sin(pi * x))) % 1.0 or 1e-12

    packet = _wrap_v2_envelope(salt + bytes(cipher_bytes), payload_type, original_filename)
    return {
        "packet_b64": base64.b64encode(packet).decode("ascii"),
        "salt_hex": salt.hex(),
        "block_count": len(dte_stream) // BLOCK_SIZE,
        "cipher_len": len(cipher_bytes),
        "dna_preview": "".join(preview_codons) + "...",
        "raw_cipher": bytes(cipher_bytes),
        "raw_salt": salt,
    }


def _decrypt_body(
    candidate_password: str,
    body: bytes,
    resolved_type: str,
    resolved_filename: str,
    fast_probe: bool = False,
) -> tuple[bytes, bool, str]:
    """Core decryption routine; when fast_probe=True, stops after 64B if DTE header is invalid."""
    salt, cipher_bytes = body[:16], body[16:]
    x, y, theta, iv0 = _derive_chaotic_seeds(candidate_password, salt)

    sin, pi = math.sin, math.pi
    for _ in range(500):
        x = sin(pi * (4.0 * theta * x * (1.0 - x) + (1.0 - theta) * sin(pi * y))) % 1.0 or 1e-12
        y = sin(pi * (4.0 * theta * y * (1.0 - y) + (1.0 - theta) * sin(pi * x))) % 1.0 or 1e-12

    enc_lut, dec_lut = _DNA_ENC_LUT, _DNA_DEC_LUT
    d_prev = enc_lut[int((x + y) * 4294967296.0) & 7][iv0]

    n_cipher = len(cipher_bytes)
    limit = min(n_cipher, 64) if fast_probe else n_cipher
    recovered = bytearray(n_cipher)

    for idx in range(limit):
        if idx and (idx & 15) == 0:
            x = (x + (((idx >> 4) % 251) * 1e-9)) % 1.0 or 1e-12
            x = sin(pi * (4.0 * theta * x * (1.0 - x) + (1.0 - theta) * sin(pi * y))) % 1.0 or 1e-12
            y = sin(pi * (4.0 * theta * y * (1.0 - y) + (1.0 - theta) * sin(pi * x))) % 1.0 or 1e-12

        kx = int(x * 4294967296.0)
        ky = int(y * 4294967296.0)
        kxy = int((x + y) * 4294967296.0)
        r_p, r_k = ky & 7, kxy & 7
        d_c = enc_lut[ (r_p + r_k) & 7 ][cipher_bytes[idx]]
        recovered[idx] = dec_lut[r_p][d_c ^ enc_lut[r_k][kx & 255] ^ d_prev]
        d_prev = d_c
        x = sin(pi * (4.0 * theta * x * (1.0 - x) + (1.0 - theta) * sin(pi * y))) % 1.0 or 1e-12
        y = sin(pi * (4.0 * theta * y * (1.0 - y) + (1.0 - theta) * sin(pi * x))) % 1.0 or 1e-12

    if fast_probe and limit < n_cipher:
        if recovered[:4] == DTE_MAGIC and 1 <= int.from_bytes(recovered[4:8], "big") <= n_cipher - 12:
            for idx in range(limit, n_cipher):
                if (idx & 15) == 0:
                    x = (x + (((idx >> 4) % 251) * 1e-9)) % 1.0 or 1e-12
                    x = sin(pi * (4.0 * theta * x * (1.0 - x) + (1.0 - theta) * sin(pi * y))) % 1.0 or 1e-12
                    y = sin(pi * (4.0 * theta * y * (1.0 - y) + (1.0 - theta) * sin(pi * x))) % 1.0 or 1e-12
                kx = int(x * 4294967296.0)
                ky = int(y * 4294967296.0)
                kxy = int((x + y) * 4294967296.0)
                r_p, r_k = ky & 7, kxy & 7
                d_c = enc_lut[(r_p + r_k) & 7][cipher_bytes[idx]]
                recovered[idx] = dec_lut[r_p][d_c ^ enc_lut[r_k][kx & 255] ^ d_prev]
                d_prev = d_c
                x = sin(pi * (4.0 * theta * x * (1.0 - x) + (1.0 - theta) * sin(pi * y))) % 1.0 or 1e-12
                y = sin(pi * (4.0 * theta * y * (1.0 - y) + (1.0 - theta) * sin(pi * x))) % 1.0 or 1e-12
        else:
            return dte_decode_multiblock(bytes(recovered[:64]), resolved_type, resolved_filename)

    return dte_decode_multiblock(bytes(recovered), resolved_type, resolved_filename)


def decrypt_multiblock_hdnax(
    candidate_password: str,
    packet_b64: str,
    payload_type: str = "records",
    original_filename: str = "",
) -> tuple[bytes, bool, str]:
    """Decrypts an H-DNA-X packet; wrong passwords yield format-matched honey-trap decoys."""
    cleaned_b64 = "".join(packet_b64.split())
    if not cleaned_b64:
        raise ValueError("Ciphertext packet is empty.")
    try:
        packet = base64.b64decode(cleaned_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise ValueError("Invalid ciphertext packet: malformed Base64 encoding.") from exc

    resolved_type, resolved_filename, body, _ = _unwrap_v2_envelope(packet, payload_type, original_filename)
    if len(body) < 16 + BLOCK_SIZE:
        raise ValueError("Invalid ciphertext packet: payload is shorter than minimum H-DNA-X block size.")
    return _decrypt_body(candidate_password, body, resolved_type, resolved_filename, fast_probe=False)


# =====================================================================
# 4-TEST CRYPTANALYSIS ATTACK LAB
# =====================================================================
def run_cryptanalysis_lab(password: str, payload_bytes: bytes, packet_b64: str) -> dict:
    """Runs Entropy/Chi-Square, Avalanche/NPCR/UACI, 100-Guess Attack, and 1-Bit Tamper tests."""
    # Test 1: Statistical Randomness (4,096B ciphertext sample)
    probe_4k = (payload_bytes * ((4096 // max(1, len(payload_bytes))) + 2))[:4096]
    c_sample = encrypt_multiblock_hdnax(password, probe_4k)["raw_cipher"]
    n_bytes = len(c_sample)
    counts = Counter(c_sample)
    entropy = -sum((c / n_bytes) * math.log2(c / n_bytes) for c in counts.values())
    expected = n_bytes / 256.0
    chi_square = sum(((counts.get(i, 0) - expected) ** 2) / expected for i in range(256))

    # Test 2: Differential Attack (1-Bit Key Avalanche, NPCR, UACI on 1,024B)
    fixed_salt = os.urandom(16)
    c1 = encrypt_multiblock_hdnax(password, probe_4k[:1024], custom_salt=fixed_salt)["raw_cipher"]
    alt_pw = (chr(ord(password[0]) ^ 1) if password else "X") + password[1:]
    c2 = encrypt_multiblock_hdnax(alt_pw, probe_4k[:1024], custom_salt=fixed_salt)["raw_cipher"]
    diff_len = min(len(c1), len(c2))
    avalanche_pct = (sum((a ^ b).bit_count() for a, b in zip(c1[:diff_len], c2[:diff_len])) / (diff_len * 8)) * 100.0
    npcr_pct = (sum(1 for a, b in zip(c1[:diff_len], c2[:diff_len]) if a != b) / diff_len) * 100.0
    uaci_pct = (sum(abs(a - b) for a, b in zip(c1[:diff_len], c2[:diff_len])) / (diff_len * 255.0)) * 100.0

    # Parse packet once for Tests 3 & 4
    raw_pkt = base64.b64decode("".join(packet_b64.split()).encode("ascii"), validate=True)
    res_type, res_name, body, _ = _unwrap_v2_envelope(raw_pkt)

    # Test 3: Automated 100-Guess Dictionary Attack (fast_probe avoids re-decrypting megabytes of padding)
    guesses = [
        "123456", "password", "admin123", "qwerty", "pakistan123", "karachi2026",
        "letmein", "welcome1", "masterkey", "root@123", "dragon", "iloveyou",
        "secret123", "pass@1234", "admin@2026", "sunshine", "football", "monkey",
        "shadow", "superman", "trustno1", "access14", "hunter2", "charlie",
        "donald", "password1", "qwerty123", "zxcvbnm", "123456789", "111111",
    ]
    while len(guesses) < 100:
        idx = len(guesses)
        guesses.append(f"{password[:-1]}{idx}" if len(password) > 1 else f"guess_{idx}")

    errors_leaked = 0
    sample_decoys: list[dict[str, str]] = []
    for g in guesses:
        if g == password:
            continue
        try:
            dec_bytes, _, fp = _decrypt_body(g, body, res_type, res_name, fast_probe=True)
            parsed = json.loads(dec_bytes.decode("utf-8"))
            if len(sample_decoys) < 6:
                if parsed.get("vault_type") == "file":
                    raw_decoy = base64.b64decode(parsed["content_b64"].encode("ascii"))
                    sample_decoys.append({
                        "Attacker Guess": g,
                        "Rows Returned": f"Decoy File ({len(raw_decoy):,} B)",
                        "Row #1 Extracted Asset": parsed.get("filename", "decoy_file"),
                        "Row #1 Extracted Secret": f"Valid format (FP: {parsed.get('decoy_fingerprint', fp)})",
                        "Oracle Status": "Zero Error (Fooled)",
                    })
                elif parsed.get("records"):
                    row0 = parsed["records"][0]
                    sample_decoys.append({
                        "Attacker Guess": g,
                        "Rows Returned": f"{len(parsed['records'])} Valid Rows",
                        "Row #1 Extracted Asset": row0.get("Service / Asset", ""),
                        "Row #1 Extracted Secret": row0.get("Secret / Token / PIN", ""),
                        "Oracle Status": "Zero Error (Fooled)",
                    })
        except Exception:
            errors_leaked += 1

    # Test 4: Active 1-Bit Tamper inside FIRST ciphertext block (immediately after 16B salt)
    tampered_body = bytearray(body)
    tampered_body[16] ^= 0x01
    tamper_bytes, tamper_auth, tamper_fp = _decrypt_body(password, bytes(tampered_body), res_type, res_name, fast_probe=True)
    tamper_parsed = json.loads(tamper_bytes.decode("utf-8"))

    return {
        "entropy": round(entropy, 4),
        "chi_square": round(chi_square, 2),
        "chi_passed": chi_square < 293.25,
        "byte_hist": [counts.get(i, 0) for i in range(256)],
        "avalanche_pct": round(avalanche_pct, 2),
        "npcr_pct": round(npcr_pct, 2),
        "uaci_pct": round(uaci_pct, 2),
        "guesses_tested": len(guesses),
        "errors_leaked": errors_leaked,
        "sample_decoys": sample_decoys,
        "tamper_authentic": tamper_auth,
        "tamper_vault_type": tamper_parsed.get("vault_type", "records"),
        "tamper_decoy_rows": len(tamper_parsed.get("records", [])),
        "tamper_filename": tamper_parsed.get("filename", ""),
        "tamper_fp": tamper_fp,
    }


# =====================================================================
# WHITEBOARD MATHEMATICAL EXAMPLE VERIFIER (PEN-AND-PAPER CHECK)
# =====================================================================
def verify_whiteboard_example(
    dibits_str: str = "10 10",
    x0: float = 0.4,
    r: float = 3.9,
    iv: str = "C",
    secret_label: str = "PIN: 9482",
) -> dict:
    """Runs the 4-step pen-and-paper H-DNA-X logistic + 4-rule DNA-XOR-CBC verifier."""
    tokens = dibits_str.strip().split()
    if len(tokens) == 1 and len(tokens[0]) > 2 and len(tokens[0]) % 2 == 0:
        tokens = [tokens[0][i : i + 2] for i in range(0, len(tokens[0]), 2)]
    if not tokens or any(tok not in {"00", "01", "10", "11"} for tok in tokens):
        raise ValueError("Dibits must be space-separated 2-bit pairs from {00, 01, 10, 11}, e.g. '10 10'.")
    iv_upper = iv.strip().upper()
    if iv_upper not in _BASE_TO_INT:
        raise ValueError("Initial Vector (IV) must be one of A, C, G, or T.")
    if not (0.0 < x0 < 1.0) or r <= 0.0:
        raise ValueError("x0 must be in (0, 1) and r must be > 0.")

    rules4 = DNA_RULES[:4]
    inv_rules4 = [{v: k for k, v in rule.items()} for rule in rules4]

    x_prev = x0
    prev_cipher = iv_upper
    steps: list[dict[str, str | int | float]] = []
    x_values: list[float] = []
    rule_indices: list[str] = []
    p_dna_seq, k_dna_seq, c_dna_seq, rec_dibits = [], [], [], []

    for idx, p_bits in enumerate(tokens, start=1):
        x_curr = r * x_prev * (1.0 - x_prev)
        frac = f"{abs(x_curr):.12f}".split(".")[1]
        d1, d2 = int(frac[0]), int(frac[1])
        rule_idx = d1 % 4
        key_val = d2 % 4
        p_val = int(p_bits, 2)

        p_base = rules4[rule_idx][p_val]
        k_base = rules4[rule_idx][key_val]
        c_base = _INT_TO_BASE[_BASE_TO_INT[p_base] ^ _BASE_TO_INT[k_base] ^ _BASE_TO_INT[prev_cipher]]

        dec_p_base = _INT_TO_BASE[_BASE_TO_INT[c_base] ^ _BASE_TO_INT[k_base] ^ _BASE_TO_INT[prev_cipher]]
        rec_val = inv_rules4[rule_idx][dec_p_base]
        rec_bits = f"{rec_val:02b}"

        steps.append({
            "Step": idx,
            "x_i": round(x_curr, 7),
            "1st/2nd Digits": f"{d1}, {d2}",
            "Rule": f"R{rule_idx}",
            "P Dibit": p_bits,
            "Plaintext DNA": p_base,
            "Key Dibit": f"{key_val:02b}",
            "Key DNA": k_base,
            "Prev Cipher": prev_cipher,
            "Cipher DNA": c_base,
            "Decrypted DNA": dec_p_base,
            "Recovered Dibit": rec_bits,
        })
        x_values.append(round(x_curr, 7))
        rule_indices.append(f"R{rule_idx}")
        p_dna_seq.append(p_base)
        k_dna_seq.append(k_base)
        c_dna_seq.append(c_base)
        rec_dibits.append(rec_bits)

        x_prev = x_curr
        prev_cipher = c_base

    recovered_str = " ".join(rec_dibits)
    decrypted_secret = secret_label if rec_dibits == tokens else f"Dibits({recovered_str})"
    return {
        "steps": steps,
        "x_values": x_values,
        "rule_indices": rule_indices,
        "plaintext_dna": "".join(p_dna_seq),
        "key_dna": "".join(k_dna_seq),
        "ciphertext": "".join(c_dna_seq),
        "recovered_dibits": recovered_str,
        "decrypted_secret": decrypted_secret,
    }
