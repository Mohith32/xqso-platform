"""Entropy mixer (PRD 4.2, 7.4): full-secret, context-bound HKDF-SHA3-256 hybrid combiner."""

import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_LEN = 32


def zeroize(buf: bytearray):
    # ponytail: best effort. CPython may hold copies of immutable bytes;
    # true zeroization needs a C buffer (e.g. libsodium sodium_memzero).
    for i in range(len(buf)):
        buf[i] = 0


KDF_VERSION = 3


def context(kind: str, *parts, kem_ct: bytes | None = None) -> bytes:
    """Authenticated context for HKDF-Expand: who, what, which algorithms, and the KEM transcript."""
    ct = hashlib.sha3_256(kem_ct).hexdigest() if kem_ct else '-'
    return '|'.join([kind, *map(str, parts), 'ML-KEM-768', 'BB84', 'AES-256-GCM', ct]).encode()


def blend(qkd_key: bytes | None, pqc_secret: bytes, kbr: float, salt: bytes | None = None,
          kdf: int = KDF_VERSION, ctx: bytes = b''):
    """Full-secret hybrid combiner (v3):

        PRK = HKDF-Extract(salt, S_Q || S_P),   K = HKDF-Expand(PRK, mode || ctx, 32)

    S_Q is a whole 256-bit QKD block and S_P the whole 256-bit ML-KEM secret;
    nothing is truncated. kbr > 0 asks for a hybrid key; with no 32-byte QKD
    block the key is ML-KEM only (S_Q empty). kdf=2 is the old truncating
    combiner, kept only to decrypt files and sessions made before the fix.

    Returns (key, n_qkd_bytes, salt). The salt must travel with the
    ciphertext so the receiver can re-derive the same key.
    """
    salt = salt or os.urandom(16)
    qkd_key = qkd_key or b''
    if kdf == 2:
        n_qkd = min(round(kbr * KEY_LEN), len(qkd_key))
        ikm = bytearray(qkd_key[:n_qkd] + pqc_secret[:KEY_LEN - n_qkd])
        info = b'x-qso/v2|kbr=' + str(n_qkd).encode()
    else:
        n_qkd = KEY_LEN if kbr > 0 and len(qkd_key) >= KEY_LEN else 0
        ikm = bytearray(qkd_key[:n_qkd] + pqc_secret)
        info = b'x-qso/v3|' + (b'hybrid' if n_qkd else b'pqc-only') + b'|' + ctx
    key = HKDF(algorithm=hashes.SHA3_256(), length=KEY_LEN, salt=salt, info=info).derive(bytes(ikm))
    zeroize(ikm)                                       # FR-MIX-04
    return key, n_qkd, salt


def ratchet(key: bytes) -> bytes:
    """One-way step for per-message forward secrecy."""
    return HKDF(algorithm=hashes.SHA3_256(), length=KEY_LEN, salt=None,
                info=b'x-qso/ratchet').derive(key)


def message_key(chain: bytes) -> bytes:
    """Per-message key from the current chain key (kept separate from the chain)."""
    return HKDF(algorithm=hashes.SHA3_256(), length=KEY_LEN, salt=None,
                info=b'x-qso/message').derive(chain)
