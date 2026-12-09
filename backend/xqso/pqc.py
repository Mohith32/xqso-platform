"""PQC engine (PRD 7.2): FIPS 203 ML-KEM and FIPS 204 ML-DSA.

ML-KEM-768/1024 and ML-DSA-44/65/87 run on OpenSSL 4 through the cryptography
library: audited, constant-time C (SEC-05). ML-KEM-512 is not exposed by that
library, so it falls back to the pure-Python kyber-py reference code, which is
correct but not constant-time; it is kept only for algorithm agility.

Key formats: private keys are the 64-byte (ML-KEM) or 32-byte (ML-DSA) FIPS
seeds. Older expanded private keys from kyber-py / dilithium-py are still
accepted for decapsulation and verification, so data created before the switch
stays readable.
"""

import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

# name -> (OpenSSL private-key class or None, pure-Python fallback, NIST level, lattice dim)
KEMS = {
    'ML-KEM-512': (None, ML_KEM_512, 1, 512),
    'ML-KEM-768': (mlkem.MLKEM768PrivateKey, ML_KEM_768, 3, 768),
    'ML-KEM-1024': (mlkem.MLKEM1024PrivateKey, ML_KEM_1024, 5, 1024),
}
KEM_PUBLIC = {'ML-KEM-768': mlkem.MLKEM768PublicKey, 'ML-KEM-1024': mlkem.MLKEM1024PublicKey}
SIGS = {
    'ML-DSA-44': (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
    'ML-DSA-65': (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    'ML-DSA-87': (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
}
KEM_SEED = 64


def constant_time(alg):
    return KEMS[alg][0] is not None


def _ms(t):
    return (time.perf_counter() - t) * 1e3


def keygen(alg='ML-KEM-768'):
    """Returns (encapsulation key, private seed)."""
    cls, py = KEMS[alg][0], KEMS[alg][1]
    if cls is None:
        return py.keygen()
    sk = cls.generate()
    return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()


def encaps(ek, alg='ML-KEM-768'):
    t = time.perf_counter()
    if KEMS[alg][0] is None:
        secret, ct = KEMS[alg][1].encaps(ek)
    else:
        secret, ct = KEM_PUBLIC[alg].from_public_bytes(ek).encapsulate()   # validates the key (FIPS 203)
    return secret, ct, _ms(t)


def decaps(dk, ct, alg='ML-KEM-768'):
    t = time.perf_counter()
    cls, py = KEMS[alg][0], KEMS[alg][1]
    if cls is not None and len(dk) == KEM_SEED:
        secret = cls.from_seed_bytes(dk).decapsulate(ct)
    else:                                            # ML-KEM-512, or a pre-OpenSSL expanded key
        secret = py.decaps(dk, ct)
    return secret, _ms(t)


def exchange(alg='ML-KEM-768'):
    """Full ephemeral KEM round (SAF-KBR-03). Returns (secret, stats)."""
    _, _, level, dim = KEMS[alg]
    t = time.perf_counter()
    ek, dk = keygen(alg)
    t_keygen = _ms(t)
    secret, ct, t_enc = encaps(ek, alg)
    secret_b, t_dec = decaps(dk, ct, alg)
    assert secret == secret_b
    return secret, dict(alg=alg, level=level, lattice_dim=dim, keygen_ms=t_keygen, encaps_ms=t_enc,
                        decaps_ms=t_dec, ek_bytes=len(ek), ct_bytes=len(ct), constant_time=constant_time(alg))


class Signer:
    """ML-DSA identity on OpenSSL. `legacy_pks` are older public keys whose
    signatures are still accepted (records signed before a key change)."""

    def __init__(self, alg='ML-DSA-65', seed=None, legacy_pks=()):
        self.alg = alg
        priv, self._pub = SIGS[alg]
        self._sk = priv.from_seed_bytes(seed) if seed else priv.generate()
        self.seed = self._sk.private_bytes_raw()
        self.pk = self._sk.public_key().public_bytes_raw()
        self.legacy_pks = list(legacy_pks)

    def sign(self, msg: bytes):
        t = time.perf_counter()
        return self._sk.sign(msg), _ms(t)

    def verify(self, msg: bytes, sig: bytes, pk=None):
        for key in ([pk] if pk else [self.pk, *self.legacy_pks]):
            try:
                self._pub.from_public_bytes(key).verify(sig, msg)
                return True
            except (InvalidSignature, ValueError):
                continue
        return False
