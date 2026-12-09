"""QKD engine: BB84 on Qiskit Aer, CASCADE reconciliation, Toeplitz privacy
amplification (PRD 7.1, FR-QKD-01..06).

Each qubit is its own circuit wire. Gates are Clifford only (X, H, Y, measure),
so Aer's stabilizer method simulates thousands of qubits in ~0.1 s.

Channel model per detected photon:
  * misalignment / depolarising noise -> Y error with prob `noise`
    (Y flips the bit in both bases, so it adds exactly `noise` to QBER)
  * detector dark counts               -> random bit, grows with distance
  * Eve, intercept-resend on a fraction `eve` of photons -> +25% * eve QBER
"""

import hashlib
import math
import time

import numpy as np
from qiskit import QuantumCircuit
from qiskit_aer import AerSimulator
from scipy.linalg import toeplitz

SIM = AerSimulator(method='stabilizer')
CHUNK = 128                 # qubits per circuit
QBER_ABORT = 0.11           # BB84 security threshold (FR-QKD-06)
REP_RATE_HZ = 10e6          # source pulse rate
FIBRE_DB_PER_KM = 0.2
INSERTION_DB = 1.0
DETECTOR_EFF = 0.7
DARK_COUNT = 1e-6           # per gate
SAMPLE_FRACTION = 0.25      # of sifted bits disclosed for QBER estimation
SECURITY_BITS = 64          # finite-key margin, ~2*log2(1/eps) for eps=2^-32
VERIFY_BITS = 64            # post-EC hash check
TEST_FRACTION = 0.05        # share of slots with secretly reduced detector efficiency
TEST_ATTENUATION = 0.1      # efficiency in those slots


def h2(p):
    """Binary entropy."""
    if p <= 0 or p >= 1:
        return 0.0
    return -p * math.log2(p) - (1 - p) * math.log2(1 - p)


def channel(distance_km):
    loss_db = FIBRE_DB_PER_KM * distance_km + INSERTION_DB
    eta = DETECTOR_EFF * 10 ** (-loss_db / 10)
    p_detect = eta + DARK_COUNT
    dark_err = 0.5 * DARK_COUNT / p_detect
    return loss_db, p_detect, dark_err


# ------------------------------------------------------------------ quantum

def _simulate(a_bits, a_bases, b_bases, e_mask, e_bases, flip):
    """Run the photons through Aer. Returns (bob_bits, eve_bits)."""
    n = len(a_bits)
    circuits = []
    for s in range(0, n, CHUNK):
        k = min(CHUNK, n - s)
        qc = QuantumCircuit(k, 2 * k)        # clbits 0..k-1 Eve, k..2k-1 Bob
        for j in range(k):
            i = s + j
            if a_bits[i]:
                qc.x(j)
            if a_bases[i]:
                qc.h(j)
            if e_mask[i]:                    # intercept-resend
                if e_bases[i]:
                    qc.h(j)
                qc.measure(j, j)
                if e_bases[i]:
                    qc.h(j)
            if flip[i]:
                qc.y(j)
            if b_bases[i]:
                qc.h(j)
            qc.measure(j, k + j)
        circuits.append(qc)

    result = SIM.run(circuits, shots=1, memory=True).result()
    bob, eve = [], []
    for c, qc in enumerate(circuits):
        k = qc.num_qubits
        bits = result.get_memory(c)[0][::-1]  # clbit 0 first
        eve.extend(int(x) for x in bits[:k])
        bob.extend(int(x) for x in bits[k:])
    return np.array(bob, dtype=np.uint8), np.array(eve, dtype=np.uint8)


# ----------------------------------------------------------- reconciliation

def _parity(bits):
    return int(bits.sum() & 1)


def cascade(alice, bob, qber, rng, passes=4):
    """Brassard-Salvail CASCADE. Returns (corrected_bob, bits_leaked)."""
    n = len(alice)
    bob = bob.copy()
    leaked = 0
    k1 = max(4, math.ceil(0.73 / max(qber, 0.005)))
    history = []                          # per pass: (blocks, owner)

    def binary(ix):
        nonlocal leaked
        while len(ix) > 1:
            half = ix[:len(ix) // 2]
            leaked += 1
            ix = half if _parity(alice[half]) != _parity(bob[half]) else ix[len(ix) // 2:]
        bob[ix[0]] ^= 1
        return int(ix[0])

    for p in range(passes):
        perm = np.arange(n) if p == 0 else rng.permutation(n)
        size = k1 << p
        blocks = [perm[s:s + size] for s in range(0, n, size)]
        owner = np.empty(n, dtype=np.int64)
        for b, ix in enumerate(blocks):
            owner[ix] = b
        history.append((blocks, owner))
        leaked += len(blocks)             # one parity disclosed per block
        todo = [(p, b) for b in range(len(blocks))]
        while todo:
            q, b = todo.pop()
            ix = history[q][0][b]
            if _parity(alice[ix]) != _parity(bob[ix]):
                pos = binary(ix)
                # Cascade effect: the flip changes parity in every other pass.
                todo.extend((q2, ow[pos]) for q2, (_, ow) in enumerate(history) if q2 != q)
    return bob, leaked


def toeplitz_hash(bits, out_len, seed_bits):
    """Universal-2 hash: m x n Toeplitz matrix over GF(2)."""
    n = len(bits)
    col = seed_bits[:out_len]
    row = np.concatenate(([seed_bits[0]], seed_bits[out_len:out_len + n - 1]))
    T = toeplitz(col, row).astype(np.uint32)
    return ((T @ bits.astype(np.uint32)) & 1).astype(np.uint8)


# --------------------------------------------------------------------- run

def run(n=4096, distance_km=10.0, noise=0.01, eve=0.0, trace_len=24, rng=None, blind=False):
    """Full BB84 session. Alice and Bob end with identical keys or abort.

    blind=True models a detector-blinding attack: Eve intercepts every photon and
    uses bright light so Bob's detector only clicks when he measured in Eve's
    basis. Eve then knows every kept bit, QBER stays at the noise floor, and the
    click rate no longer depends on fibre loss, which is what gives it away.
    """
    rng = rng or np.random.default_rng()
    t0 = time.perf_counter()
    loss_db, p_detect, dark_err = channel(distance_km)

    a_bits = rng.integers(0, 2, n, dtype=np.uint8)
    a_bases = rng.integers(0, 2, n, dtype=np.uint8)
    b_bases = rng.integers(0, 2, n, dtype=np.uint8)
    e_mask = np.ones(n, dtype=bool) if blind else rng.random(n) < eve
    e_bases = rng.integers(0, 2, n, dtype=np.uint8)
    if blind:
        dark_err, p_detect = 0.0, 0.5          # clicks forced by Eve, not by the channel
    flip = rng.random(n) < (noise + dark_err)

    b_bits, e_bits = _simulate(a_bits, a_bases, b_bases, e_mask, e_bases, flip)
    t_quantum = time.perf_counter() - t0

    # Sifting: public basis comparison.
    detected = (e_bases == b_bases) if blind else np.ones(n, dtype=bool)
    n_detected = max(int(detected.sum()), 1)
    sift = np.flatnonzero((a_bases == b_bases) & detected)
    # Parameter estimation on a random disclosed sample.
    order = rng.permutation(len(sift))
    n_sample = max(1, int(len(sift) * SAMPLE_FRACTION))
    sample, keep = sift[order[:n_sample]], np.sort(sift[order[n_sample:]])
    errors = int((a_bits[sample] != b_bits[sample]).sum())
    qber = errors / n_sample
    qber_upper = min(0.5, qber + 1.96 * math.sqrt(max(qber * (1 - qber), 1e-4) / n_sample))

    # What Eve knows: positions she measured in the right basis.
    eve_hits = e_mask[keep] & (e_bases[keep] == a_bases[keep])
    eve_info = float(eve_hits.mean()) if len(keep) else 0.0

    # Random-efficiency test slots (blinding countermeasure). In a secret random
    # TEST_FRACTION of time slots Bob drops his detector efficiency to
    # TEST_ATTENUATION. An honest detector then clicks ~10x less in those slots; a
    # blinded detector clicks on Eve's bright trigger pulses whatever its
    # efficiency, so its test-slot rate stays at the normal rate. Click counts are
    # sampled from the same channel model as the rest of the run.
    pulses = n_detected / p_detect
    test_pulses = max(int(pulses * TEST_FRACTION), 1)
    p_test = p_detect if blind else (p_detect - DARK_COUNT) * TEST_ATTENUATION + DARK_COUNT
    test_clicks = int(rng.binomial(test_pulses, min(p_test, 1.0)))
    test_ratio = (test_clicks / test_pulses) / p_detect

    stats = dict(
        n_sent=n, sifted=int(len(sift)), blinded=blind, sample=int(n_sample), sample_errors=errors,
        qber=qber, qber_upper=qber_upper, distance_km=distance_km, loss_db=loss_db,
        p_detect=p_detect, noise=noise, eve=eve, eve_info=eve_info,
        ec_leak=0, final_bits=0, key_rate_bps=0.0, aborted=False, reason='',
        sifting_efficiency=len(sift) / n,
        test_slots=dict(pulses=test_pulses, clicks=test_clicks, ratio=test_ratio),
        t_quantum_ms=t_quantum * 1e3,
    )
    stats['trace'] = _trace(a_bits, a_bases, b_bases, b_bits, e_mask, e_bases,
                            set(sample.tolist()), trace_len)

    if qber > QBER_ABORT:
        stats.update(aborted=True, reason=f'QBER {qber:.1%} above the 11% BB84 threshold: possible eavesdropper, key discarded')
        stats['t_total_ms'] = (time.perf_counter() - t0) * 1e3
        return None, None, stats

    alice_raw, bob_raw = a_bits[keep], b_bits[keep]
    # Size blocks from the upper bound, not the point estimate: a lucky
    # zero-error sample would otherwise make blocks so big that error pairs
    # cancel out and slip through.
    same = lambda x: hashlib.sha3_256(alice_raw.tobytes()).digest() == hashlib.sha3_256(x.tobytes()).digest()
    bob_fixed, leak = cascade(alice_raw, bob_raw, max(qber_upper, 0.005), rng, passes=6)
    leak += VERIFY_BITS
    for _ in range(2):                      # extra rounds if the hash check fails
        if same(bob_fixed):
            break
        bob_fixed, more = cascade(alice_raw, bob_fixed, max(qber_upper, 0.01), rng, passes=4)
        leak += more + VERIFY_BITS
    residual = int((alice_raw != bob_fixed).sum())
    match = same(bob_fixed)

    m = int(len(keep) - leak - math.ceil(len(keep) * h2(qber_upper)) - SECURITY_BITS)
    m = (m // 8) * 8
    stats.update(ec_leak=leak, residual_errors=residual, ec_verified=match)

    if not match or m < 8:
        why = 'reconciliation failed verification' if not match else 'no secret key left after privacy amplification'
        stats.update(aborted=True, reason=why.capitalize(),
                     t_total_ms=(time.perf_counter() - t0) * 1e3)
        return None, None, stats

    seed = rng.integers(0, 2, m + len(keep) - 1, dtype=np.uint8)   # public
    k_alice = toeplitz_hash(alice_raw, m, seed)
    k_bob = toeplitz_hash(bob_fixed, m, seed)

    stats['final_bits'] = m
    stats['key_rate_bps'] = REP_RATE_HZ * p_detect * m / n_detected
    stats['t_total_ms'] = (time.perf_counter() - t0) * 1e3
    return np.packbits(k_alice).tobytes(), np.packbits(k_bob).tobytes(), stats


def _trace(a_bits, a_bases, b_bases, b_bits, e_mask, e_bases, sample, k):
    out = []
    for i in range(min(k, len(a_bits))):
        same = bool(a_bases[i] == b_bases[i])
        out.append(dict(
            a_bit=int(a_bits[i]), a_basis=int(a_bases[i]),
            eve=int(e_bases[i]) if e_mask[i] else None,
            b_basis=int(b_bases[i]), b_bit=int(b_bits[i]),
            fate='discarded' if not same else ('sampled' if i in sample else 'kept'),
            error=same and bool(a_bits[i] != b_bits[i]),
        ))
    return out


if __name__ == '__main__':
    for eve in (0.0, 1.0):
        ka, kb, s = run(eve=eve)
        print(f"eve={eve} qber={s['qber']:.3f} final={s['final_bits']} "
              f"rate={s['key_rate_bps']/1e3:.0f}kbps match={ka == kb} "
              f"{s['reason']} {s['t_total_ms']:.0f}ms")
