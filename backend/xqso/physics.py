"""Quantum Physics Constraint Validation (QPCV, PRD 6.1.2).

Kept separate from the attack lab so device agents can run the same physics
checks without loading the machine-learning stack.
"""

import math

from . import qkd


BLIND_RATIO = 0.4   # test-slot click rate relative to normal; honest ~0.1, blinded ~1.0


def expected_key_rate(distance_km, qber):
    """Upper bound on secure key rate for this channel (Shor-Preskill)."""
    _, p_detect, _ = qkd.channel(distance_km)
    frac = max(0.0, 1 - 2.2 * qkd.h2(qber))   # 1.1x EC inefficiency
    return qkd.REP_RATE_HZ * p_detect * 0.5 * frac


def qpcv(reported, measured=None, distance_km=None):
    """Validate a telemetry reading. Returns (ok, findings, trusted_values)."""
    findings = []
    q, rate = reported['qber'], reported['key_rate_bps']
    # Full intercept-resend gives 25%; channel noise and sampling error add a
    # few points on top, so a genuine tap can read ~27%. Beyond 30% the
    # reading is physically implausible and the sensor itself is suspect.
    if not 0 <= q <= 0.30:
        findings.append(f'QBER {q:.1%} is outside the physically possible range for BB84')
    if distance_km is not None:
        bound = expected_key_rate(distance_km, min(q, 0.25))
        if rate > 1.3 * bound + 1e3:
            findings.append(f'Key rate {rate / 1e3:.0f} kbps exceeds the {bound / 1e3:.0f} kbps '
                            f'physically possible over {distance_km:.0f} km')
    trusted = dict(reported)
    slots = (measured or {}).get('test_slots')
    if slots and slots['clicks'] >= 5 and slots['ratio'] > BLIND_RATIO:
        findings.append(f'Detector clicked at {slots["ratio"]:.0%} of its normal rate in secretly attenuated test '
                        f'slots (an honest detector clicks at about {qkd.TEST_ATTENUATION:.0%}): its clicks are '
                        f'being controlled from outside (detector blinding)')
    if measured is not None:
        n = max(measured['sample'], 1)
        sigma = math.sqrt(max(measured['qber'] * (1 - measured['qber']), 1e-4) / n)
        if abs(q - measured['qber']) > 4 * sigma + 0.005:
            findings.append(f'Reported QBER {q:.1%} disagrees with the {measured["qber"]:.1%} '
                            f'measured on {n} disclosed bits ({abs(q - measured["qber"]) / sigma:.0f} sigma)')
    if findings and measured is not None:
        trusted = dict(qber=measured['qber'], key_rate_bps=measured['key_rate_bps'])
    return not findings, findings, trusted
