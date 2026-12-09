"""Dynamic Key Blending Ratio (PRD section 4).

Two stages, both inspectable:
  1. The state machine (4.3) picks the band KBR is allowed to live in.
  2. The PRD sigmoid (4.2) places KBR inside that band. Its logit is a sum of
     per-feature terms, so every decision decomposes into reasons.

One documented exception to SAF-KBR-01 (never 0.0): when QBER crosses the
BB84 threshold the QKD key is aborted (FR-QKD-06), so there is no QKD entropy
to blend and KBR is 0. Everything else stays inside [0.05, 0.95].
"""

import math

from .qkd import QBER_ABORT

STATES = {
    # name: (lo, hi, action)
    'NORMAL': (0.60, 0.80, 'Steady state, QKD-dominant'),
    'DEGRADED_QKD': (0.30, 0.60, 'Alert operator, increase PQC weight'),
    'CRITICAL_QKD': (0.05, 0.30, 'Trigger eavesdropper protocol'),
    'DEVICE_STRESSED': (0.05, 0.20, 'Shed QKD cost, PQC-dominant'),
    'THREAT_ELEVATED': (0.80, 0.95, 'Maximise physical-layer security'),
}
THREAT_LEVELS = ['LOW', 'GUARDED', 'ELEVATED', 'CRITICAL']

BIAS = 0.4
WEIGHTS = {             # a1..a5 in the PRD formula
    'qber': -3.0,
    'key_rate': 1.6,
    'threat': 1.8,
    'device_load': -2.0,
    'latency': -1.2,
}


def state_of(qber, key_rate, cpu, battery, threat):
    """Priority: physics first, then security, then device health."""
    if qber > QBER_ABORT or key_rate < 10e3:
        return 'CRITICAL_QKD'
    if threat >= 2:
        return 'THREAT_ELEVATED'
    if cpu > 85 or battery < 20:
        return 'DEVICE_STRESSED'
    if qber >= 0.05 or key_rate < 100e3:
        return 'DEGRADED_QKD'
    return 'NORMAL'


def normalise(qber, key_rate, threat, cpu, latency_ms, latency_budget_ms):
    return {
        'qber': min(qber / QBER_ABORT, 1.0),
        'key_rate': min(math.log10(key_rate + 1) / 6, 1.0),
        'threat': threat / 3,
        'device_load': cpu / 100,
        'latency': min(latency_ms / max(latency_budget_ms, 1), 1.0),
    }


def compute(qber, key_rate, threat, cpu, battery, latency_ms, latency_budget_ms,
            aborted=False, override=None):
    x = normalise(qber, key_rate, threat, cpu, latency_ms, latency_budget_ms)
    contrib = {k: WEIGHTS[k] * v for k, v in x.items()}
    s = 1 / (1 + math.exp(-(BIAS + sum(contrib.values()))))
    state = state_of(qber, key_rate, cpu, battery, threat)
    lo, hi, action = STATES[state]
    kbr = lo + (hi - lo) * s

    source = 'auto'
    if override is not None:
        kbr, source = min(0.95, max(0.05, override)), 'manual override'
    if aborted:                       # abort beats override: no QKD key exists
        kbr, source = 0.0, 'qkd aborted'

    return dict(kbr=kbr, state=state, band=[lo, hi], action=action, position=s,
                normalised=x, contributions=contrib, bias=BIAS, source=source)


if __name__ == '__main__':
    assert compute(0.01, 9e5, 0, 30, 90, 20, 200)['state'] == 'NORMAL'
    assert compute(0.25, 0, 1, 30, 90, 20, 200, aborted=True)['kbr'] == 0.0
    assert compute(0.01, 9e5, 0, 95, 90, 20, 200)['kbr'] <= 0.20
    assert compute(0.01, 9e5, 2, 95, 90, 20, 200)['kbr'] >= 0.80
    assert compute(0.01, 9e5, 0, 30, 90, 20, 200, override=1.0)['kbr'] == 0.95
    print('ok')
