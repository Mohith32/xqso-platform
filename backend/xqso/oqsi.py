"""Operational Quantum Security Index (PRD section 3).

  OQSI = a*QKD_Score + b*PQC_Score + g*Context_Score,  a + b + g = 1

a, b, g come from the PRD's sigmoid / tanh / softmax terms and are then
normalised so they always sum to one. When QKD aborts, a -> 0 and the
context term grows (FR-OQSI-05).
"""

import math

from .qkd import QBER_ABORT

# FR-OQSI-04: a deployment can lean the score toward one source. Each factor multiplies
# that term's weight before normalisation, so a + b + g = 1 still holds.
DEFAULT_BIAS = dict(qkd=1.0, pqc=1.0, context=1.0)
BIAS_RANGE = (0.25, 4.0)


def check_bias(bias):
    out = {}
    for k in DEFAULT_BIAS:
        v = float(bias.get(k, 1.0))
        if not BIAS_RANGE[0] <= v <= BIAS_RANGE[1]:
            raise ValueError(f'The {k} weight must be between {BIAS_RANGE[0]} and {BIAS_RANGE[1]}.')
        out[k] = round(v, 3)
    return out

BANDS = [(90, 'Strong'), (75, 'Good'), (50, 'Degraded'), (0, 'At risk')]


def band(score):
    return next(name for floor, name in BANDS if score >= floor)


def _sigmoid(z):
    return 1 / (1 + math.exp(-z))


def compute(qkd, pqc, ctx, bias=None):
    """qkd: BB84 stats, pqc: KEM stats, ctx: cpu/mem/threat/sensitivity."""
    qber_n = min(qkd['qber'] / QBER_ABORT, 1.0)
    rate_n = min(math.log10(qkd['key_rate_bps'] + 1) / 6, 1.0)
    loss_n = min(qkd['loss_db'] / 50, 1.0)
    lattice_n = pqc['lattice_dim'] / 1024
    decaps_n = min(pqc['decaps_ms'] / 10, 1.0)
    level_n = pqc['level'] / 5

    qkd_alive = not qkd['aborted']
    qkd_score = 100 * (1 - 0.7 * qber_n) * (0.6 + 0.4 * rate_n) if qkd_alive else 0.0
    pqc_score = 100 * (0.7 + 0.3 * level_n) * (1 - 0.1 * decaps_n)

    # Operating pressure lowers the context score. Sensitivity is a requirement,
    # not a weakness, so it only raises how much the context term weighs.
    pressure = [ctx['cpu'] / 100, ctx['threat'] / 3]
    exp = [math.exp(3 * p) for p in pressure]
    soft = [e / sum(exp) for e in exp]
    ctx_pressure = sum(s * p for s, p in zip(soft, pressure))
    ctx_score = 100 * (1 - ctx_pressure)
    sens_n = (ctx['sensitivity'] - 1) / 4

    # A dead quantum channel still counts against posture (score 0 at weight
    # 0.25) while PQC and context carry the rest: degraded, not broken.
    a = _sigmoid(-3 * qber_n + 2 * rate_n - 1.5 * loss_n + 1.0) if qkd_alive else 0.25
    b = max(math.tanh(1.5 * lattice_n - decaps_n + level_n), 0.05)
    g = 0.15 + 0.5 * ctx_pressure + 0.2 * sens_n + (0.3 if not qkd_alive else 0.0)
    bias = bias or DEFAULT_BIAS
    a, b, g = a * bias['qkd'], b * bias['pqc'], g * bias['context']
    total = a + b + g
    a, b, g = a / total, b / total, g / total

    score = max(0.0, min(100.0, a * qkd_score + b * pqc_score + g * ctx_score))
    return dict(score=score, band=band(score),
                weights=dict(alpha=a, beta=b, gamma=g),
                components=dict(qkd=qkd_score, pqc=pqc_score, context=ctx_score))
