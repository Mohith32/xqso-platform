"""Migration-Aware Calibration (PRD 6.2).

Simulates a 30-month RSA -> ML-KEM migration. Each month ~2000 TLS-style
handshakes; each announces its suite (classical or PQC) and has a size.
Sizes come from real artefacts: RSA/ECDHE handshakes ~5 KB, ML-KEM-768 +
ML-DSA-65 handshakes ~14.5 KB (ek 1184 + ct 1088 + sig 3309 + pk 1952 + chain).
About 1% of traffic is hostile: stripped downgrades, oversized injections and
PQC-suite spoofs carrying classical-sized payloads.

Two detectors watch the same traffic:
  naive  trained on classical traffic only, never recalibrated. Once its false
         positive rate stays above 30% the SOC switches it off (goes blind).
  MAC    detects its phase from the PQC ratio, and relaxes the PQC tolerance
         with the PRD decay  T(t) = T_strict*e^(-lt) + T_cal*(1-e^(-lt)),
         learning the PQC reference distribution online.
"""

import math

import numpy as np

MU_C, SD_C = 5.2, 0.6           # KB, classical handshake
MU_P, SD_P = 14.5, 1.5          # KB, PQC handshake
PRIOR_MU_P, PRIOR_SD_P = 13.0, 2.0   # spec-sheet guess before any PQC traffic
T_STRICT, T_CAL = 1.0, 3.0
HYBRID_AT, PQ_AT = 0.15, 0.85
PHASES = ['CLASSICAL', 'HYBRID', 'POST_QUANTUM']


def pqc_ratio(month, velocity):
    return 1 / (1 + math.exp(-(month - 12) * 0.32 * velocity))


def _traffic(month, velocity, rng, n=2000):
    r = pqc_ratio(month, velocity)
    n_bad = max(1, int(n * 0.01))
    n_ok = n - n_bad
    is_pqc = rng.random(n_ok) < r
    size = np.where(is_pqc, rng.normal(MU_P, SD_P, n_ok), rng.normal(MU_C, SD_C, n_ok))
    kind = rng.integers(0, 3, n_bad)
    bad_size = np.choose(kind, [rng.normal(2.0, 0.4, n_bad),       # stripped downgrade
                                rng.normal(24, 3, n_bad),          # oversized injection
                                rng.normal(MU_C, SD_C, n_bad)])    # PQC spoof, classical payload
    bad_pqc = (kind == 2) | ((kind == 1) & (rng.random(n_bad) < r))
    return (np.concatenate([size, bad_size]), np.concatenate([is_pqc, bad_pqc]),
            np.concatenate([np.zeros(n_ok, bool), np.ones(n_bad, bool)]), r)


def simulate(months=30, velocity=1.0, lam=None, seed=0, rollback_at=None):
    """Returns one row per month. `lam=None` auto-adjusts lambda (6.2.3)."""
    rng = np.random.default_rng(seed)
    phase, hybrid_start = 0, None
    mu_p, sd_p = PRIOR_MU_P, PRIOR_SD_P
    naive_on = True
    ratio_ema = 0.0
    prev_ratio = 0.0
    rows = []
    for m in range(months + 1):
        size, claims_pqc, hostile, true_ratio = _traffic(m, velocity, rng)
        observed = claims_pqc[~hostile].mean() if (~hostile).any() else 0
        ratio_ema = 0.3 * ratio_ema + 0.7 * observed
        slope = max(ratio_ema - prev_ratio, 0)
        prev_ratio = ratio_ema
        lam_m = lam if lam is not None else float(np.clip(0.1 * slope / 0.03, 0.05, 0.6))

        # Phase auto-detection with rollback support (FR-MAC-04).
        if phase == 0 and ratio_ema > HYBRID_AT:
            phase, hybrid_start = 1, m
        elif phase == 1 and ratio_ema > PQ_AT:
            phase = 2
        if rollback_at is not None and m == rollback_at and phase > 0:
            phase -= 1
        true_phase = 0 if true_ratio < HYBRID_AT else (1 if true_ratio < PQ_AT else 2)

        if phase == 0:
            t_p = T_STRICT
        else:
            t = m - (hybrid_start if hybrid_start is not None else m)
            t_p = T_STRICT * math.exp(-lam_m * t) + T_CAL * (1 - math.exp(-lam_m * t))
            if phase == 2:
                t_p = T_CAL

        z_c = np.abs(size - MU_C) / SD_C
        z_p = np.abs(size - mu_p) / sd_p
        mac_flag = np.where(claims_pqc, z_p > t_p, z_c > T_CAL)
        naive_flag = z_c > T_CAL if naive_on else np.zeros_like(z_c, dtype=bool)

        benign = ~hostile
        fp_naive = float(naive_flag[benign].mean())
        fp_mac = float(mac_flag[benign].mean())
        tpr_naive = float(naive_flag[hostile].mean())
        tpr_mac = float(mac_flag[hostile].mean())
        legacy = float((~claims_pqc[benign]).mean()) if phase == 2 else 0.0

        rows.append(dict(month=m, true_ratio=true_ratio, observed_ratio=float(ratio_ema),
                         phase=PHASES[phase], true_phase=PHASES[true_phase],
                         lam=lam_m, t_pqc=t_p, mu_pqc=mu_p, sd_pqc=sd_p,
                         fp_naive=fp_naive, fp_mac=fp_mac, tpr_naive=tpr_naive, tpr_mac=tpr_mac,
                         naive_enabled=naive_on, legacy_share=legacy))

        # Online calibration of the PQC reference from traffic MAC accepted.
        accepted = claims_pqc & ~mac_flag
        if phase > 0 and accepted.sum() > 30:
            mu_p = 0.7 * mu_p + 0.3 * float(size[accepted].mean())
            sd_p = max(0.7 * sd_p + 0.3 * float(size[accepted].std()), 0.5)
        if fp_naive > 0.30:
            naive_on = False

    phase_acc = sum(r['phase'] == r['true_phase'] for r in rows) / len(rows)
    trans = [r for r in rows if r['true_phase'] == 'HYBRID']
    summary = dict(
        phase_accuracy=phase_acc,
        peak_fp_naive=max(r['fp_naive'] for r in rows),
        peak_fp_mac=max(r['fp_mac'] for r in rows),
        transition_fp_mac=float(np.mean([r['fp_mac'] for r in trans])) if trans else 0.0,
        blind_months_naive=sum(not r['naive_enabled'] for r in rows),
        mean_tpr_mac=float(np.mean([r['tpr_mac'] for r in rows])),
        mean_tpr_naive=float(np.mean([r['tpr_naive'] for r in rows])),
    )
    return dict(rows=rows, summary=summary, velocity=velocity)


def phase_at(month, velocity=1.0):
    rows = simulate(months=int(month), velocity=velocity)['rows']
    return PHASES.index(rows[-1]['phase'])


if __name__ == '__main__':
    s = simulate()['summary']
    print({k: round(v, 3) if isinstance(v, float) else v for k, v in s.items()})
    assert s['transition_fp_mac'] < 0.10 and s['phase_accuracy'] > 0.9
