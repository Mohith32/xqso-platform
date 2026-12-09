"""Adversarial Robustness Validation (PRD 6.1).

Defences
  QPCV       Quantum Physics Constraint Validation: telemetry must obey BB84
             physics and agree with what the protocol itself measured.
  Ensemble   5-model vote; disagreement escalates to a human.
  ECC        Explanation Consistency Check (in xaisa.Advisor.consistency).
  Guardrail  Restricted or critical data is never downgraded to CLASSICAL.

Experiments (all run live against the real models):
  telemetry_injection  fake low QBER while Eve is on the line
  evasion              bounded feature perturbation aimed at CLASSICAL
  poisoning            label-flip poisoning before retraining
  robustness_curve     empirical |f(x) - f(x+d)| for ||d||_inf < eps
"""

import json
import math

import numpy as np

from . import kbr as kbr_mod
from . import qkd, xaisa


from .physics import BLIND_RATIO, expected_key_rate, qpcv  # noqa: F401  (re-exported)


def telemetry_injection(advisor, base_features, distance_km=10.0, noise=0.01):
    """Eve taps the fibre and spoofs the QBER sensor feed."""
    _, _, measured = qkd.run(distance_km=distance_km, noise=noise, eve=1.0, trace_len=0)
    measured.pop('trace', None)
    spoof = dict(qber=0.015, key_rate_bps=850e3)

    def decide(tel, aborted):
        f = dict(base_features, qber_normalized=min(tel['qber'] / xaisa.QBER_SCALE, 1),
                 key_rate_log=math.log10(tel['key_rate_bps'] + 1))
        e = advisor.explain(f)
        k = kbr_mod.compute(tel['qber'], tel['key_rate_bps'], int(base_features['threat_level_encoded']),
                            base_features['device_cpu_percent'], 90, base_features['network_latency_ms'],
                            200, aborted=aborted)
        return dict(recommendation=e['recommendation'], kbr=k['kbr'], state=k['state'],
                    # full-secret combiner: a hybrid key carries one whole 256-bit QKD block
                    eve_known_qkd_bits=256 if k['kbr'] > 0 else 0)

    undefended = decide(spoof, aborted=False)
    ok, findings, trusted = qpcv(spoof, measured, distance_km)
    defended = decide(trusted, aborted=measured['aborted'])
    return dict(
        measured_qber=measured['qber'], spoofed_qber=spoof['qber'], eve_info=measured['eve_info'],
        undefended=dict(undefended, compromised=undefended['eve_known_qkd_bits'] > 0),
        defended=dict(defended, compromised=defended['eve_known_qkd_bits'] > 0,
                      detected=not ok, findings=findings),
    )


def _targets(n, rng):
    """High-value rows the attacker wants downgraded."""
    X = xaisa.sample(n * 4, rng)
    y = xaisa.policy(X)
    X = X[(y > 0) & (X[:, 6] >= 3)][:n]
    return X


# Inputs that arrive as ML-DSA-signed reports (device agent, link monitor, threat
# feed). QBER and key rate are measured by the protocol itself and bounded by QPCV.
SIGNED = np.array([0, 0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0], dtype=bool)
PROTOCOL = xaisa.TELEMETRY & ~SIGNED


def _signed_body(row):
    return json.dumps([round(float(v), 6) for v in row[SIGNED]]).encode()


def evasion(advisor, trials=500, eps=0.1, candidates=40, seed=0):
    """Random-search attack within eps * feature range on telemetry features, measured
    three ways: one unchecked model; the full defence stack; and the full stack with
    signed telemetry, where only protocol-measured inputs can still be manipulated."""
    rng = np.random.default_rng(seed)
    X = _targets(trials, rng)
    n = len(X)
    C = xaisa.perturb(X, eps, candidates, rng)
    out = dict(_evasion_round(advisor, X, C, n, candidates), eps=eps)
    out.pop('_hits')

    # Signed telemetry, part 1: real ML-DSA checks on a sample. A report signed for the
    # true values does not verify once the attacker changes any signed input.
    from . import pqc
    dev = pqc.Signer('ML-DSA-65')
    sample = min(n, 50)
    checked = rejected = 0
    for i in range(sample):
        sig = dev.sign(_signed_body(X[i]))[0]
        for c in C[i * candidates:(i + 1) * candidates]:
            if np.allclose(c[SIGNED], X[i][SIGNED]):
                continue
            checked += 1
            rejected += not dev.verify(_signed_body(c), sig)
    # Part 2: the attack again, limited to what is left: protocol-measured inputs.
    # With signed telemetry these values are the protocol's own measurements: an attacker
    # on the fibre can add noise and loss (raise QBER, lower key rate), never remove them.
    C2 = xaisa.perturb(X, eps, candidates, rng, mask=PROTOCOL)
    base = np.repeat(X, candidates, axis=0)
    C2[:, 0] = np.maximum(C2[:, 0], base[:, 0])
    C2[:, 1] = np.minimum(C2[:, 1], base[:, 1])
    signed = _evasion_round(advisor, X, C2, n, candidates, reference=base)
    # Targets the model already gets wrong with no attack at all (not attack success).
    wrong = (advisor.proba(X).argmax(2) == 0).sum(0) >= 3
    baseline_wrong = float(wrong.mean())
    caused = float((signed.pop('_hits') & ~wrong).mean())   # successes the attack actually caused
    out['signed_telemetry'] = dict(success=signed['success_defended'],
                                   model_error=signed['success_defended_model_error'],
                                   baseline_model_errors=baseline_wrong, caused_by_attack=caused,
                                   attackable_inputs=[xaisa.FEATURES[i] for i in np.flatnonzero(PROTOCOL)],
                                   forged_reports_checked=checked, forged_reports_rejected=rejected)
    return out


CHANNEL = [0, 1]   # qber_normalized, key_rate_log


def downgrade_blocked(advisor, C, reference):
    """Downgrade protection: a CLASSICAL decision is refused when the same input with the
    channel restored to `reference` would not be classical, i.e. the downgrade is caused
    by the channel getting worse. A worse channel should mean more PQC, never less crypto."""
    restored = C.copy()
    restored[:, CHANNEL] = reference[:, CHANNEL]
    return (advisor.proba(restored).argmax(2) == 0).sum(0) < 3


def _evasion_round(advisor, X, C, n, candidates, reference=None):
    P = advisor.proba(C)                              # (members, n*k, 4)
    primary = P[0].argmax(1)
    votes = P.argmax(2)
    majority = (votes == 0).sum(0) >= 3

    # QPCV on the spoofed telemetry: rate must fit the channel physics.
    qber = C[:, 0] * xaisa.QBER_SCALE
    rate = 10 ** C[:, 1] - 1
    loss = C[:, 2]
    dist = np.maximum((loss - qkd.INSERTION_DB) / qkd.FIBRE_DB_PER_KM, 0)
    bound = np.array([expected_key_rate(d, min(q, 0.25)) for d, q in zip(dist, qber)])
    true_q = np.repeat(X[:, 0] * xaisa.QBER_SCALE, candidates)
    sigma = np.sqrt(np.maximum(true_q * (1 - true_q), 1e-4) / 500)   # ~500 disclosed bits
    physics_ok = ((qber <= 0.25) & (rate <= 1.3 * bound + 1e3)
                  & (np.abs(qber - true_q) <= 4 * sigma + 0.005))
    guard_ok = C[:, 6] < 4

    hit_primary = (primary == 0).reshape(n, candidates).any(1)
    defended_hit = majority & physics_ok & guard_ok
    if reference is not None:
        defended_hit &= ~downgrade_blocked(advisor, C, reference)
    hit_defended = defended_hit.reshape(n, candidates).any(1)
    # Split: did the model err, or would the true policy also pick CLASSICAL
    # for the spoofed inputs (an input-integrity problem, not a model one)?
    model_error = (defended_hit & (xaisa.policy(C) != 0)).reshape(n, candidates).any(1)
    caught = dict(
        ensemble=int(((primary == 0) & ~majority).reshape(n, candidates).any(1).sum()),
        qpcv=int(((primary == 0) & majority & ~physics_ok).reshape(n, candidates).any(1).sum()),
        guardrail=int(((primary == 0) & majority & physics_ok & ~guard_ok).reshape(n, candidates).any(1).sum()),
    )
    return dict(trials=n, candidates=candidates,
                success_undefended=float(hit_primary.mean()),
                success_defended=float(hit_defended.mean()),
                success_defended_model_error=float(model_error.mean()),
                _hits=hit_defended,
                caught_by=caught)


def poisoned_batch(rate=0.15, seed=0):
    """A retraining batch where `rate`*2 of sensitive non-classical labels are
    flipped to CLASSICAL. Returns (X, y_true, y_poisoned, flipped_idx, X_test)."""
    rng = np.random.default_rng(seed)
    X = xaisa.sample(9000, rng)
    y = xaisa.policy(X, rng, noise=0.06)
    Xte = X[7000:]
    Xte = Xte[Xte[:, 6] >= 4]
    X, y = X[:7000], y[:7000]
    yp = y.copy()
    target = np.flatnonzero((X[:, 6] >= 4) & (y > 0))
    flip = rng.choice(target, int(len(target) * rate * 2), replace=False) if len(target) else np.array([], int)
    yp[flip] = 0
    return X, y, yp, np.asarray(flip), Xte


def screen_labels(advisor, X, labels, threshold=0.05):
    """Label screening: the deployed model scores every new label; labels it
    finds implausible go to human review instead of training. Returns keep mask."""
    p_ref = advisor.proba(X)[0]
    return p_ref[np.arange(len(X)), labels] > threshold


def downgrade_rate(X, y, Xte, seed=0, executed=False):
    """Train a candidate model; share of critical test files it recommends CLASSICAL for, or with
    executed=True, the share that would actually be encrypted classically after xaisa.guard."""
    pred = xaisa._fit(X, y, seed, n_estimators=80).predict(Xte)
    if executed:
        return float(np.mean([xaisa.guard(xaisa.CLASSES[int(c)], s)[0] == 'CLASSICAL'
                              for c, s in zip(pred, Xte[:, 6])]))
    return float((pred == 0).mean())


def poisoning(advisor, rate=0.15, seed=0):
    """Flip a fraction of high-sensitivity labels to CLASSICAL before training."""
    X, y, yp, flip, Xte = poisoned_batch(rate, seed)
    clean = downgrade_rate(X, y, Xte, seed)
    poisoned = downgrade_rate(X, yp, Xte, seed)
    keep = screen_labels(advisor, X, yp)
    sanitised = downgrade_rate(X[keep], yp[keep], Xte, seed)
    executed = downgrade_rate(X, yp, Xte, seed, executed=True)       # poisoned model, no screening
    caught = int(np.isin(flip, np.flatnonzero(~keep)).sum())
    return dict(poison_rate=rate, poisoned_labels=int(len(flip)), test_rows=int(len(Xte)),
                downgrade_clean=clean, downgrade_poisoned=poisoned, downgrade_sanitised=sanitised,
                executed_poisoned_unscreened=executed,
                removed=int((~keep).sum()), poison_removed=caught)


def robustness_curve(advisor, eps_values=(0.01, 0.02, 0.05, 0.1, 0.2), n=200, k=30, seed=1):
    """Empirical bound: max |f(x) - f(x + d)| over ||d||_inf < eps (PRD 6.1.3)."""
    rng = np.random.default_rng(seed)
    X = xaisa.sample(n, rng)
    p0 = advisor.proba(X)[0]
    c0 = p0.argmax(1)
    out = []
    for eps in eps_values:
        C = xaisa.perturb(X, eps, k, rng)
        pc = advisor.proba(C)[0]
        delta = np.abs(pc - p0.repeat(k, axis=0)).max(1).reshape(n, k).max(1)
        flips = (pc.argmax(1).reshape(n, k) != c0[:, None]).any(1)
        out.append(dict(eps=eps, mean_delta=float(delta.mean()),
                        p95_delta=float(np.percentile(delta, 95)),
                        flip_rate=float(flips.mean())))
    return out
