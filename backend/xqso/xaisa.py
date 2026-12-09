"""Explainable AI Security Advisor (PRD section 5).

* 12-feature XGBoost classifier over 4 crypto configurations.
* Exact TreeSHAP via XGBoost's built-in `pred_contribs` (same algorithm as
  shap.TreeExplainer, no extra overhead) -> FR-XAI-01/02.
* Ensemble of 5 models, the primary trained with adversarial augmentation
  (PRD 6.1.2 "Ensemble Adversarial Training").

Training data is synthetic: feature vectors sampled over the PRD's ranges and
labelled by an expert policy (`policy`) with Gumbel noise, so the model has to
learn the policy rather than memorise it. The policy is the documented ground
truth that the attack lab also uses as its oracle.
"""

import json
import math
from pathlib import Path

import numpy as np
import xgboost as xgb

FEATURES = [
    'qber_normalized', 'key_rate_log', 'channel_loss_db', 'device_cpu_percent',
    'device_memory_percent', 'file_size_mb', 'data_sensitivity_level',
    'threat_level_encoded', 'network_latency_ms', 'migration_phase',
    'user_trust_level', 'compliance_required',
]
CLASSES = ['CLASSICAL', 'POST_QUANTUM', 'QUANTUM_HYBRID', 'MAXIMUM_QUANTUM']
CONFIGS = {
    'CLASSICAL': 'AES-256-GCM + RSA-4096',
    'POST_QUANTUM': 'AES-256-GCM + ML-KEM-768',
    'QUANTUM_HYBRID': 'AES-256-GCM + KBR-blended QKD + ML-KEM',
    'MAXIMUM_QUANTUM': 'QKD-dominant + ML-KEM + ML-DSA',
}
# (lo, hi, integer?) — also defines the attacker's perturbation scale
RANGES = np.array([
    (0, 1), (0, 6.3), (0, 50), (0, 100), (0, 100), (0, 1000),
    (1, 5), (0, 3), (0, 500), (0, 2), (1, 5), (0, 1)], dtype=float)
INTEGER = np.array([0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1], dtype=bool)
# Features an attacker can spoof through the telemetry path (PRD 6.1.1)
TELEMETRY = np.array([1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0], dtype=bool)

QBER_SCALE = 0.25                 # qber_normalized = qber / 0.25
ABORT_N = 0.11 / QBER_SCALE
SENSITIVITY = ['', 'public', 'internal', 'confidential', 'restricted', 'critical']
THREAT = ['low', 'guarded', 'elevated', 'critical']
PHASES = ['classical', 'hybrid', 'post-quantum']
MODEL_DIR = Path(__file__).resolve().parent.parent / 'models'
N_MEMBERS = 5
ALPHA = 0.1             # conformal miscoverage: prediction sets hold the policy's answer >= 90% of the time


# ------------------------------------------------------------------- policy

def sample(n, rng):
    """Feature vectors over the PRD 5.2 ranges, with realistic correlations."""
    X = np.zeros((n, 12))
    mix = rng.random(n)
    qber = np.where(mix < 0.7, rng.uniform(0, 0.05, n),
                    np.where(mix < 0.88, rng.uniform(0.04, 0.12, n), rng.uniform(0.12, 0.3, n)))
    loss = rng.uniform(1, 35, n)
    krl = np.clip(6.1 - loss / 15 - qber * 8 + rng.normal(0, 0.3, n), 0, 6.3)
    krl[qber > 0.11] = 0
    X[:, 0] = np.minimum(qber / QBER_SCALE, 1)
    X[:, 1] = krl
    X[:, 2] = loss
    X[:, 3] = rng.uniform(5, 100, n)
    X[:, 4] = rng.uniform(10, 95, n)
    X[:, 5] = 10 ** rng.uniform(-2, 3, n)
    X[:, 6] = rng.integers(1, 6, n)
    X[:, 7] = rng.choice(4, n, p=[0.4, 0.3, 0.2, 0.1])
    X[:, 8] = 10 ** rng.uniform(0.5, 2.7, n)
    X[:, 9] = rng.integers(0, 3, n)
    X[:, 10] = rng.integers(1, 6, n)
    X[:, 11] = rng.random(n) < 0.3
    return X


def utilities(X):
    q, krl, loss, cpu, mem, size, sens, threat, lat, phase, trust, comp = X.T
    risk = (0.35 * (sens - 1) / 4 + 0.25 * threat / 3 + 0.15 * comp
            + 0.15 * (5 - trust) / 4 + 0.10 * phase / 2)
    qkd_ok = (0.5 * (1 - np.minimum(q / ABORT_N, 1)) + 0.3 * np.minimum(krl / 6, 1)
              + 0.2 * (1 - loss / 50))
    cost = (0.4 * cpu / 100 + 0.15 * mem / 100 + 0.25 * np.minimum(lat / 300, 1)
            + 0.2 * np.minimum(np.log10(size + 1) / 3, 1))
    U = np.stack([
        0.50 - 1.8 * risk + 0.4 * cost - 0.35 * (phase == 2),
        0.00 + 0.5 * risk - 0.1 * cost,
        -0.50 + 1.0 * risk + 1.0 * qkd_ok - 0.8 * cost,
        -1.60 + 3.0 * risk + 1.3 * qkd_ok - 1.4 * cost,
    ], axis=1)
    dead = (q > ABORT_N) | (krl < 4)          # QKD physically unusable
    U[dead, 2:] = -9
    return U


def policy(X, rng=None, noise=0.0):
    U = utilities(X)
    if rng is not None and noise:
        U = U + rng.gumbel(0, noise, U.shape)
    return U.argmax(1)


# ------------------------------------------------------------------- models

def _fit(X, y, seed, n_estimators=160):
    m = xgb.XGBClassifier(n_estimators=n_estimators, max_depth=5, learning_rate=0.15,
                          subsample=0.85, colsample_bytree=0.9, tree_method='hist',
                          objective='multi:softprob', random_state=seed, n_jobs=4)
    m.fit(X, y)
    return m


def clip(X):
    X = np.clip(X, RANGES[:, 0], RANGES[:, 1])
    X[:, INTEGER] = np.round(X[:, INTEGER])
    return X


def perturb(X, eps, k, rng, mask=TELEMETRY):
    """k random candidates per row inside an L-inf ball of eps * feature range."""
    span = (RANGES[:, 1] - RANGES[:, 0]) * eps * mask
    rep = np.repeat(X, k, axis=0)
    return clip(rep + rng.uniform(-1, 1, rep.shape) * span)


def train(n=24000, seed=7, log=print, out_dir=None, label_noise=0.06):
    rng = np.random.default_rng(seed)
    X = sample(n, rng)
    y = policy(X, rng, noise=label_noise)
    cut = n * 5 // 6                                    # last sixth held out, labelled without noise
    Xt, yt = X[:cut], y[:cut]
    Xh, yh = X[cut:], policy(X[cut:])

    log('xaisa: fitting base model')
    base = _fit(Xt, yt, seed)

    # Ensemble adversarial training: attack the base model toward weaker
    # classes, label the successful points with the oracle, retrain on them.
    log('xaisa: generating adversarial examples')
    pick = Xt[rng.choice(len(Xt), 4000, replace=False)]
    k = 12
    cand = perturb(pick, 0.08, k, rng)
    p0 = base.predict(pick).repeat(k)
    pc = base.predict(cand)
    adv = cand[pc < p0]
    Xa = np.vstack([Xt, adv])
    ya = np.concatenate([yt, policy(adv)])
    log(f'xaisa: {len(adv)} adversarial examples added')

    members = []
    for i in range(N_MEMBERS):
        log(f'xaisa: fitting ensemble member {i + 1}/{N_MEMBERS}')
        idx = rng.choice(len(Xa), len(Xa), replace=True) if i else np.arange(len(Xa))
        members.append(_fit(Xa[idx], ya[idx], seed + i))

    acc = float((members[0].predict(Xh) == yh).mean())
    out_dir = Path(out_dir or MODEL_DIR)
    out_dir.mkdir(exist_ok=True)
    for i, m in enumerate(members):
        m.save_model(out_dir / f'member_{i}.json')
    meta = dict(version=f'xaisa-xgb-{seed}', holdout_accuracy=acc, n_train=len(Xa),
                n_adversarial=int(len(adv)),
                class_balance=np.bincount(yt, minlength=4).tolist())
    (out_dir / 'meta.json').write_text(json.dumps(meta, indent=2))
    log(f'xaisa: holdout accuracy vs policy {acc:.1%}')
    return members, meta


def load(log=print, model_dir=None):
    model_dir = Path(model_dir or MODEL_DIR)
    if not (model_dir / 'meta.json').exists():
        return train(log=log, out_dir=model_dir)
    members = []
    for i in range(N_MEMBERS):
        m = xgb.XGBClassifier()
        m.load_model(model_dir / f'member_{i}.json')
        members.append(m)
    return members, json.loads((model_dir / 'meta.json').read_text())


# ------------------------------------------------------- verified retraining (FR-XAI-06)

def probes(n=600, seed=99):
    """A fixed probe set: the same inputs every time, so models can be compared."""
    return sample(n, np.random.default_rng(seed))


def verify_candidate(current, candidate, log=print):
    """Checks a retrained advisor must pass before it replaces the live one."""
    X = probes()
    truth = policy(X)
    cur_p, cand_p = current.proba(X).mean(0).argmax(1), candidate.proba(X).mean(0).argmax(1)
    cur_acc, cand_acc = float((cur_p == truth).mean()), float((cand_p == truth).mean())
    # SHAP additivity: contributions + base value must equal the model's raw margin.
    D = xgb.DMatrix(X[:200])
    contribs = candidate.booster.predict(D, pred_contribs=True)
    margins = candidate.booster.predict(D, output_margin=True)
    additivity = float(np.abs(contribs.sum(2) - margins).max())
    sens = X[:, FEATURES.index('data_sensitivity_level')] >= 4
    classical_on_restricted = int(((cand_p == 0) & sens).sum())
    allowed = max(int(((cur_p == 0) & sens).sum()), int(((truth == 0) & sens).sum()))
    agreement = float((cur_p == cand_p).mean())
    flags = lambda adv, P: sum(bool(adv.consistency(dict(zip(FEATURES, x)), int(c), np.zeros(12)))
                                for x, c in zip(X, P))
    checks = [
        dict(label='Accuracy on the fixed probe set does not drop by more than 1 point',
             ok=cand_acc >= cur_acc - 0.01, value=f'{cand_acc:.1%} (live model {cur_acc:.1%})'),
        dict(label='SHAP values add up to the model output (exact explanations)',
             ok=additivity < 1e-3, value=f'max error {additivity:.1e}'),
        dict(label='No more classical crypto for restricted or critical data than the live model or the policy',
             ok=classical_on_restricted <= allowed,
             value=f'{classical_on_restricted} of {int(sens.sum())} probes (limit {allowed})'),
        dict(label='Agrees with the live model on at least 90 % of probes',
             ok=agreement >= 0.90, value=f'{agreement:.1%}'),
        dict(label='No more consistency flags than the live model',
             ok=flags(candidate, cand_p) <= flags(current, cur_p),
             value=f'{flags(candidate, cand_p)} (live model {flags(current, cur_p)})'),
    ]
    return checks


def retrain_verified(current, seed=None, n=24000, label_noise=0.06, log=print):
    """Train a candidate beside the live model, check it, and promote it only if every check
    passes. Otherwise the live model stays and the candidate is discarded."""
    import shutil
    import time as _t
    seed = seed if seed is not None else int(_t.time()) % 10_000
    cand_dir = MODEL_DIR.parent / 'models.candidate'
    shutil.rmtree(cand_dir, ignore_errors=True)
    t0 = _t.perf_counter()
    train(n=n, seed=seed, log=log, out_dir=cand_dir, label_noise=label_noise)
    candidate = Advisor(log, model_dir=cand_dir)
    checks = verify_candidate(current, candidate, log)
    promoted = all(c['ok'] for c in checks)
    if promoted:
        prev = MODEL_DIR.parent / 'models.previous'
        shutil.rmtree(prev, ignore_errors=True)
        shutil.copytree(MODEL_DIR, prev)                   # one-step rollback kept on disk
        for f in cand_dir.iterdir():
            shutil.copy2(f, MODEL_DIR / f.name)
    shutil.rmtree(cand_dir, ignore_errors=True)
    return dict(promoted=promoted, checks=checks, seed=seed, seconds=round(_t.perf_counter() - t0, 1),
                candidate_version=candidate.meta['version'], live_version=current.meta['version'],
                advisor=Advisor(log) if promoted else current)


# ------------------------------------------------------------------ explain

def guard(recommendation, sensitivity, explicit=False):
    """Deterministic execution rule, applied after the advisor whatever it says: classical crypto is
    never executed automatically for restricted or critical data (level 4 and up). Returns
    (configuration to execute, whether the rule changed it)."""
    if recommendation == 'CLASSICAL' and not explicit and sensitivity >= 4:
        return 'POST_QUANTUM', True
    return recommendation, False


def vector(f: dict):
    return np.array([[float(f[k]) for k in FEATURES]])


def _describe(name, v):
    if name == 'qber_normalized':
        q = v * QBER_SCALE
        word = 'low' if q < 0.03 else 'elevated' if q < 0.11 else 'above the abort threshold'
        return f'QBER is {word} ({q:.1%})'
    if name == 'key_rate_log':
        r = 10 ** v - 1               # key_rate_log = log10(bps + 1)
        return f'secure key rate is {r / 1e3:.0f} kbps' if r >= 1e3 else f'secure key rate is {r:.0f} bps'
    v = float(v)
    i = int(round(v))
    return {
        'channel_loss_db': lambda: f'channel loss is {v:.1f} dB',
        'device_cpu_percent': lambda: f'CPU is at {v:.0f}%',
        'device_memory_percent': lambda: f'memory is at {v:.0f}%',
        'file_size_mb': lambda: f'the payload is {v:.1f} MB',
        'data_sensitivity_level': lambda: f'data is {SENSITIVITY[i]} (level {i})',
        'threat_level_encoded': lambda: f'threat level is {THREAT[i]}',
        'network_latency_ms': lambda: f'network latency is {v:.0f} ms',
        'migration_phase': lambda: f'migration is in the {PHASES[i]} phase',
        'user_trust_level': lambda: f'user trust is {i}/5',
        'compliance_required': lambda: 'compliance rules apply' if i else 'no compliance rules apply',
    }[name]()


class Advisor:
    def __init__(self, log=print, model_dir=None):
        self.members, self.meta = load(log, model_dir)
        self.primary = self.members[0]
        self.booster = self.primary.get_booster()
        self.qhat = self.calibrate()

    def calibrate(self, alpha=ALPHA, n=2000, seed=4242):
        """Split conformal threshold on a held-out set the models never saw (seed differs from
        training and the probes). Score = 1 - mean ensemble probability of the true class."""
        X = sample(n, np.random.default_rng(seed))
        y = policy(X)
        scores = 1 - self.proba(X).mean(0)[np.arange(n), y]
        level = min(1.0, np.ceil((n + 1) * (1 - alpha)) / n)
        return float(np.quantile(scores, level, method='higher'))

    def prediction_set(self, pm):
        return [CLASSES[c] for c in range(len(CLASSES)) if 1 - pm[c] <= self.qhat]

    def proba(self, X):
        """(members, rows, classes)"""
        return np.stack([m.predict_proba(X) for m in self.members])

    def explain(self, features: dict):
        X = vector(features)
        P = self.proba(X)[:, 0, :]
        p = P[0]
        cls = int(p.argmax())
        contribs = self.booster.predict(xgb.DMatrix(X), pred_contribs=True)[0]
        shap = contribs[cls, :12]
        base_value = float(contribs[cls, 12])
        votes = [int(v) for v in P.argmax(1)]
        agreement = votes.count(cls) / len(votes)
        pset = self.prediction_set(P.mean(0))
        abstain = pset != [CLASSES[cls]]                # not sure enough: the written policy decides

        flags = self.consistency(features, cls, shap)
        escalate = agreement < 0.6 or bool(flags)       # no 3-of-5 majority

        order = np.argsort(-np.abs(shap))
        reasons = []
        for i in order[:4]:
            name = FEATURES[i]
            direction = 'pushed toward' if shap[i] > 0 else 'pushed away from'
            reasons.append(dict(feature=name, value=float(X[0, i]), shap=float(shap[i]),
                                text=f'{_describe(name, X[0, i])}, which {direction} this choice'))
        label = CLASSES[cls]
        narrative = (f'Chose {label.replace("_", " ").lower()} ({p[cls]:.0%} confidence) because: '
                     + ' '.join(f'({j + 1}) {r["text"][0].upper() + r["text"][1:]}.' for j, r in enumerate(reasons)))

        return dict(
            recommendation=label, config=CONFIGS[label], confidence=float(p[cls]),
            probabilities={c: float(v) for c, v in zip(CLASSES, p)},
            shap_values={f: float(v) for f, v in zip(FEATURES, shap)},
            base_value=base_value, reasons=reasons, narrative=narrative,
            ensemble=dict(votes=[CLASSES[v] for v in votes], agreement=agreement),
            consistency_flags=flags, escalate=escalate,
            prediction_set=pset, abstain=abstain, conformal=dict(alpha=ALPHA, qhat=self.qhat),
            features={k: float(features[k]) for k in FEATURES},
            model_version=self.meta['version'],
        )

    @staticmethod
    def consistency(features, cls, shap):
        """Explanation Consistency Check (PRD 6.1.2)."""
        flags = []
        q = features['qber_normalized']
        if q > ABORT_N and cls >= 2:
            flags.append('Quantum-heavy configuration chosen although QBER is above the abort threshold')
        if q > 0.3 and cls >= 2 and shap[0] > 0:
            flags.append(f'QBER of {q * QBER_SCALE:.1%} contributed toward a quantum-heavy choice')
        if features['data_sensitivity_level'] >= 4 and cls == 0:
            flags.append('Classical crypto recommended for restricted or critical data')
        return flags


if __name__ == '__main__':
    import time
    a = Advisor()
    f = dict(qber_normalized=0.02 / 0.25, key_rate_log=5.8, channel_loss_db=3, device_cpu_percent=34,
             device_memory_percent=40, file_size_mb=2, data_sensitivity_level=5, threat_level_encoded=2,
             network_latency_ms=20, migration_phase=1, user_trust_level=4, compliance_required=1)
    t = time.perf_counter()
    e = a.explain(f)
    print(f'{(time.perf_counter() - t) * 1e3:.0f} ms', e['narrative'], e['ensemble'])
    f.update(qber_normalized=1.0, key_rate_log=0)
    print(a.explain(f)['narrative'])
    f.update(data_sensitivity_level=1, threat_level_encoded=0, compliance_required=0, migration_phase=0, user_trust_level=5)
    print(a.explain(f)['narrative'])
