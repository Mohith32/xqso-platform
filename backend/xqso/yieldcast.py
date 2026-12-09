"""Learned QKD key-yield forecaster with conformal lower bounds, for the robust MPC.

1. table(): real BB84 rounds (qkd.run) on a grid of noise levels and distances,
   cached on disk. Traces for training and experiments are sampled from it, so
   every simulated cycle is a measured round.
2. Forecaster: one XGBoost regressor predicts the yield k cycles ahead from the
   last WINDOW yields and QBERs (normalised) and k/H.
3. Conformal: per horizon, the (1 - ALPHA) quantile of (prediction - truth) on
   held-out traces turns the prediction into a lower bound. Traces are time
   series, so the coverage is approximate and is measured, not assumed.
"""

import json
import random

import numpy as np
import xgboost as xgb

from . import qkd
from .xaisa import MODEL_DIR

NOISES = [round(0.01 * i, 2) for i in range(1, 21)] + [0.25]
DISTANCES = [5, 10, 25, 50]
ROUNDS = 8
WINDOW = 12
HORIZON = 30
ALPHA = 0.1
SCALE = 1024.0          # bits; yields are modelled in units of 4 blocks
T = 240
DIR = MODEL_DIR / 'yield'


def table(log=print, name='bb84_table.json'):
    """{(distance, noise): [(bits, qber), ...]} of measured BB84 rounds (bits = 0 if aborted)."""
    path = DIR / name                                # another name gives an independent table
    if path.exists():
        raw = json.loads(path.read_text())
        return {(d, n): [tuple(r) for r in v] for d, n, v in raw}
    log('yieldcast: measuring BB84 rounds for the yield table (a few minutes, once)')
    out = []
    for d in DISTANCES:
        for n in NOISES:
            rows = []
            for _ in range(ROUNDS):
                ka, _, q = qkd.run(distance_km=d, noise=n, trace_len=0)
                rows.append((0 if q['aborted'] or not ka else 8 * len(ka), float(q['qber'])))
            out.append((d, n, rows))
    DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out))
    return {(d, n): rows for d, n, rows in out}


def sample(tab, distance, noise, rng):
    """A measured round at the nearest grid noise level."""
    n = min(NOISES, key=lambda x: abs(x - noise))
    return rng.choice(tab[(distance, n)])


def random_schedule(rng, t_len=T):
    """Training schedules: a quiet base with drifts, sudden cuts and false alarms at random."""
    base = rng.uniform(0.005, 0.02)
    noise = [base] * t_len
    t = rng.randint(10, 60)
    while t < t_len - 10:
        kind = rng.choice(['drift', 'drift', 'cut', 'false'])
        if kind == 'cut':
            span = rng.randint(5, 40)
            for i in range(t, min(t + span, t_len)):
                noise[i] = 0.25
            t += span
        else:
            peak = rng.uniform(0.04, 0.07) if kind == 'false' else rng.uniform(0.08, 0.2)
            ramp, hold, back = rng.randint(10, 60), rng.randint(0, 30), rng.randint(3, 15)
            for i in range(ramp + hold + back):
                if t + i >= t_len:
                    break
                x = i / ramp if i < ramp else 1 if i < ramp + hold else 1 - (i - ramp - hold) / back
                noise[t + i] = base + (peak - base) * x
            t += ramp + hold + back
        t += rng.randint(20, 80)
    return noise


def features(history):
    ys = [h['bits'] for h in history[-WINDOW:]]
    qs = [h['qber'] for h in history[-WINDOW:]]
    ys = [0.0] * (WINDOW - len(ys)) + ys
    qs = [0.0] * (WINDOW - len(qs)) + qs
    return [y / SCALE for y in ys] + [min(q / 0.11, 3) for q in qs], SCALE


def _rows(tab, rng, n_traces):
    X, y = [], []
    for _ in range(n_traces):
        d = rng.choice(DISTANCES)
        hist = [dict(zip(('bits', 'qber'), sample(tab, d, n, rng))) for n in random_schedule(rng)]
        for t in range(WINDOW, T - 1, 3):
            f, scale = features(hist[:t])
            for k in range(1, HORIZON + 1, 2):
                if t + k - 1 < T:
                    X.append(f + [k / HORIZON])
                    y.append(hist[t + k - 1]['bits'] / scale)
    return np.array(X, dtype=np.float32), np.array(y, dtype=np.float32)


class Forecaster:
    def __init__(self, log=print, retrain=False):
        DIR.mkdir(parents=True, exist_ok=True)
        tab = table(log)
        model_path, meta_path = DIR / 'model.json', DIR / 'meta.json'
        self.model = xgb.XGBRegressor()
        if meta_path.exists() and not retrain:
            self.model.load_model(model_path)
            self.meta = json.loads(meta_path.read_text())
        else:
            rng = random.Random(11)
            X, y = _rows(tab, rng, 300)
            self.model = xgb.XGBRegressor(n_estimators=300, max_depth=6, learning_rate=0.08, subsample=0.8,
                                          random_state=11)
            self.model.fit(X, y)
            Xc, yc = _rows(tab, random.Random(12), 100)            # held-out calibration traces
            err = self.model.predict(Xc) - yc
            k_idx = np.rint(Xc[:, -1] * HORIZON).astype(int)
            q = {}
            for k in range(1, HORIZON + 1, 2):
                e = np.sort(err[k_idx == k])
                q[k] = float(e[min(len(e) - 1, int(np.ceil((len(e) + 1) * (1 - ALPHA))) - 1)])
            self.meta = dict(qhat={str(k): v for k, v in q.items()}, n_train=int(len(y)), n_cal=int(len(yc)),
                             alpha=ALPHA)
            self.model.save_model(model_path)
            meta_path.write_text(json.dumps(self.meta, indent=2))
        self.qhat = {int(k): v for k, v in self.meta['qhat'].items()}
        if 'q_traj' not in self.meta:                   # trajectory-level calibration (no retraining)
            self.meta['q_traj'] = self._calibrate_trajectory(tab)
            meta_path.write_text(json.dumps(self.meta, indent=2))
        self.q_traj = self.meta['q_traj']

    def _calibrate_trajectory(self, tab, n_traces=100, seed=12):
        """One quantile for the whole horizon: score = max_k (forecast_k - truth_k) per window, so a
        bound that holds for the score holds for all H steps at once (approximately, see module doc)."""
        rng, scores = random.Random(seed), []
        for _ in range(n_traces):
            d = rng.choice(DISTANCES)
            hist = [dict(zip(('bits', 'qber'), sample(tab, d, n, rng))) for n in random_schedule(rng)]
            for t in range(WINDOW, T - HORIZON, 3):
                pred = np.array(self.predict(hist[:t], lower=False)) / SCALE
                true = np.array([h['bits'] for h in hist[t:t + HORIZON]]) / SCALE
                scores.append(float(np.max(pred - true)))
        n = len(scores)
        return float(np.quantile(scores, min(1.0, np.ceil((n + 1) * (1 - ALPHA)) / n), method='higher'))

    def predict(self, history, lower='trajectory'):
        """Yield per horizon k = 1..H in bits. lower: False (point forecast), 'step' (per-horizon
        conformal bound) or 'trajectory' (one bound valid for all H steps together, the default)."""
        f, scale = features(history)
        ks = list(range(1, HORIZON + 1))
        X = np.array([f + [k / HORIZON] for k in ks], dtype=np.float32)
        p = self.model.predict(X)
        out = []
        for k, v in zip(ks, p):
            if lower == 'step':
                v -= self.qhat[k if k % 2 else k - 1]
            elif lower:
                v -= getattr(self, 'q_traj', 0.0)
            out.append(float(max(0.0, v) * scale))
        return out

    def __call__(self, history):
        return self.predict(history, lower='trajectory')
