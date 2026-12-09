"""Quantum resource allocation and the security-constrained MPC that drives it.

Every key is either a full hybrid (a whole 256-bit QKD block + the full 256-bit
ML-KEM secret) or ML-KEM only. Secrets are never truncated. What adapts is the
quantum resource allocation ratio (QRAR): the share of ordinary sessions that
get a hybrid key. Hard rules, enforced in serve() whatever the controller says:
  * only key from rounds that passed the protocol and physics checks is pooled;
  * the pool holds whole 32-byte blocks tagged with their round, taken oldest
    first and removed on use, so no block is ever reused;
  * blocks expire after MAX_AGE cycles, and blocks from the last QUARANTINE
    cycles are dropped when an attack is detected (detection can lag);
  * sensitive sessions are served first whenever a block exists;
  * nothing ever falls back to classical crypto (PQC-only is the floor).

Policies (the paper compares them):
  robust    MPC on a learned, conformal lower bound of the key yield (yieldcast)
  mpc       MPC on a least-squares trend of the key yield
  reactive  QRAR = the state machine + sigmoid value (no prediction)
  fixed     always try full hybrid (QRAR = 1)
  pqc       ML-KEM only
  qkd       QKD only: a session without a block gets no key at all
"""

import time
from collections import deque

KEY_BYTES = 32
BLOCK_BITS = 8 * KEY_BYTES
ACTIONS = (0.0, 0.25, 0.5, 0.75, 1.0)
WINDOW = 12             # cycles of key-yield history the linear forecast fits
HORIZON = 30
BLOCK = 4               # move blocking: one QRAR for the first BLOCK cycles, a second for the rest
WEIGHTS = dict(sensitive=100.0, normal=1.0, qkd_bit=0.001, hybrid=0.05, switch=2.0)
DISCOUNT = 0.95         # serve now rather than later unless the forecast says otherwise
MAX_AGE = 2400          # cycles (one hour at 1.5 s) before an unused block expires
QUARANTINE = 5          # cycles of recent blocks dropped when an attack is detected


def serve(pool_blocks, n_sensitive, n_normal, qrar, credit=0.0):
    """Hard constraints. Returns (hybrid_sensitive, hybrid_normal, credit)."""
    hs = min(n_sensitive, pool_blocks)
    want = qrar * n_normal + credit
    hn = min(int(want), pool_blocks - hs)
    return hs, hn, (want - int(want)) if hn == int(want) else 0.0


def forecast(history, horizon=HORIZON):
    """Least-squares trend of the trusted key yield (bits per cycle) over the last WINDOW cycles,
    extrapolated over the horizon and clipped to [0, recent maximum]. A yield heading to zero is
    a predicted outage: QBER rising towards the abort level shows up here first, because error
    correction leaks more and privacy amplification leaves less key."""
    ys = [h['bits'] for h in history[-WINDOW:]]
    if not ys:
        return [0.0] * horizon
    n, top = len(ys), max(ys)
    if n < 3:
        return [float(ys[-1])] * horizon
    xm, ym = (n - 1) / 2, sum(ys) / n
    slope = sum((i - xm) * (y - ym) for i, y in enumerate(ys)) / sum((i - xm) ** 2 for i in range(n))
    now = ym + slope * (n - 1 - xm)                      # fitted value at the latest cycle
    return [min(top, max(0.0, now + slope * k)) for k in range(1, horizon + 1)]


def plan(pool_bits, supply, n_sensitive, n_normal, upper, prev, horizon=HORIZON):
    """Move-blocking MPC: try every (first, second) QRAR pair, simulate the pool, keep the cheapest."""
    w = WEIGHTS
    best = None
    for a in ACTIONS:
        for b in ACTIONS:
            if a > upper or b > upper:
                continue
            cost, pool, u_prev = 0.0, pool_bits, prev
            for i in range(horizon):
                u = a if i < BLOCK else b
                if i:
                    pool += supply[i - 1]
                blocks = int(pool // BLOCK_BITS)
                hs = min(n_sensitive, blocks)
                hn = min(u * n_normal, blocks - hs)            # planning uses the continuous relaxation
                pool -= (hs + hn) * BLOCK_BITS
                cost += DISCOUNT ** i * (w['sensitive'] * (n_sensitive - hs) + w['normal'] * (n_normal - hn)
                                         + w['qkd_bit'] * (hs + hn) * BLOCK_BITS + w['hybrid'] * (hs + hn)
                                         + w['switch'] * abs(u - u_prev))
                u_prev = u
            if best is None or cost < best[0]:
                best = (cost, a, b)
    return best[1], dict(cost=round(best[0], 2), plan=[best[1]] * BLOCK + [best[2]] * (horizon - BLOCK),
                         outage_predicted=any(s <= 0 for s in supply), forecast_bits=[round(s) for s in supply])


class Orchestrator:
    def __init__(self, policy='mpc', cap_bytes=8192, forecaster=None, sensitive_policy='standard', reserve=0):
        """sensitive_policy: what a sensitive session gets when no block exists.
        standard  ML-KEM-only key;  high  ML-KEM-only key, recorded as an authorised fallback;
        mandatory no key: the session is queued until a hybrid key can be made."""
        assert sensitive_policy in ('standard', 'high', 'mandatory')
        self.policy, self.cap, self.sensitive_policy = policy, cap_bytes // KEY_BYTES, sensitive_policy
        self.reserve = reserve                       # 'reserve' baseline: blocks kept back for sensitive sessions
        self.forecaster = forecaster                 # robust policy: history -> lower bounds per horizon
        self.blocks = deque()                        # (cycle, 32-byte block), oldest first
        self.partial = b''
        self.history = []
        self.cycle = 0
        self.prev = 0.0
        self.credit = 0.0
        self.dropped = dict(expired=0, quarantined=0, overflow=0, rekey_required=0)
        self.issued = deque(maxlen=4096)             # round of every block handed out, newest last
        self.horizon = HORIZON

    @property
    def pool_bits(self):
        return BLOCK_BITS * len(self.blocks)

    def add(self, key):
        """Cut a trusted round's key into whole blocks; a remainder waits for the next round."""
        buf = self.partial + key
        whole = len(buf) // KEY_BYTES * KEY_BYTES
        for i in range(0, whole, KEY_BYTES):
            self.blocks.append((self.cycle, buf[i:i + KEY_BYTES]))
        self.partial = buf[whole:]
        while len(self.blocks) > self.cap:           # buffer full: drop the oldest
            self.blocks.popleft()
            self.dropped['overflow'] += 1

    def take(self):
        """The oldest block, removed from the pool so it is never reused."""
        cycle, block = self.blocks.popleft()
        self.issued.append(cycle)
        return block

    def quarantine(self, window=QUARANTINE):
        """An attack was detected: drop blocks from the last `window` cycles (and the remainder).
        Sessions that already used a block from that window keep their full ML-KEM secret, so their
        keys fall back to ML-KEM security rather than breaking; they are counted for a rekey."""
        self.dropped['rekey_required'] += sum(1 for c in self.issued if c > self.cycle - window)
        keep = deque(b for b in self.blocks if b[0] <= self.cycle - window)
        self.dropped['quarantined'] += len(self.blocks) - len(keep)
        self.blocks, self.partial = keep, b''

    def expire(self):
        while self.blocks and self.blocks[0][0] < self.cycle - MAX_AGE:
            self.blocks.popleft()
            self.dropped['expired'] += 1

    def step(self, trusted, qber, qkd_key, n_sensitive, n_normal, upper=1.0, reactive=0.0, override=None,
             alarm=False):
        """One control cycle. qkd_key is this round's privacy-amplified key (pooled only if trusted).
        alarm: an attack was detected this cycle (physics check failed, blinding, forged report)."""
        t0 = time.perf_counter()
        self.cycle += 1
        if alarm:
            self.quarantine()
        self.expire()
        if trusted and qkd_key:
            self.add(qkd_key)
        self.history.append(dict(qber=qber, bits=8 * len(qkd_key) if trusted and qkd_key else 0))
        del self.history[:-64]
        info = {}
        if self.policy == 'pqc':
            qrar = 0.0
        elif self.policy in ('fixed', 'qkd', 'reserve'):
            qrar = 1.0
        elif override is not None:
            qrar = override
        elif self.policy == 'reactive':
            qrar = reactive
        else:
            supply = self.forecaster(self.history) if self.policy == 'robust' and self.forecaster \
                else forecast(self.history, self.horizon)
            supply = list(supply) + [supply[-1]] * (self.horizon - len(supply))   # hold the last bound
            qrar, info = plan(self.pool_bits, supply[:self.horizon], n_sensitive, n_normal,
                              upper if trusted else 0.0, self.prev, horizon=self.horizon)
        if self.policy == 'pqc':
            hs = hn = 0
        else:
            hs, hn, self.credit = serve(len(self.blocks), n_sensitive, n_normal, qrar, self.credit)
            if self.policy == 'reserve':             # ordinary sessions only use blocks beyond the reserve
                hn = min(hn, max(0, len(self.blocks) - hs - self.reserve))
        keys = [self.take() for _ in range(hs + hn)]
        self.prev = qrar
        short = n_sensitive - hs                                  # sensitive sessions without a block
        served = n_sensitive + n_normal if self.policy != 'qkd' else hs + hn
        if self.sensitive_policy == 'mandatory' and self.policy != 'qkd':
            served -= short
        return dict(qrar=qrar, hybrid_sensitive=hs, hybrid_normal=hn, keys=keys, served=served,
                    queued_sensitive=short if self.sensitive_policy == 'mandatory' else 0,
                    authorised_fallback=short if self.sensitive_policy == 'high' else 0,
                    pool_bits=self.pool_bits, decide_ms=(time.perf_counter() - t0) * 1e3, mpc=info,
                    dropped=dict(self.dropped))


if __name__ == '__main__':
    # Hard rules hold for every policy: sensitive first, never past the pool, no block reused.
    o = Orchestrator('mpc')
    d = o.step(True, 0.01, bytes(range(96)), 2, 8)
    assert d['hybrid_sensitive'] == 2 and d['hybrid_sensitive'] + d['hybrid_normal'] <= 3
    assert len(set(d['keys'])) == len(d['keys']) and o.pool_bits == 96 * 8 - 256 * len(d['keys'])
    # Quarantine drops recent blocks; expiry drops old ones.
    o = Orchestrator('pqc')
    for i in range(10):
        o.step(True, 0.01, bytes(64), 0, 0)
    o.step(False, 0.3, b'', 0, 0, alarm=True)
    assert len(o.blocks) == 2 * 6 and o.dropped['quarantined'] == 2 * 4
    o.cycle += MAX_AGE + 20
    o.expire()
    assert not o.blocks
    # A falling key yield makes the MPC hold key back for sensitive sessions.
    o = Orchestrator('mpc', cap_bytes=10**6)
    for i in range(10):
        o.step(True, 0.01, bytes(96), 1, 8)
    calm = o.step(True, 0.01, bytes(96), 1, 8)['qrar']
    o2 = Orchestrator('mpc', cap_bytes=10**6)
    for i in range(10):
        o2.step(True, 0.01 + 0.006 * i, bytes(96 - 6 * i), 1, 8)     # key yield falling towards zero
    assert o2.step(True, 0.07, bytes(30), 1, 8)['qrar'] < calm
    assert Orchestrator('pqc').step(True, 0.01, bytes(64), 1, 1)['keys'] == []
    d = Orchestrator('fixed', sensitive_policy='mandatory').step(False, 0.2, b'', 2, 3)
    assert d['queued_sensitive'] == 2 and d['served'] == 3              # no block: sensitive sessions wait
    print('ok')
