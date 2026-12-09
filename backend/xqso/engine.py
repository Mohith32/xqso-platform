"""Hub orchestrator: the live simulation loop and the decision services.

tick()    one control cycle: BB84 -> ML-KEM -> QPCV -> KBR -> mix -> OQSI ->
          XAISA, emitting events on every state change.
decide()  configuration for a file from metadata only (size, sensitivity);
          device agents run the encryption itself (agent.py).

Since the zero-knowledge split the hub holds no user keys: messaging and file
encryption run in the device agents, and zk.py keeps the public directory,
revocations, ciphertext relay and envelopes.
"""

import base64
import hashlib
import hmac
import json
import math
import os
import random
import threading
import time
import uuid
from collections import deque

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import defense, incidents, kbr, mac, mixer, orchestrator, oqsi, pqc, qkd, xaisa, yieldcast
from .store import Store, canonical

WORKLOAD = (2, 8)    # sessions keyed per cycle: (sensitive, ordinary); the dashboard shows the first key

b64 = lambda b: base64.b64encode(b).decode()


def readable(name):
    return name.replace('_', ' ').capitalize().replace('qkd', 'QKD')
unb64 = base64.b64decode

SCENARIOS = {
    'clean': dict(label='Clean metro link', distance_km=10, noise=0.01, eve=0.0, threat=0,
                  cpu_base=35, battery=90, spoof=False),
    'longhaul': dict(label='Long-haul fibre', distance_km=90, noise=0.03, eve=0.0, threat=0,
                     cpu_base=35, battery=90, spoof=False),
    'tap': dict(label='Partial fibre tap', distance_km=10, noise=0.01, eve=0.3, threat=1,
                cpu_base=35, battery=90, spoof=False),
    'eavesdropper': dict(label='Full intercept-resend', distance_km=10, noise=0.01, eve=1.0,
                         threat=1, cpu_base=35, battery=90, spoof=False),
    'stressed': dict(label='Device under load', distance_km=10, noise=0.01, eve=0.0, threat=0,
                     cpu_base=92, battery=15, spoof=False),
    'threat': dict(label='Threat elevated', distance_km=10, noise=0.01, eve=0.0, threat=2,
                   cpu_base=35, battery=90, spoof=False),
    'spoof': dict(label='Spoofed telemetry', distance_km=10, noise=0.01, eve=1.0, threat=1,
                  cpu_base=35, battery=90, spoof=True),
}



class Engine:
    def __init__(self, data_dir, log=print):
        self.log = log
        self.store = Store(data_dir)
        self.lock = threading.RLock()
        self._load_identity()
        self.advisor = xaisa.Advisor(log)
        self.params = dict(SCENARIOS['clean'], scenario='clean', sensitivity=4, file_size_mb=5.0,
                           user_trust=3, compliance=True, latency_budget_ms=200,
                           migration_month=10, velocity=1.0, kem='ML-KEM-768', auto_device=True,
                           path='primary', blind=False, latency_scale=1.0)
        self.device = dict(cpu=35.0, memory=45.0, latency_ms=18.0)
        self.override = None
        fc = yieldcast.Forecaster(log) if (yieldcast.DIR / 'meta.json').exists() else None
        self.orch = orchestrator.Orchestrator('robust' if fc else 'mpc', forecaster=fc)
        self.history = deque(maxlen=240)
        self.transitions = deque(maxlen=100)
        self.latest = None
        self.prev = {}
        self.tick_n = 0
        self.listeners = []                  # callables(event dict)
        self.tamper_backup = None
        self.migration = mac.simulate(velocity=1.0)
        self.faults = {}                     # injected by incident drills
        self.scheduled = []                  # (due_tick, fn, message)
        self.incident = None
        self.incident_history = deque(maxlen=50)
        self.feature_log = deque(maxlen=120)        # live advisor inputs, for drift monitoring
        self.advisor_frozen = False
        self.advisor_offline = False                # REL-04: operator-simulated outage
        self.retraining = None                      # FR-XAI-06: last verified retrain result
        self.policy_no_classical = False
        # SC-02: any change to conditions re-blends at once and wakes the control loop.
        self.wake = threading.Event()
        self.adaptations = deque(maxlen=200)
        self.cond_version = 0                      # bumped on every change to conditions
        bf = self.store.dir / 'oqsi_weights.json'
        self.oqsi_bias = oqsi.check_bias(json.loads(bf.read_text())) if bf.exists() else dict(oqsi.DEFAULT_BIAS)
        self.blocked_sources = set()                # network sources dropped at the gateway
        self.zk = None                              # ZKHub, attached by the API layer
        # Signed device telemetry: the device agent signs every report with its own
        # ML-DSA key; the engine only accepts reports that verify against the
        # enrolled key, carry a higher counter than the last one and are fresh.
        self.telemetry_signer = pqc.Signer('ML-DSA-65')
        self.telemetry_pk = self.telemetry_signer.pk
        self.telemetry_counter = 0
        self.telemetry_seen = 0
        self.telemetry_log = deque(maxlen=50)        # last received reports (genuine and forged)
        self.telemetry_stats = dict(accepted=0, rejected=0, forged_accepted=0)

    # ------------------------------------------------------------ identity
    def _load_identity(self):
        """Long-lived keys, wrapped under the master key (SEC-01)."""
        f = self.store.dir / 'identity.bin'
        ident = json.loads(self.store.unwrap(f.read_bytes(), 'identity')) if f.exists() else {}
        legacy_pks = [unb64(k) for k in ident.get('legacy_dsa_pks', [])]
        self.kem_legacy_dk = unb64(ident['kem_legacy_dk']) if ident.get('kem_legacy_dk') else None
        changed = not ident

        if ident.get('dsa_seed'):
            self.signer = pqc.Signer('ML-DSA-65', unb64(ident['dsa_seed']), legacy_pks)
        else:
            # First run, or keys from the pure-Python era: start an OpenSSL identity and
            # keep the old public key so earlier signatures still verify.
            if ident.get('dsa_pk'):
                legacy_pks.append(unb64(ident['dsa_pk']))
                self.log('engine: moving the ML-DSA identity to OpenSSL (old key kept for verification)')
            self.signer = pqc.Signer('ML-DSA-65', legacy_pks=legacy_pks)
            changed = True

        self.zk_wiped = bool(ident.get('zk_wiped'))
        if self.zk_wiped:
            self.kem_ek = self.kem_dk = self.kem_legacy_dk = None
        elif ident.get('kem_dk') and len(unb64(ident['kem_dk'])) == pqc.KEM_SEED:
            self.kem_ek, self.kem_dk = unb64(ident['kem_ek']), unb64(ident['kem_dk'])
        else:
            if ident.get('kem_dk'):
                self.kem_legacy_dk = unb64(ident['kem_dk'])      # decrypts files made before the switch
            self.kem_ek, self.kem_dk = pqc.keygen('ML-KEM-768')
            changed = True

        if self.zk_wiped:
            self.rsa = None
        elif ident.get('rsa'):
            self.rsa = serialization.load_pem_private_key(ident['rsa'].encode(), None)
        else:
            self.log('engine: generating ML-DSA-65, ML-KEM-768 and RSA-4096 identities (first run)')
            self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        if changed:
            self._save_identity()

    def _save_identity(self):
        pem = self.rsa.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()).decode() if self.rsa else None
        ident = dict(dsa_seed=b64(self.signer.seed), dsa_pk=b64(self.signer.pk),
                     legacy_dsa_pks=[b64(k) for k in self.signer.legacy_pks],
                     kem_ek=b64(self.kem_ek) if self.kem_ek else None,
                     kem_dk=b64(self.kem_dk) if self.kem_dk else None,
                     kem_legacy_dk=b64(self.kem_legacy_dk) if self.kem_legacy_dk else None, rsa=pem,
                     zk_wiped=self.zk_wiped)
        (self.store.dir / 'identity.bin').write_bytes(self.store.wrap(json.dumps(ident).encode(), 'identity'))

    def identity_fields(self):
        return dict(kem_dk=bool(self.kem_dk), kem_legacy_dk=bool(self.kem_legacy_dk), rsa=bool(self.rsa))

    def wipe_file_keys(self):
        """After migration: delete every key that let the hub decrypt files."""
        self.kem_ek = self.kem_dk = self.kem_legacy_dk = self.rsa = None
        self.zk_wiped = True
        self._save_identity()
        self.store.clear_keystore()

    # --------------------------------------------------------------- events
    def emit(self, kind, severity, message, snapshot=None):
        ev = self.store.event(kind, severity, message, snapshot)
        for fn in list(self.listeners):
            fn(dict(type='event', event=ev))
        return ev

    # ------------------------------------------------------------- controls
    def set_params(self, **kw):
        with self.lock:
            if 'velocity' in kw and kw['velocity'] != self.params['velocity']:
                self.migration = mac.simulate(velocity=float(kw['velocity']))
            self.params.update({k: v for k, v in kw.items() if k in self.params})
            self.params['scenario'] = kw.get('scenario', 'custom')
        self.adapt('conditions changed')
        return self.params

    def set_scenario(self, name):
        s = SCENARIOS[name]
        self.set_params(**{k: v for k, v in s.items() if k != 'label'}, scenario=name)
        self.emit('scenario', 'info', f'Scenario changed to "{s["label"]}"')
        return self.params

    def set_override(self, value):
        self.override = None if value is None else float(value)
        msg = 'Manual KBR override cleared' if value is None else f'Manual KBR override set to {float(value):.0%}'
        self.emit('override', 'warning', msg)
        self.adapt('manual override')

    # ------------------------------------------------------- fast adaptation (SC-02)
    def adapt(self, reason):
        """Re-blend now from the last trusted channel readings and the new conditions, then
        wake the control loop so a fresh BB84 round measures the channel right away."""
        self.cond_version += 1
        t0 = time.perf_counter()
        live = self.latest
        if live:
            p, d, q = self.effective_params(), self.device, live['qkd']
            trusted = live['qpcv']['valid'] and not q['aborted']
            k = kbr.compute(q['qber'], q['key_rate_bps'], p['threat'], d['cpu'], p['battery'], d['latency_ms'],
                            p['latency_budget_ms'], aborted=not trusted, override=self.override)
            ms_ = (time.perf_counter() - t0) * 1e3
            with self.lock:
                before = live['kbr']['kbr']
                # The new envelope applies at once: the allocation ratio can only drop to fit the band.
                k = {**live['kbr'], **k, 'reactive': k['kbr'], 'kbr': min(before, k['band'][1]) if trusted else 0.0}
                live['kbr'] = k
            rec = dict(ts=time.time(), reason=reason, ms=ms_, kbr_before=before, kbr_after=k['kbr'],
                       state=k['state'])
            self.adaptations.append(rec)
            for fn in list(self.listeners):
                fn(dict(type='kbr', kbr=k, adaptation=rec))
        self.wake.set()

    def adaptation_stats(self):
        ms_ = sorted(a['ms'] for a in self.adaptations)
        if not ms_:
            return dict(count=0)
        return dict(count=len(ms_), median_ms=ms_[len(ms_) // 2], max_ms=ms_[-1],
                    within_500ms=sum(m < 500 for m in ms_) / len(ms_), recent=list(self.adaptations)[-10:])

    # ------------------------------------------------------- score weighting (FR-OQSI-04)
    def set_oqsi_bias(self, bias, actor='operator'):
        new = oqsi.check_bias(bias)
        old, self.oqsi_bias = self.oqsi_bias, new
        (self.store.dir / 'oqsi_weights.json').write_text(json.dumps(new))
        audit = self.store.audit('config', dict(setting='oqsi_weights', old=old, new=new, actor=actor), self.signer)
        self.emit('config', 'info', 'Security score weighting changed: ' +
                  ', '.join(f'{k} x{v:g}' for k, v in new.items()))
        self.wake.set()
        return dict(weights=new, audit=audit)

    # ------------------------------------------------------- advisor with a safety net (REL-04)
    SIGNED_FIELDS = ('recommendation', 'probabilities', 'shap_values', 'base_value', 'features', 'model_version',
                     'source', 'signed_at')

    def explain(self, feats):
        """FR-XAI-03: every explanation, live, what-if or for a file, is signed with ML-DSA-65."""
        e = self._explain(feats)
        e['source'] = e.get('source', 'model')
        e['signed_at'] = time.time()
        body = canonical({k: e[k] for k in self.SIGNED_FIELDS})
        e['signature'] = dict(alg='ML-DSA-65', sha3=hashlib.sha3_256(body).hexdigest(),
                              sig=b64(self.signer.sign(body)[0]))
        return e

    def verify_explanation(self, e):
        try:
            body = canonical({k: e[k] for k in self.SIGNED_FIELDS})
            ok = self.signer.verify(body, unb64(e['signature']['sig']))
        except (KeyError, TypeError, ValueError):
            ok = False
        return dict(valid=ok, sha3=hashlib.sha3_256(body).hexdigest() if ok else None)

    def _explain(self, feats):
        """The advisor's explanation, or, when it is offline or fails, the written policy's
        decision. Encryption never waits on the AI."""
        if not self.advisor_offline:
            try:
                e = self.advisor.explain(feats)
                if e.get('abstain'):                     # conformal set is not a single answer
                    label = xaisa.CLASSES[int(xaisa.policy(xaisa.vector(feats))[0])]
                    e.update(model_recommendation=e['recommendation'], recommendation=label,
                             config=xaisa.CONFIGS[label], source='policy',
                             narrative=(f'The advisor was not sure enough (it could not rule out '
                                        f'{" or ".join(s.replace("_", " ").lower() for s in e["prediction_set"])}), '
                                        f'so the written policy chose {label.replace("_", " ").lower()}. '
                                        'The model reasons are kept below for review.'))
                return e
            except Exception as e:                       # a broken model must not stop encryption
                self.log(f'advisor failed, using the written policy: {e!r}')
        cls = int(xaisa.policy(xaisa.vector(feats))[0])
        label = xaisa.CLASSES[cls]
        why = 'it is offline' if self.advisor_offline else 'it failed'
        return dict(recommendation=label, config=xaisa.CONFIGS[label], confidence=None, probabilities={},
                    shap_values={}, base_value=0.0, reasons=[], source='policy',
                    narrative=(f'The AI advisor is unavailable ({why}), so the written policy chose '
                               f'{label.replace("_", " ").lower()} from the same inputs.'),
                    ensemble=dict(votes=[], agreement=None), consistency_flags=[], escalate=True,
                    features={k: float(feats[k]) for k in xaisa.FEATURES}, model_version='written-policy')

    def set_advisor_offline(self, offline):
        self.advisor_offline = bool(offline)
        self.emit('advisor', 'warning' if offline else 'info',
                  'AI advisor taken offline: decisions use the written policy' if offline
                  else 'AI advisor back online')
        self.wake.set()

    # ------------------------------------------------------- verified retraining (FR-XAI-06)
    def retrain(self, **kw):
        r = xaisa.retrain_verified(self.advisor, log=self.log, **kw)
        adv = r.pop('advisor')
        if r['promoted']:
            self.advisor = adv
        self.retraining = dict(r, ts=time.time())
        r['audit'] = self.store.audit('retrain', dict(promoted=r['promoted'], seed=r['seed'],
                                                       candidate=r['candidate_version'],
                                                       checks=[(c['label'], c['ok'], c['value']) for c in r['checks']]),
                                      self.signer)
        self.emit('advisor', 'info' if r['promoted'] else 'warning',
                  f'Retrained advisor {"promoted" if r["promoted"] else "rejected; the live model stays"} '
                  f'({sum(c["ok"] for c in r["checks"])}/{len(r["checks"])} checks passed)')
        return r

    # ------------------------------------------------------- live migration rollback (FR-MAC-04)
    def rollback_phase(self, actor='operator'):
        t0 = time.perf_counter()
        rows = self.migration['rows']
        m = min(int(self.params['migration_month']), len(rows) - 1)
        cur = rows[m]['phase']
        order = mac.PHASES
        if order.index(cur) == 0:
            raise ValueError('The migration is already in the classical phase; there is nothing to roll back.')
        target_phase = order[order.index(cur) - 1]
        target = max(r['month'] for r in rows[:m + 1] if r['phase'] == target_phase)
        with self.lock:
            self.params['migration_month'] = target
        ms_ = (time.perf_counter() - t0) * 1e3
        audit = self.store.audit('rollback', dict(from_month=m, from_phase=cur, to_month=target,
                                                  to_phase=target_phase, ms=ms_, actor=actor), self.signer)
        self.emit('migration', 'warning', f'Migration rolled back from {cur.lower().replace("_", "-")} (month {m}) '
                                         f'to {target_phase.lower().replace("_", "-")} (month {target})')
        self.adapt('migration rolled back')
        return dict(from_month=m, from_phase=cur, to_month=target, to_phase=target_phase, ms=ms_, audit=audit)

    def effective_params(self):
        """Operator settings, then the active fibre route, then injected faults."""
        p = dict(self.params)
        if p['path'] == 'backup':
            p.update(incidents.BACKUP_LINK)
        for fault in self.faults.values():
            if fault.get('path') not in (None, p['path']):
                continue
            p.update(fault.get('set', {}))
            for k, v in fault.get('add', {}).items():
                p[k] = p[k] + v
        return p

    # ------------------------------------------------------------ telemetry
    def _sign_report(self, signer, report):
        body = canonical(report)
        return dict(report=report, body=body, sig=signer.sign(body)[0])

    def verify_report(self, msg):
        """Accept a telemetry report only if it is signed by the enrolled device key,
        newer than the last accepted one, and fresh. Returns (ok, reason)."""
        r = msg['report']
        if not self.telemetry_signer.verify(msg['body'], msg['sig'], pk=self.telemetry_pk):
            return False, 'signature does not verify against the enrolled device key'
        if r['counter'] <= self.telemetry_seen:
            return False, f'replayed report (counter {r["counter"]} already seen)'
        if abs(time.time() - r['ts']) > 5:
            return False, 'stale report (timestamp outside the 5 s window)'
        return True, None

    def _receive_telemetry(self, p):
        """The device agent reports its state; forged reports may arrive too."""
        self.telemetry_counter += 1
        genuine = dict(device='edge-node-1', counter=self.telemetry_counter, ts=time.time(),
                       cpu=round(self.device['cpu'], 2), memory=round(self.device['memory'], 2),
                       latency_ms=round(self.device['latency_ms'], 2), battery=p['battery'])
        inbox = [dict(self._sign_report(self.telemetry_signer, genuine), origin='device', source='10.0.0.21')]
        forge = self.faults.get('telemetry_forgery')
        if forge and forge['source'] not in self.blocked_sources:
            inbox.append(forge['make'](self, genuine))
        used = None
        for msg in inbox:
            ok, reason = self.verify_report(msg)
            entry = dict(ts=time.time(), tick=self.tick_n, origin=msg['origin'], source=msg['source'], accepted=ok, reason=reason,
                         counter=msg['report']['counter'], cpu=msg['report']['cpu'], battery=msg['report']['battery'])
            self.telemetry_log.append(entry)
            if ok:
                self.telemetry_seen = msg['report']['counter']
                self.telemetry_stats['accepted'] += 1
                self.telemetry_stats['forged_accepted'] += msg['origin'] != 'device'
                used = msg['report']
            else:
                self.telemetry_stats['rejected'] += 1
        if used is None:                                  # nothing verified: keep the last known state
            return dict(self.device)
        return dict(cpu=used['cpu'], memory=used['memory'], latency_ms=used['latency_ms'])

    def schedule(self, cycles, fn, message):
        self.scheduled.append((self.tick_n + cycles, fn, message))

    def migration_phase(self):
        m = min(int(self.params['migration_month']), len(self.migration['rows']) - 1)
        return xaisa.PHASES.index(self.migration['rows'][m]['phase'].lower().replace('_', '-'))

    # --------------------------------------------------------------- device
    def _walk_device(self, p):
        d = self.device
        if p['auto_device']:
            d['cpu'] = min(100, max(2, d['cpu'] + 0.35 * (p['cpu_base'] - d['cpu']) + random.gauss(0, 3)))
            d['memory'] = min(98, max(5, d['memory'] + 0.2 * (40 + p['cpu_base'] * 0.3 - d['memory']) + random.gauss(0, 2)))
            d['latency_ms'] = max(2, 12 + p['distance_km'] * 0.08 + random.gauss(0, 3))
        else:
            d['cpu'] = p['cpu_base']

    def features(self, q, file_size_mb=None, sensitivity=None):
        p = self.params
        return dict(
            qber_normalized=min(q['qber'] / xaisa.QBER_SCALE, 1.0),
            key_rate_log=math.log10(q['key_rate_bps'] + 1),
            channel_loss_db=q['loss_db'],
            device_cpu_percent=self.device['cpu'],
            device_memory_percent=self.device['memory'],
            file_size_mb=file_size_mb if file_size_mb is not None else p['file_size_mb'],
            data_sensitivity_level=sensitivity or p['sensitivity'],
            threat_level_encoded=p['threat'],
            network_latency_ms=self.device['latency_ms'] * self.effective_params()['latency_scale'],
            migration_phase=self.migration_phase(),
            user_trust_level=p['user_trust'],
            compliance_required=int(bool(p['compliance'])),
        )

    # ----------------------------------------------------------------- tick
    def tick(self):
        with self.lock:
            v0 = self.cond_version
            p = self.effective_params()
            self._walk_device(p)
            d = self._receive_telemetry(p)
        t0 = time.perf_counter()

        ka, kb, q = qkd.run(n=4096, distance_km=p['distance_km'], noise=p['noise'], eve=p['eve'],
                            blind=p['blind'])
        secret, kem = pqc.exchange(p['kem'])

        reported = dict(qber=q['qber'], key_rate_bps=q['key_rate_bps'])
        if p['spoof']:                               # attacker owns the sensor feed
            reported = dict(qber=0.015, key_rate_bps=850e3)
        valid, findings, trusted = defense.qpcv(reported, q, p['distance_km'])

        # Containment: QKD material is only used if the round succeeded AND the
        # physics check passed (catches spoofed sensors and detector blinding).
        qkd_trusted = not q['aborted'] and valid
        k = kbr.compute(trusted['qber'], trusted['key_rate_bps'], p['threat'], d['cpu'], p['battery'],
                        d['latency_ms'], p['latency_budget_ms'], aborted=not qkd_trusted, override=self.override)
        # The state machine is the safety envelope (state, band); the MPC picks the allocation
        # ratio inside it and the pool hands out whole, never-reused 32-byte QKD blocks.
        n_s, n_n = WORKLOAD
        attack = not valid or (q['aborted'] and q['qber'] > qkd.QBER_ABORT)   # quarantine recent pool blocks
        dec = self.orch.step(qkd_trusted, trusted['qber'], ka, n_s, n_n,
                             upper=k['band'][1], reactive=k['kbr'], alarm=attack,
                             override=k['kbr'] if k['source'] == 'manual override' else None)
        k = {**k, 'reactive': k['kbr'], 'kbr': dec['qrar'] if qkd_trusted else 0.0, 'pool_bits': dec['pool_bits'],
             'mpc': dec['mpc'], 'decide_ms': dec['decide_ms'],
             'sessions': dict(sensitive=n_s, normal=n_n, hybrid_sensitive=dec['hybrid_sensitive'],
                              hybrid_normal=dec['hybrid_normal']), 'pool_dropped': dec['dropped'],
             'policy': self.orch.policy}
        # Every session gets its own ML-KEM encapsulation and its own context; blocks go to the
        # sensitive sessions first, then to the ordinary ones the allocation chose.
        blocks = iter(dec['keys'])
        hybrid = set(range(dec['hybrid_sensitive'])) | set(range(n_s, n_s + dec['hybrid_normal']))
        keys = [mixer.blend(next(blocks) if i in hybrid else None, secret if i == 0 else pqc.exchange(p['kem'])[0],
                            1.0, ctx=mixer.context('cycle', self.tick_n, i)) for i in range(n_s + n_n)]
        key, n_qkd, _ = keys[0]                      # the dashboard shows the first (sensitive) session
        ikm_sources = ['pqc'] * mixer.KEY_LEN + ['qkd'] * n_qkd   # HKDF input, not the output key
        fingerprint = hashlib.sha3_256(key).hexdigest()[:16]
        key_hex = key.hex()
        del key, keys, ka, kb, secret                # SAF-KBR-02/03: ephemeral

        ctx = dict(cpu=d['cpu'], threat=p['threat'], sensitivity=p['sensitivity'])
        o = oqsi.compute(dict(q, **trusted, aborted=not qkd_trusted), kem, ctx, self.oqsi_bias)
        feats = self.features(dict(q, **trusted))
        e = self.explain(feats)
        if self.advisor_frozen:
            e['escalate'] = True
            e['consistency_flags'] = e['consistency_flags'] + ['Advisor frozen by the operator: '
                                                               'every decision needs a person.']
        self.feature_log.append(feats)

        snap = dict(
            ts=time.time(), tick=self.tick_n, params=dict(self.params), effective=p, device=d,
            faults=sorted(self.faults),
            telemetry=dict(signed=True, verified=self.telemetry_log[-1]['accepted'] if self.telemetry_log else None,
                           **self.telemetry_stats),
            qkd={k_: v for k_, v in q.items()}, pqc=kem,
            qpcv=dict(valid=valid, findings=findings, reported=reported),
            kbr=k, key=dict(sources=ikm_sources, n_qkd=n_qkd, hex=key_hex, fingerprint=fingerprint),
            oqsi=o, advisor=e, override=self.override,
            tick_ms=(time.perf_counter() - t0) * 1e3,
        )
        self._events(snap)
        self._drill_cycle(snap)
        self._incident_tick(snap)
        snap['incident'] = self.incident_view(self.incident)
        with self.lock:
            if self.cond_version != v0:            # conditions changed mid-cycle: never publish a stale blend
                p2 = self.effective_params()
                env = kbr.compute(trusted['qber'], trusted['key_rate_bps'], p2['threat'], self.device['cpu'],
                                  p2['battery'], self.device['latency_ms'], p2['latency_budget_ms'],
                                  aborted=not qkd_trusted, override=self.override)
                k = snap['kbr'] = {**k, **env, 'reactive': env['kbr'],
                                   'kbr': min(k['kbr'], env['band'][1]) if qkd_trusted else 0.0}
            self.latest = snap
            self.history.append(dict(ts=snap['ts'], oqsi=o['score'], kbr=k['kbr'], qber=q['qber'],
                                     key_rate=q['key_rate_bps'], state=k['state'], cpu=d['cpu'],
                                     rec=e['recommendation'], aborted=q['aborted']))
            self.tick_n += 1
        self.store.tick(snap)
        if self.tick_n % 500 == 0:
            self.store.prune()
        return snap

    def _events(self, s):
        prev = self.prev
        k, o, e, q = s['kbr'], s['oqsi'], s['advisor'], s['qkd']
        if prev.get('state') and prev['state'] != k['state']:
            sev = 'critical' if k['state'] == 'CRITICAL_QKD' else 'warning' if k['state'] != 'NORMAL' else 'info'
            snap = dict(qber=q['qber'], key_rate=q['key_rate_bps'], cpu=s['device']['cpu'],
                        threat=s['params']['threat'], kbr=k['kbr'])
            self.transitions.appendleft(dict(ts=s['ts'], frm=prev['state'], to=k['state'], kbr=k['kbr'], snapshot=snap))
            self.emit('kbr', sev, f'KBR moved from {readable(prev["state"])} to {readable(k["state"])}: {k["action"][0].lower() + k["action"][1:]}', snap)   # FR-KBR-03
        if prev.get('band') and prev['band'] != o['band']:
            worse = o['score'] < prev['oqsi']
            self.emit('oqsi', 'warning' if worse else 'info',
                      f'OQSI {"fell" if worse else "rose"} to {o["score"]:.0f} ({o["band"].lower()})')  # FR-OQSI-02
        if q['aborted'] and not prev.get('aborted'):
            self.emit('qkd', 'critical', q['reason'])
        if not s['qpcv']['valid'] and prev.get('qpcv_valid', True):
            self.emit('qpcv', 'critical', 'Telemetry rejected: ' + s['qpcv']['findings'][0])
        # Debounce: near a class boundary the advisor can alternate every
        # cycle; record a change only once it holds for two cycles in a row.
        logged = prev.get('logged_rec')
        if e['recommendation'] != logged and (logged is None or prev.get('rec') == e['recommendation']):
            logged = e['recommendation']
            a = self.store.audit('explanation', dict(
                recommendation=e['recommendation'], confidence=e['confidence'],
                shap_values=e['shap_values'], narrative=e['narrative'], features=e['features'],
                model_version=e['model_version'], timestamp=s['ts']), self.signer)
            e['audit'] = a
            if prev.get('logged_rec'):
                self.emit('advisor', 'info', f'Advisor now recommends {readable(e["recommendation"]).lower()}')
        if e['escalate'] and not prev.get('escalate'):
            why = e['consistency_flags'][0] if e['consistency_flags'] else \
                f'ensemble agreement only {e["ensemble"]["agreement"]:.0%}'
            self.emit('advisor', 'warning', f'Decision escalated for human review: {why}')
        self.prev = dict(state=k['state'], band=o['band'], oqsi=o['score'], aborted=q['aborted'],
                         qpcv_valid=s['qpcv']['valid'], rec=e['recommendation'], logged_rec=logged,
                         escalate=e['escalate'])

    # ------------------------------------------------------- decisions
    def decide(self, size_mb, sensitivity, config=None):
        """Configuration for a file, from metadata only. The agent never sends content."""
        live = self.latest or self.tick()
        exp = self.explain(self.features(live['qkd'], size_mb, sensitivity))
        chosen = config or exp['recommendation']
        overridden = config is not None and config != exp['recommendation']
        policy_note = None
        chosen, blocked = xaisa.guard(chosen, sensitivity, explicit=config is not None)
        if blocked:
            policy_note = 'Classical is never executed automatically for restricted or critical data; upgraded to post-quantum'
        if chosen == 'CLASSICAL' and self.policy_no_classical:
            chosen, policy_note = 'POST_QUANTUM', 'Classical encryption is blocked by policy; upgraded to post-quantum'
        elif chosen == 'CLASSICAL' and config is None and self.feature_log:
            # Downgrade protection: if classical only wins because the channel got worse,
            # refuse it. A worse channel should mean more PQC, never less crypto.
            recent = list(self.feature_log)[-40:]
            best = dict(exp['features'], qber_normalized=min(f['qber_normalized'] for f in recent),
                        key_rate_log=max(f['key_rate_log'] for f in recent))
            if self.explain(best)['recommendation'] != 'CLASSICAL':
                chosen, policy_note = 'POST_QUANTUM', ('Downgrade protection: classical was chosen only because the '
                                                       'channel degraded; upgraded to post-quantum')
        p, d = self.effective_params(), self.device
        q = live['qkd']
        k = kbr.compute(q['qber'], q['key_rate_bps'], p['threat'], d['cpu'], p['battery'], d['latency_ms'],
                        p['latency_budget_ms'], aborted=q['aborted'] or not live['qpcv']['valid'],
                        override=self.override)
        target = {'CLASSICAL': 0.0, 'POST_QUANTUM': 0.0, 'QUANTUM_HYBRID': k['kbr'],
                  'MAXIMUM_QUANTUM': max(k['kbr'], 0.80) if k['kbr'] > 0 else 0.0}[chosen]
        return dict(config=chosen, overridden=overridden, policy_note=policy_note, explanation=exp,
                    kbr_target=target, state=k['state'],
                    channel=dict(distance_km=p['distance_km'], noise=p['noise'], eve=p['eve'], blind=p['blind']))

    def channel(self):
        """What a device's QKD hardware would face right now (physics, not keys)."""
        p = self.effective_params()
        live = self.latest
        ok = live and not live['qkd']['aborted'] and live['qpcv']['valid']
        return dict(distance_km=p['distance_km'], noise=p['noise'], eve=p['eve'], blind=p['blind'],
                    kbr=live['kbr']['kbr'] if ok else 0.0)

    def decrypt_legacy(self, fid):
        """Files encrypted before the zero-knowledge split, with the hub's old keys. Used once,
        by ZKHub.migrate_legacy, after which those keys are deleted."""
        if self.zk_wiped:
            raise PermissionError('The hub no longer holds any file keys.')
        info, raw = self.store.file_get(fid)
        if info is None:
            raise KeyError(fid)
        env = json.loads(raw)
        h = env['header']
        nonce, ct, sig = unb64(env['nonce']), unb64(env['ct']), unb64(env['sig'])
        aad = canonical(h)
        checks = []
        t = time.perf_counter()
        ok = self.signer.verify(hashlib.sha3_256(aad + nonce + ct).digest(), sig)
        checks.append(dict(label='ML-DSA-65 signature', ok=ok, ms=(time.perf_counter() - t) * 1e3))
        if not ok:
            raise ValueError('Signature check failed: the envelope was modified')
        if h['config'] == 'CLASSICAL':
            key = self.rsa.decrypt(unb64(h['rsa_wrapped']), padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
            checks.append(dict(label='RSA-4096 unwrap', ok=True, ms=0))
        else:
            # Files made before the OpenSSL switch name no key; they use the legacy private key.
            current = h.get('kem_key') == hashlib.sha3_256(self.kem_ek).hexdigest()[:16]
            dk = self.kem_dk if current or self.kem_legacy_dk is None else self.kem_legacy_dk
            secret, ms = pqc.decaps(dk, unb64(h['kem_ct']))
            checks.append(dict(label='ML-KEM-768 decapsulation', ok=True, ms=ms))
            qkd_key = self.store.key_get(h['qkd_key_id']) if h['n_qkd'] else None
            if h['n_qkd']:
                checks.append(dict(label='QKD key from receiver buffer', ok=qkd_key is not None, ms=0))
            key, _, _ = mixer.blend(qkd_key, secret, h['n_qkd'] / 32, salt=unb64(h['salt']), kdf=h.get('kdf', 2))
        data = AESGCM(key).decrypt(nonce, ct, aad)
        intact = hashlib.sha3_256(data).hexdigest() == h['sha3']
        checks.append(dict(label='AES-256-GCM tag and SHA3 digest', ok=intact, ms=0))
        self.store.audit('decrypt', dict(file=fid, name=h['name'], ok=intact), self.signer)   # SEC-08
        return h['name'], data, checks

    # ------------------------------------------------------------ incidents
    def start_incident(self, kind):
        spec = incidents.CATALOGUE[kind]
        if self.zk:
            self.zk.require_drill_consent(kind)
        with self.lock:
            if self.incident and self.incident['status'] not in ('resolved', 'closed'):
                raise ValueError(f'Finish the open drill "{self.incident["title"]}" first.')
            # Every drill starts from the same clean baseline so results compare.
            self.faults.clear()
            self.scheduled.clear()
            self.override = None
            self.params.update({k: v for k, v in SCENARIOS['clean'].items() if k != 'label'},
                               scenario='clean', path='primary')
            self.params.update(spec.get('baseline', {}))
            self.advisor_frozen = False
            inc = dict(id=uuid.uuid4().hex[:8], kind=kind, title=spec['title'], severity=spec['severity'],
                       status='open', started=time.time(), tick_started=self.tick_n, detected_at=None,
                       tick_detected=None, resolved_at=None, timeline=[], actions_taken=[], criteria=[],
                       good_cycles=0, state={})
        note = spec['inject'](self, inc)                 # may train a model: outside the lock
        with self.lock:
            self.incident = inc
            self._log(inc, 'injected', note)
        self.emit('incident', 'warning', f'Drill started: {spec["title"]}')
        return self.incident_view(inc)

    def incident_action(self, incident_id, action_id):
        inc = self.incident
        if not inc or inc['id'] != incident_id or inc['status'] in ('resolved', 'closed'):
            raise ValueError('That drill is not open.')
        spec = incidents.CATALOGUE[inc['kind']]
        action = next((a for a in spec['actions'] if a['id'] == action_id), None)
        if action is None:
            raise ValueError(f'Unknown action "{action_id}".')
        msg = action['run'](self, inc)                   # may retrain: outside the lock
        with self.lock:
            inc['actions_taken'].append(dict(id=action_id, label=action['label'], kind=action['kind'],
                                             ts=time.time(), tick=self.tick_n))
            self._log(inc, 'action', f'{action["label"]}. {msg}')
            if action['kind'] == 'fix' and inc['status'] in ('open', 'detected'):
                inc['status'] = 'mitigating'
            inc['good_cycles'] = 0
        self.emit('incident', 'info', f'{action["label"]} ({inc["title"]})')
        return self.incident_view(inc)

    def close_incident(self, incident_id):
        inc = self.incident
        if not inc or inc['id'] != incident_id:
            raise ValueError('That drill is not open.')
        with self.lock:
            if inc['status'] not in ('resolved', 'closed'):
                inc['status'] = 'closed'
                self._log(inc, 'closed', 'Drill ended by the operator without a verified fix. Faults cleared.')
                self._finish(inc)
            self._cleanup(inc)
            self.faults.clear()
            self.scheduled.clear()
            self.params['path'] = 'primary'
            if inc['kind'] == 'audit_tamper' and inc['state'].get('original') and \
                    not self.store.audit_verify(self.signer, signatures=False)['ok']:
                self.store.audit_restore(inc['state']['record_id'], inc['state']['original'])
        return self.incident_view(inc)

    def _drill_cycle(self, s):
        """Per-cycle activity of the open drill (traffic, the attacker's moves)."""
        inc = self.incident
        if not inc or inc['status'] in ('resolved', 'closed'):
            return
        hook = incidents.CATALOGUE[inc['kind']].get('each_cycle')
        if hook:
            try:
                hook(self, inc, s)
            except Exception as e:  # the drill must never stop the control loop
                print('drill cycle failed:', repr(e))

    def _cleanup(self, inc):
        spec = incidents.CATALOGUE[inc['kind']]
        if spec.get('cleanup'):
            spec['cleanup'](self, inc)
        for k in spec.get('baseline', {}):              # drills that changed the link restore it
            self.params[k] = SCENARIOS['clean'][k]
        self.advisor_frozen = False

    def _log(self, inc, kind, text, s=None):
        s = s or self.latest
        inc['timeline'].append(dict(
            ts=time.time(), tick=self.tick_n, kind=kind, text=text,
            reading=None if not s else dict(qber=s['qkd']['qber'], kbr=s['kbr']['kbr'], oqsi=s['oqsi']['score'],
                                            state=s['kbr']['state'], path=self.params['path'])))

    def _finish(self, inc):
        self.incident_history.appendleft(self.incident_view(inc))
        self.store.audit('incident', dict(
            incident=inc['id'], title=inc['title'], status=inc['status'],
            time_to_detect_s=inc.get('ttd_s'), time_to_resolve_s=inc.get('ttr_s'),
            actions=[a['label'] for a in inc['actions_taken']],
            timeline=[f"{e['kind']}: {e['text']}" for e in inc['timeline']]), self.signer)

    def _incident_tick(self, s):
        with self.lock:
            for item in [x for x in self.scheduled if x[0] <= self.tick_n]:
                self.scheduled.remove(item)
                item[1]()
                if self.incident and self.incident['status'] not in ('resolved', 'closed'):
                    self._log(self.incident, 'effect', item[2], s)
            inc = self.incident
            if not inc or inc['status'] in ('resolved', 'closed'):
                return
            spec = incidents.CATALOGUE[inc['kind']]
            if inc['status'] == 'open':
                evidence = spec['detect'](self, inc, s)
                if evidence:
                    inc.update(status='detected', detected_at=time.time(), tick_detected=self.tick_n,
                               ttd_s=time.time() - inc['started'], ttd_cycles=self.tick_n - inc['tick_started'])
                    self._log(inc, 'detected', evidence, s)
                    if s['qkd']['aborted'] or s['kbr']['kbr'] <= 0.2:
                        self._log(inc, 'contained', f'Automatic containment: quantum share of each key held at '
                                                    f'{s["kbr"]["kbr"]:.0%} while the fault is present.', s)
                    self.emit('incident', 'critical', f'Detected: {inc["title"]}. {evidence}')
            inc['criteria'] = spec['criteria'](self, inc, s)
            fixed = all(c['ok'] for c in inc['criteria'])
            acted = any(a['kind'] == 'fix' for a in inc['actions_taken'])
            inc['good_cycles'] = inc['good_cycles'] + 1 if (fixed and acted) else 0
            if inc['good_cycles'] >= incidents.RESOLVE_CYCLES:
                inc.update(status='resolved', resolved_at=time.time(), ttr_s=time.time() - inc['started'])
                self._log(inc, 'resolved', f'Verified on live data: every check held for '
                                           f'{incidents.RESOLVE_CYCLES} consecutive cycles.', s)
                self._finish(inc)
                self._cleanup(inc)
                self.emit('incident', 'info', f'Resolved: {inc["title"]} in {inc["ttr_s"]:.0f} s')

    def incident_view(self, inc):
        if not inc:
            return None
        spec = incidents.CATALOGUE[inc['kind']]
        done = {a['id'] for a in inc['actions_taken']}
        return dict(
            id=inc['id'], kind=inc['kind'], title=inc['title'], severity=inc['severity'], what=spec['what'],
            status=inc['status'], started=inc['started'], detected_at=inc['detected_at'],
            resolved_at=inc['resolved_at'], ttd_s=inc.get('ttd_s'), ttd_cycles=inc.get('ttd_cycles'),
            ttr_s=inc.get('ttr_s'), good_cycles=inc['good_cycles'], need_cycles=incidents.RESOLVE_CYCLES,
            criteria=inc['criteria'], timeline=inc['timeline'], actions_taken=inc['actions_taken'],
            actions=[dict(id=a['id'], label=a['label'], detail=a['detail'], kind=a['kind'], done=a['id'] in done)
                     for a in spec['actions']],
            path=self.params['path'], pending=[m for _, _, m in self.scheduled],
        )
