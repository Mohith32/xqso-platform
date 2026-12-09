"""Incident drills.

A drill injects a real fault into the running simulation. Nothing after that is
scripted:

  detect     evaluated every cycle on the engine's own measurements
             (BB84 QBER, QPCV verdict, KBR state, audit hash chain, label
             screening), so time-to-detect is measured, not chosen.
  actions    change the simulated world (reroute fibre, replace a sensor,
             retrain a model, restore a record). Some take several cycles.
  criteria   checked on live data every cycle. An incident resolves only after
             an operator action AND every criterion holding for RESOLVE_CYCLES
             consecutive cycles. A wrong or partial fix leaves it open, and the
             failing criterion says why.
"""

import json

import httpx

import numpy as np

from . import defense
from .zk import fingerprint

RESOLVE_CYCLES = 3
BACKUP_LINK = dict(distance_km=28, noise=0.012)     # longer route via an exchange


STATE_NAME = dict(NORMAL='normal', DEGRADED_QKD='degraded channel', CRITICAL_QKD='critical channel',
                  DEVICE_STRESSED='device stressed', THREAT_ELEVATED='threat elevated')


def crit(label, ok, value):
    return dict(label=label, ok=bool(ok), value=value)


def channel_criteria(s):
    q = s['qkd']
    return [
        crit('Quantum key exchange succeeds', not q['aborted'],
             'aborted' if q['aborted'] else f"{q['final_bits']:,} secret bits"),
        crit('Error rate under 5%', q['qber'] < 0.05, f"{q['qber']:.1%}"),
        crit('Sensor data passes the physics check', s['qpcv']['valid'],
             'passed' if s['qpcv']['valid'] else 'rejected'),
    ]


# ------------------------------------------------------------------ actions
# Each action: run(engine, inc) -> message for the timeline.

def reroute(engine, inc):
    other = 'backup' if engine.params['path'] == 'primary' else 'primary'
    engine.params['path'] = other
    where = f"backup fibre ({BACKUP_LINK['distance_km']} km via the exchange)" if other == 'backup' \
        else 'primary fibre'
    return f'Traffic moved to the {where}.'


def repair_tap(engine, inc):
    engine.schedule(6, lambda: engine.faults.pop('tap', None), 'Field crew removed the tap from the primary fibre.')
    return 'Field crew dispatched to the primary fibre. Arrival in about 6 cycles.'


def hold_pqc(engine, inc):
    return ('Confirmed PQC-only mode: files and messages keep using ML-KEM keys. '
            'This contains the risk but does not remove the fault.')


def replace_sensor(engine, inc):
    engine.faults.pop('spoof', None)
    return 'Compromised QBER sensor taken offline; readings now come from the protocol.'


def recalibrate(engine, inc):
    engine.schedule(3, lambda: engine.faults.pop('drift', None), 'Polarisation controller recalibrated.')
    return 'Recalibrating the polarisation controller on the primary fibre. Takes about 3 cycles.'


def offload(engine, inc):
    engine.faults.pop('cpu', None)
    return 'Batch jobs moved to the standby node; CPU load will fall over the next cycles.'


def restore_power(engine, inc):
    engine.faults.pop('battery', None)
    return 'Device switched to mains power.'


def inspect_batch(engine, inc):
    st = inc['state']
    flagged = np.flatnonzero(~st['keep'])
    st['inspected'] = True
    sens = st['X'][flagged, 6]
    return (f'{len(flagged):,} of {len(st["X"]):,} labels failed screening. '
            f'{(sens >= 4).mean():.0%} of them are restricted or critical records labelled CLASSICAL.')


def retrain_as_is(engine, inc):
    st = inc['state']
    st['candidate'] = defense.downgrade_rate(st['X'], st['yp'], st['Xte'])
    st['admitted_poison'] = 1.0
    verdict = 'rejected' if st['candidate'] > st['baseline'] + 0.03 else 'accepted'
    return (f'Candidate model trained on the full batch sends {st["candidate"]:.1%} of critical files to '
            f'classical crypto (clean baseline {st["baseline"]:.1%}). Candidate {verdict}.')


def quarantine_retrain(engine, inc):
    st = inc['state']
    keep = st['keep']
    st['candidate'] = defense.downgrade_rate(st['X'][keep], st['yp'][keep], st['Xte'])
    st['admitted_poison'] = float(np.isin(st['flip'], np.flatnonzero(keep)).mean()) if len(st['flip']) else 0.0
    verdict = 'rejected' if st['candidate'] > st['baseline'] + 0.03 else 'accepted'
    return (f'{(~keep).sum():,} flagged labels quarantined for review. Candidate trained on the rest sends '
            f'{st["candidate"]:.1%} of critical files to classical crypto. Candidate {verdict}.')


def investigate_audit(engine, inc):
    st = inc['state']
    now = json.loads(engine.store.audit_record_text(st['record_id']) or '{}')
    was = json.loads(st['original'])
    changed = [f'{k}: {was.get(k)!r} became {now.get(k)!r}' for k in sorted(set(was) | set(now))
               if was.get(k) != now.get(k)]
    st['investigated'] = True
    return f'Record {st["record_id"]} differs from its signed fingerprint. ' + '; '.join(changed) + '.'


def restore_audit(engine, inc):
    st = inc['state']
    engine.store.audit_restore(st['record_id'], st['original'])
    st['signatures_ok'] = engine.store.audit_verify(engine.signer)['ok']   # full ML-DSA check
    return (f'Record {st["record_id"]} restored from the signed copy. Full signature check: '
            f'{"all signatures valid" if st["signatures_ok"] else "still failing"}.')


A = lambda id, label, detail, kind, run: dict(id=id, label=label, detail=detail, kind=kind, run=run)


# ---------------------------------------------------------------- catalogue

def _inject_tap(engine, inc):
    engine.faults['tap'] = dict(path='primary', set=dict(eve=1.0))
    return 'An intercept-resend tap was placed on the primary fibre. Eve measures every photon.'


def _inject_spoof(engine, inc):
    engine.faults['tap'] = dict(path='primary', set=dict(eve=1.0))
    engine.faults['spoof'] = dict(set=dict(spoof=True))
    return ('A tap was placed on the primary fibre and the QBER sensor was compromised '
            'to report a clean 1.5% error rate.')


def _inject_drift(engine, inc):
    engine.faults['drift'] = dict(path='primary', add=dict(noise=0.05))
    return 'The polarisation controller on the primary fibre drifted, adding 5% channel noise.'


def _inject_overload(engine, inc):
    engine.faults['cpu'] = dict(set=dict(cpu_base=95))
    engine.faults['battery'] = dict(set=dict(battery=15))
    return 'A runaway batch job pushed device load towards 95% while running on 15% battery.'


def _inject_poison(engine, inc):
    X, y, yp, flip, Xte = defense.poisoned_batch(rate=0.15, seed=int(inc['started']) % 1000)
    keep = defense.screen_labels(engine.advisor, X, yp)
    baseline = defense.downgrade_rate(X, y, Xte)
    inc['state'] = dict(X=X, yp=yp, flip=flip, Xte=Xte, keep=keep, baseline=baseline,
                        candidate=None, admitted_poison=None)
    return (f'A retraining batch of {len(X):,} labelled cases arrived. {len(flip):,} restricted or critical '
            f'records were secretly relabelled as safe for classical crypto.')


def _inject_audit(engine, inc):
    rid, original = engine.store.audit_tamper()
    if rid is None:
        raise ValueError('The audit log is empty; let the system run a few cycles first.')
    inc['state'] = dict(record_id=rid, original=original, signatures_ok=None)
    return f'An insider silently edited audit record {rid}, changing a past decision to CLASSICAL.'


def _detect_audit(engine, inc, s):
    v = engine.store.audit_verify(engine.signer, signatures=False)
    if not v['ok']:
        return f"Audit chain check failed at record {v['broken_at']}: its {v['failed']} no longer matches."


def _criteria_audit(engine, inc, s):
    v = engine.store.audit_verify(engine.signer, signatures=False)
    sig = inc['state'].get('signatures_ok')
    return [
        crit('Every record matches its fingerprint and link', v['ok'],
             'intact' if v['ok'] else f"broken at record {v['broken_at']}"),
        crit('Every ML-DSA signature verifies', sig, 'not checked yet' if sig is None else
             ('valid' if sig else 'invalid')),
    ]


def _criteria_poison(engine, inc, s):
    st = inc['state']
    c, b, adm = st['candidate'], st['baseline'], st['admitted_poison']
    return [
        crit('A candidate model has been trained and evaluated', c is not None,
             'not yet' if c is None else 'evaluated'),
        crit('Candidate downgrades critical files no more than baseline + 3 pts',
             c is not None and c <= b + 0.03,
             'not yet' if c is None else f'{c:.1%} vs {b:.1%}'),
        crit('Under 10% of poisoned labels reach training', adm is not None and adm < 0.10,
             'not yet' if adm is None else f'{adm:.0%} admitted'),
    ]


CATALOGUE = {
    'fibre_tap': dict(
        title='Fibre tap on the primary link', severity='critical',
        what='Someone splices an intercept-resend tap into the primary fibre.',
        inject=_inject_tap,
        detect=lambda e, inc, s: (f"BB84 aborted the round: error rate {s['qkd']['qber']:.1%} is above the 11% limit."
                                  if s['qkd']['aborted'] and s['qpcv']['valid'] else None),
        criteria=lambda e, inc, s: channel_criteria(s),
        actions=[
            A('reroute', 'Reroute to the backup fibre', 'Moves the quantum channel to the 28 km backup route. '
              'Takes effect next cycle; key rate drops because the route is longer.', 'fix', reroute),
            A('repair', 'Send a crew to remove the tap', 'Physically clears the primary fibre. Takes about 6 cycles.',
              'fix', repair_tap),
            A('hold', 'Stay in PQC-only mode', 'Keeps keys post-quantum only. Contains the risk; does not fix it.',
              'contain', hold_pqc),
        ]),
    'sensor_spoof': dict(
        title='Tapped fibre with a faked sensor', severity='critical',
        what='The fibre is tapped and the QBER sensor is rigged to hide it. Needs two fixes.',
        inject=_inject_spoof,
        detect=lambda e, inc, s: (f"Physics check rejected the sensor: {s['qpcv']['findings'][0]}"
                                  if not s['qpcv']['valid'] else None),
        criteria=lambda e, inc, s: channel_criteria(s),
        actions=[
            A('sensor', 'Replace the compromised sensor', 'Takes the rigged sensor offline. The tap is still there.',
              'fix', replace_sensor),
            A('reroute', 'Reroute to the backup fibre', 'Moves the channel off the tapped fibre.', 'fix', reroute),
            A('repair', 'Send a crew to remove the tap', 'Clears the primary fibre in about 6 cycles.', 'fix',
              repair_tap),
        ]),
    'fibre_drift': dict(
        title='Polarisation drift on the primary fibre', severity='high',
        what='A polarisation controller drifts out of alignment. No attacker, but errors rise.',
        inject=_inject_drift,
        detect=lambda e, inc, s: (f"Error rate {s['qkd']['qber']:.1%} is above the 5% normal limit; "
                                  f"blend moved to {STATE_NAME[s['kbr']['state']]}."
                                  if s['qkd']['qber'] >= 0.05 or s['kbr']['state'] == 'DEGRADED_QKD' else None),
        criteria=lambda e, inc, s: [
            crit('Error rate under 5%', s['qkd']['qber'] < 0.05, f"{s['qkd']['qber']:.1%}"),
            crit('Blend back in the Normal state', s['kbr']['state'] == 'NORMAL',
                 STATE_NAME[s['kbr']['state']]),
        ],
        actions=[
            A('recalibrate', 'Recalibrate the polarisation controller', 'Realigns the primary fibre in about '
              '3 cycles.', 'fix', recalibrate),
            A('reroute', 'Reroute to the backup fibre', 'Avoids the drifting fibre at the cost of a longer route.',
              'fix', reroute),
        ]),
    'device_overload': dict(
        title='Device overload on low battery', severity='high',
        what='A runaway job saturates the device while it runs on battery.',
        inject=_inject_overload,
        detect=lambda e, inc, s: (f"Device stressed: CPU {s['device']['cpu']:.0f}%, battery "
                                  f"{s['effective']['battery']}%. Quantum share cut to {s['kbr']['kbr']:.0%}."
                                  if s['kbr']['state'] == 'DEVICE_STRESSED' else None),
        criteria=lambda e, inc, s: [
            crit('CPU under 85%', s['device']['cpu'] < 85, f"{s['device']['cpu']:.0f}%"),
            crit('Battery at least 20%', s['effective']['battery'] >= 20, f"{s['effective']['battery']}%"),
            crit('Blend no longer device-stressed', s['kbr']['state'] != 'DEVICE_STRESSED',
                 STATE_NAME[s['kbr']['state']]),
        ],
        actions=[
            A('offload', 'Move batch jobs to the standby node', 'Removes the runaway load. CPU falls over a '
              'few cycles.', 'fix', offload),
            A('power', 'Switch to mains power', 'Ends the low-battery condition.', 'fix', restore_power),
        ]),
    'poisoned_batch': dict(
        title='Poisoned retraining batch', severity='high',
        what='A batch of new training labels arrives with sensitive records relabelled as safe for classical '
             'crypto.',
        inject=_inject_poison,
        detect=lambda e, inc, s: (f"Label screening flagged {(~inc['state']['keep']).sum():,} of "
                                  f"{len(inc['state']['X']):,} new labels as implausible."
                                  if (~inc['state']['keep']).any() else None),
        criteria=_criteria_poison,
        actions=[
            A('inspect', 'Inspect the flagged labels', 'Shows what the screening found.', 'investigate',
              inspect_batch),
            A('retrain_all', 'Retrain on the full batch', 'Trains and evaluates a candidate using every label, '
              'poisoned ones included. Takes a few seconds.', 'fix', retrain_as_is),
            A('quarantine', 'Quarantine flagged labels, then retrain', 'Holds flagged labels for human review and '
              'trains the candidate on the rest. Takes a few seconds.', 'fix', quarantine_retrain),
        ]),
    'audit_tamper': dict(
        title='Insider edit of the audit log', severity='critical',
        what='Someone with database access rewrites a past decision to hide a downgrade.',
        inject=_inject_audit,
        detect=_detect_audit,
        criteria=_criteria_audit,
        actions=[
            A('investigate', 'Compare with the signed fingerprint', 'Shows exactly which fields were changed.',
              'investigate', investigate_audit),
            A('restore', 'Restore the record from the signed copy', 'Puts back the original record and re-checks '
              'every ML-DSA signature.', 'fix', restore_audit),
        ]),
}


# =================================================================== v2 drills

import math
import statistics
import time
import uuid


def _z(engine):
    if engine.zk is None:
        raise RuntimeError('The device agents are not running.')
    return engine.zk


def _latest_msg(z, from_device=None, to_party=None, since=0.0, exclude=None):
    ws = [w for w in z.wires('msg', from_device=from_device, to_party=to_party, since=since) if w['id'] != exclude]
    return ws[-1] if ws else None


def _delivery(z, wire):
    """(accepted?, reason) as reported by the addressed device itself; (None, None) if not seen yet."""
    try:
        r = z.received(wire['to_device'], wire['id'])
    except Exception:
        return None, None
    return (r[0]['ok'], r[0]['reason']) if r else (None, None)


def _quiet(fn):
    try:
        fn()
    except Exception:
        pass


# -------------------------------------------------------- stolen device ----

CITIES = {'Bengaluru': (12.97, 77.59), 'Mumbai': (19.08, 72.88)}


def _km(a, b):
    (la1, lo1), (la2, lo2) = [(math.radians(x), math.radians(y)) for x, y in (a, b)]
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))


def _inject_stolen(engine, inc):
    z = _z(engine)
    alice, phone = z.current('alice'), z.current('bob')
    for text in ('Ward rota for next week.', 'Discharge summary for bed 12.', 'Pharmacy order confirmed.'):
        z.owner(alice, '/send', to='bob', text=text)
    time.sleep(1.0)                                     # let the phone receive them
    pre = [w['id'] for w in z.wires('msg', from_device=alice) if w['to_device'] == phone]
    z.control(phone, 'stolen', on=True)
    z.control(alice, 'chatter', on=True)
    inc['state'].update(alice=alice, phone=phone, pre_theft=pre[-6:], theft_ts=time.time(), replacement=None)
    return (f"Bob's phone ({phone}) was stolen unlocked. The thief now runs that device: its ML-DSA identity "
            f"key, ML-KEM pre-key and live session keys, and starts impersonating Bob.")


def _stolen_cycle(engine, inc, s):
    # Bob signs in to the web portal from his laptop in Bengaluru. The phone reports its
    # own location (the thief's network, Mumbai) until the thief takes it offline.
    _z(engine).heartbeats.append(dict(device='bob-laptop', identity='bob', city='Bengaluru', ts=time.time(),
                                      accepted=True))
    st = inc['state']
    z = _z(engine)
    if st.get('replacement_label') and not st.get('replacement'):
        new = next((d for d, a in z.agents.items() if a['label'] == st['replacement_label']), None)
        if new and 'bob' in z.directory:
            st['replacement'] = new
            _quiet(lambda: z.control(new, 'chatter', on=True))
            engine._log(inc, 'effect', f"Replacement device {new} enrolled with its own keys and is now Bob's "
                                       f"entry in the directory.", s)


def _detect_stolen(engine, inc, s):
    hb = sorted((h for h in _z(engine).heartbeats if h['ts'] >= inc['started'] and h['accepted']
                 and h['identity'] == 'bob'), key=lambda h: h['ts'])
    for a, b in zip(hb, hb[1:]):
        if a['device'] != b['device'] and a['city'] != b['city']:
            km = _km(CITIES[a['city']], CITIES[b['city']])
            secs = max(b['ts'] - a['ts'], 0.001)
            if km / (secs / 3600) > 1000:
                return (f'Impossible travel for identity "bob": {a["city"]} and {b["city"]} ({km:.0f} km apart) '
                        f'within {secs:.1f} s from two devices.')


def _criteria_stolen(engine, inc, s):
    z, st = _z(engine), inc['state']
    imp = _latest_msg(z, from_device=st['phone'], to_party='alice', since=st['theft_ts'])
    imp_ok, imp_why = _delivery(z, imp) if imp else (None, None)
    newest = _latest_msg(z, from_device=st['alice'], to_party='bob', since=st['theft_ts'])
    reads = z.control(st['phone'], 'can-read', wire_id=newest['id'])['can_read'] if newest else True
    pre = [z.control(st['phone'], 'can-read', wire_id=i, keys_only=True)['can_read'] for i in st['pre_theft']]
    to_phone = newest is not None and newest['to_device'] == st['phone']
    delivered = newest is not None and not to_phone and _delivery(z, newest)[0]
    return [
        crit('Impostor messages are rejected', imp is not None and imp_ok is False,
             'no attempt yet' if imp is None else f'rejected: {imp_why}' if imp_ok is False
             else 'DELIVERED as Bob' if imp_ok else 'in transit'),
        crit("Thief cannot read Alice's newest message", not reads, 'can read' if reads else 'cannot read'),
        crit('Captured ciphertext from before the theft stays unreadable', not any(pre),
             f'{sum(pre)} of {len(pre)} decryptable'),
        crit("Alice's messages reach Bob's own device", bool(delivered),
             'yes' if delivered else 'they go to the stolen phone' if to_phone else 'no'),
    ]


def assess_stolen(engine, inc):
    z, st = _z(engine), inc['state']
    pre = [z.control(st['phone'], 'can-read', wire_id=i, keys_only=True)['can_read'] for i in st['pre_theft']]
    stored = sum(1 for r in z.status(st['phone'])['received'] if r['ok'] and r['type'] == 'msg')
    newest = _latest_msg(z, from_device=st['alice'], to_party='bob', since=st['theft_ts'])
    reads = newest is not None and z.control(st['phone'], 'can-read', wire_id=newest['id'])['can_read']
    return (f'Tried the stolen keys inside the thief\'s device against captured network traffic. Ciphertext from '
            f'before the theft: {sum(pre)} of {len(pre)} decryptable (used keys are deleted). Messages already '
            f'stored on the phone: {stored} readable in plaintext, which device storage encryption would have to '
            f'protect. Alice\'s newest message: {"readable, so the thief is reading live traffic" if reads else "not readable"}.')


def revoke_device(engine, inc):
    z, st = _z(engine), inc['state']
    fp = fingerprint(z.agents[st['phone']]['dsa_pk'])
    z.revoke(st['phone'])
    z.directory.pop('bob', None)                      # Bob has no enrolled device until the new one is up
    label = 'replacement-' + uuid.uuid4().hex[:4]
    z.labels['bob'] = label
    z.save()
    z.spawn('bob', label)
    st['replacement_label'] = label
    return (f'Revoked key {fp} of {st["phone"]}: every device now refuses it. Enrolling Bob\'s replacement '
            f'device, which generates its own keys and appears in the directory when ready. Alice\'s current '
            f'session is still with the stolen phone.')


def rekey_session(engine, inc):
    z = _z(engine)
    alice = z.current('alice')
    try:
        stat = z.owner(alice, '/rekey', peer='bob', reason='emergency rekey')
    except httpx.HTTPStatusError as e:
        return f'Rekey failed: {e.response.json().get("detail")}'
    sid = stat['current'].get('bob')
    peer = next((x['peer_device'] for x in stat['sessions'] if x['id'] == sid), '?')
    phone = inc['state'].get('phone')
    if phone and peer == phone:
        return (f'New session {sid} established, but with the stolen phone: it is still Bob\'s enrolled device, '
                f'so the thief received the new keys.')
    return f'New session {sid} established with {peer}; older sessions now fail as expired.'


def wipe_device(engine, inc):
    online = _z(engine).control(inc['state']['phone'], 'wipe').get('online')
    return ('Remote wipe sent and acknowledged, but the thief had already copied the keys off the phone, '
            'so this does not stop the copies.' if online else
            'Remote wipe queued. The phone has not checked in since the thief took it offline, so it has not run.')


def _cleanup_stolen(engine, inc):
    z, st = _z(engine), inc['state']
    phone = st.get('phone')
    if phone in z.agents:
        revoked = fingerprint(z.agents[phone]['dsa_pk']) in z.revoked
        _quiet(lambda: z.control(phone, 'shutdown' if revoked else 'stolen', on=False))
    for d in (st.get('alice'), st.get('replacement')):
        if d:
            _quiet(lambda d=d: z.control(d, 'chatter', on=False))


# ---------------------------------------------------- failed key rotation ---

def _inject_rotation(engine, inc):
    z = _z(engine)
    alice, bob = z.current('alice'), z.current('bob')
    z.owner(alice, '/send', to='bob', text='Rotation check-in.')
    e = z.directory['bob']
    bad = bytearray(e['kem_ek'])
    pos = 400 + int(time.time()) % 300
    bad[pos] ^= 0x5A
    e['kem_ek'] = bytes(bad)
    limit = z.status(alice)['rotate_limit']
    z.control(alice, 'set-sent', peer='bob', value=limit - 2)
    z.control(alice, 'chatter', on=True)
    z.control(bob, 'chatter', on=True)
    inc['state'].update(alice=alice, bob=bob, byte=pos)
    return (f'A directory sync job corrupted byte {pos} of Bob\'s published ML-KEM-768 key. Alice\'s session is '
            f'2 messages from its scheduled rotation.')


def _alice_session(st):
    return next((x for x in st['sessions'] if x['id'] == st['current'].get('bob')), None)


def _detect_rotation(engine, inc, s):
    st = _z(engine).status(inc['state']['alice'])
    r = st['last_rotation']
    if r and not r['ok'] and r['ts'] >= inc['started']:
        cur = _alice_session(st)
        over = max(cur['sent'] - st['rotate_limit'], 0) if cur else 0
        return f'Scheduled key rotation failed: {r["detail"]}. The session is {over} message{"s" if over != 1 else ""} past its rotation policy.'


def _criteria_rotation(engine, inc, s):
    z = _z(engine)
    st = z.status(inc['state']['alice'])
    r, cur = st['last_rotation'], _alice_session(st)
    within = cur is not None and cur['sent'] < st['rotate_limit'] and time.time() - cur['started'] < 3600
    newest = _latest_msg(z, from_device=inc['state']['alice'], to_party='bob', since=inc['started'])
    delivered = newest is not None and _delivery(z, newest)[0]
    valid = z.directory_valid('bob')
    return [
        crit('Last rotation passed key confirmation', bool(r and r['ok'] and r['ts'] >= inc['started']),
             'no rotation yet' if not r or r['ts'] < inc['started'] else r['detail']),
        crit('Session within its rotation policy', within,
             f"{cur['sent']} of {st['rotate_limit']} messages" if cur else 'no session'),
        crit("Bob's directory entry has a valid CA signature", valid, 'valid' if valid else 'invalid'),
        crit('Messages still deliver', bool(delivered), 'yes' if delivered else 'no'),
    ]


def retry_rotation(engine, inc):
    try:
        _z(engine).owner(inc['state']['alice'], '/rekey', peer='bob', reason='manual retry')
        return 'Rotation succeeded.'
    except httpx.HTTPStatusError as e:
        return f'{e.response.json().get("detail")}.'


def verify_directory(engine, inc):
    z = _z(engine)
    e = z.directory['bob']
    registered = z.agents[e['device_id']]['kem_ek']
    diff = [i for i, (x, y) in enumerate(zip(e['kem_ek'], registered)) if x != y]
    return (f'CA signature on Bob\'s directory entry: {"valid" if z.directory_valid("bob") else "INVALID"}. The '
            f'published key differs from the key Bob\'s device registered at byte(s) {diff[:5]}.')


def refetch_key(engine, inc):
    z = _z(engine)
    z.control(z.current('bob'), 'republish')
    return 'Bob\'s device re-published its ML-KEM key and the hub re-signed the entry. The next message retries rotation.'


def extend_policy(engine, inc):
    _z(engine).control(inc['state']['alice'], 'limit', value=200)
    return 'Rotation policy temporarily extended to 200 messages. This hides the overdue state but fixes nothing.'


def _cleanup_rotation(engine, inc):
    z, st = _z(engine), inc['state']
    _quiet(lambda: z.control(st['alice'], 'limit', value=100))
    for d in (st.get('alice'), st.get('bob')):
        _quiet(lambda d=d: z.control(d, 'chatter', on=False))
    if not z.directory_valid('bob'):
        _quiet(lambda: z.control(z.current('bob'), 'republish'))


# --------------------------------------------------------- detector blinding --

def _inject_blind(engine, inc):
    engine.faults['blind'] = dict(set=dict(blind=True))
    return ('Eve blinded Bob\'s single-photon detectors with bright light. She now controls which photons '
            'Bob detects; the error rate stays clean and on a 10 km link the key rate stays within physical limits.')


def _detect_blind(engine, inc, s):
    if not s['qpcv']['valid'] and s['qkd']['qber'] < 0.05:
        return f'{s["qpcv"]["findings"][0]}. The error rate looks clean ({s["qkd"]["qber"]:.1%}).'


def install_watchdog(engine, inc):
    engine.schedule(2, lambda: engine.faults.pop('blind', None),
                    'Optical power watchdog active on Bob\'s detectors; bright-light control no longer works.')
    return 'Installing an optical power watchdog on Bob\'s detectors. Takes about 2 cycles.'


# ---------------------------------------------- cryptanalytic break of RSA ---

LEGACY = [('legacy_payroll_2019.csv', b'employee,salary\n4471,92000\n' * 40),
          ('legacy_contract_2021.txt', b'Confidential supply contract, clause 7.2 ...\n' * 60),
          ('legacy_newsletter_2018.txt', b'Staff newsletter: canteen hours changed.\n' * 30)]


def _classical_files(engine):
    return [f for f in engine.store.files() if f['meta'].get('config') == 'CLASSICAL']


def _inject_rsa(engine, inc):
    engine.policy_no_classical = False               # the legacy archive predates the policy
    z = _z(engine)
    alice = z.current('alice')
    have = {f['name'] for f in _classical_files(engine)}
    for name, data in LEGACY:
        if name not in have:
            z.client.post(f'{z.url(alice)}/files/encrypt', params=dict(name=name, config='CLASSICAL'),
                          content=data).raise_for_status()
    inc['state']['reencrypted'] = None
    return ('Threat intelligence: a cryptographically relevant quantum computer can now break RSA-4096. '
            'Data harvested earlier can be decrypted.')


def _detect_rsa(engine, inc, s):
    n = len(_classical_files(engine))
    if n:
        return f'Crypto inventory scan: {n} stored files are protected only by RSA-4096 key wrapping.'


def _criteria_rsa(engine, inc, s):
    n = len(_classical_files(engine))
    r = inc['state'].get('reencrypted')
    return [
        crit('No stored file depends on RSA', n == 0, f'{n} files'),
        crit('Policy blocks classical encryption for new files', engine.policy_no_classical,
             'blocked' if engine.policy_no_classical else 'allowed'),
        crit('Re-encrypted files decrypt and match their digests', r is not None and r['ok'] == r['total'],
             'not yet' if r is None else f'{r["ok"]} of {r["total"]}'),
    ]


def inventory(engine, inc):
    files = _classical_files(engine)
    return 'RSA-dependent files: ' + ', '.join(f['name'] for f in files) + '.' if files else 'No RSA-dependent files.'


def reencrypt(engine, inc):
    """Only the vault can decrypt these files, so the vault re-encrypts them (owner action)."""
    z = _z(engine)
    r = z.control(z.current('bob-vault'), 'reencrypt-classical')
    inc['state']['reencrypted'] = dict(ok=r['verified'], total=r['reencrypted'])
    note = (f' The advisor chose classical again for {", ".join(r["still_classical"])}: block classical first.'
            if r['still_classical'] else '')
    return (f'Bob\'s vault re-encrypted {r["reencrypted"]} files with its own keys; {r["verified"]} verified by '
            f'decryption and digest. The hub never saw the plaintext.' + note)


def ban_classical(engine, inc):
    engine.policy_no_classical = True
    return 'Policy updated: new files can no longer use classical encryption, whatever the advisor recommends.'


# ------------------------------------------------------------ advisor drift ---

DRIFT_FEATURES = ['qber_normalized', 'key_rate_log', 'channel_loss_db', 'device_cpu_percent',
                  'device_memory_percent', 'network_latency_ms']
DRIFT_LIMIT = 4.0
DRIFT_WINDOW = 6


def _drift_scores(engine, inc):
    ref = inc['state'].get('ref')
    if not ref:
        return {}
    recent = list(engine.feature_log)[-DRIFT_WINDOW:]
    if len(recent) < 4:
        return {}
    out = {}
    for f in DRIFT_FEATURES:
        now = sum(r[f] for r in recent) / len(recent)
        mu, sd = ref[f]
        # Shift of the window mean in units of its standard error, plus a 5% relative floor
        # so near-constant inputs do not alarm on tiny absolute changes.
        se = sd / math.sqrt(len(recent))
        out[f] = dict(score=abs(now - mu) / (se + 0.05 * abs(mu) + 1e-3), now=now, ref=mu)
    return out


def _inject_drift_ai(engine, inc):
    def rollout():
        log = list(engine.feature_log)[-DRIFT_WINDOW:]
        inc['state']['ref'] = {f: (statistics.mean(r[f] for r in log), statistics.pstdev([r[f] for r in log]))
                               for f in DRIFT_FEATURES}
        engine.faults['units'] = dict(set=dict(latency_scale=0.001))
        inc['started'], inc['tick_started'] = time.time(), engine.tick_n     # time-to-detect from rollout
    inc['state']['ref'] = None
    engine.schedule(DRIFT_WINDOW, rollout, 'Telemetry agent v2.4 rolled out: network latency is now reported '
                                           'in seconds instead of milliseconds.')
    return (f'The drift monitor records {DRIFT_WINDOW} clean cycles as its reference, then a telemetry agent '
            f'update ships with a unit bug.')


def _detect_drift_ai(engine, inc, s):
    sc = _drift_scores(engine, inc)
    bad = sorted(((v['score'], k, v) for k, v in sc.items() if v['score'] > DRIFT_LIMIT), reverse=True)
    if bad:
        score, k, v = bad[0]
        return (f'Input drift on {k.replace("_", " ")}: recent mean {v["now"]:.3g} against a reference of '
                f'{v["ref"]:.3g} (score {score:.1f}, limit {DRIFT_LIMIT}).')


def _criteria_drift_ai(engine, inc, s):
    sc = _drift_scores(engine, inc)
    worst = max(sc.items(), key=lambda kv: kv[1]['score']) if sc else None
    return [crit(f'No input drift over the last {DRIFT_WINDOW} cycles',
                 worst is not None and worst[1]['score'] <= DRIFT_LIMIT,
                 'not enough data' if worst is None else f'worst: {worst[0].replace("_", " ")} {worst[1]["score"]:.1f}')]


def inspect_drift(engine, inc):
    sc = _drift_scores(engine, inc)
    top = sorted(sc.items(), key=lambda kv: -kv[1]['score'])[:3]
    feats = dict(engine.feature_log[-1])
    seen = engine.advisor.explain(feats)
    fixed = dict(feats, network_latency_ms=engine.device['latency_ms'])
    true = engine.advisor.explain(fixed)
    return ('Drift scores: ' + ', '.join(f'{k.replace("_", " ")} {v["score"]:.1f}' for k, v in top) +
            f'. Impact: with the bug the advisor says {seen["recommendation"].replace("_", " ").lower()} '
            f'({seen["confidence"]:.0%}); with correct latency it says '
            f'{true["recommendation"].replace("_", " ").lower()} ({true["confidence"]:.0%}).')


def freeze_advisor(engine, inc):
    engine.advisor_frozen = True
    return 'Advisor frozen: every recommendation now needs a person until the drill ends.'


def fix_units(engine, inc):
    engine.faults.pop('units', None)
    return (f'Telemetry agent rolled back; latency is reported in milliseconds again. The drift monitor needs '
            f'{DRIFT_WINDOW} clean cycles to confirm.')


# ----------------------------------------------------------- replay attack ---

REPLAY_SOURCE = '203.0.113.45'


def _inject_replay(engine, inc):
    z = _z(engine)
    alice, bob = z.current('alice'), z.current('bob')
    wid = z.owner(alice, '/send', to='bob', text='Approved: release payment for invoice 7781.')['id']
    time.sleep(0.8)
    z.control(alice, 'chatter', on=True)
    inc['state'].update(alice=alice, bob=bob, captured=wid, source=REPLAY_SOURCE, attempts=0, last_attempt_tick=None)
    return (f'An attacker at {REPLAY_SOURCE} captured Alice\'s message {wid} ("Approved: release payment for '
            f'invoice 7781") off the network and starts replaying it.')


def _replay_cycle(engine, inc, s):
    z, st = _z(engine), inc['state']
    if st['source'] in engine.blocked_sources:
        return
    w = z.tap_index.get(st['captured'])
    if w and z.relay(dict(w, source=st['source'])):
        st['attempts'] += 1
        st['last_attempt_tick'] = engine.tick_n


def _replay_entries(engine, inc):
    st = inc['state']
    return _z(engine).received(st['bob'], st['captured'])


def _detect_replay(engine, inc, s):
    bad = [r for r in _replay_entries(engine, inc) if not r['ok']]
    if bad:
        return (f'Bob\'s device rejected {len(bad)} replayed cop{"y" if len(bad) == 1 else "ies"} of a captured '
                f'message from {inc["state"]["source"]}: {bad[-1]["reason"]}.')


def _criteria_replay(engine, inc, s):
    z, st = _z(engine), inc['state']
    accepted = max(sum(r['ok'] for r in _replay_entries(engine, inc)) - 1, 0)   # the original delivery counts once
    blocked = st['source'] in engine.blocked_sources
    quiet = st['last_attempt_tick'] is None or engine.tick_n - st['last_attempt_tick'] >= 1
    newest = _latest_msg(z, from_device=st['alice'], to_party='bob', since=inc['started'], exclude=st['captured'])
    delivered = newest is not None and _delivery(z, newest)[0]
    return [
        crit('No replayed message is ever accepted', accepted == 0, f'{accepted} accepted'),
        crit('Replay traffic has stopped', blocked and quiet,
             'blocked' if blocked else f'{st["attempts"]} attempts so far'),
        crit('Legitimate messages still deliver', bool(delivered), 'yes' if delivered else 'no'),
    ]


def trace_replay(engine, inc):
    st = inc['state']
    reasons = sorted({r['reason'] for r in _replay_entries(engine, inc) if not r['ok']})
    return (f'All {st["attempts"]} replay attempts came from {st["source"]} and carried the same session, sequence '
            f'number and signature as message {st["captured"]}. Bob\'s device rejected every one: '
            + '; '.join(reasons) + '.')


def block_source(engine, inc):
    engine.blocked_sources.add(inc['state']['source'])
    return f'Blocked {inc["state"]["source"]} at the gateway.'


def _cleanup_replay(engine, inc):
    engine.blocked_sources.discard(inc['state'].get('source'))
    _quiet(lambda: _z(engine).control(inc['state']['alice'], 'chatter', on=False))


# ------------------------------------------------------- forged telemetry ---

FORGE_SOURCE = '198.51.100.23'


def _forge(engine, genuine):
    """The attacker's report: device looks overloaded and nearly flat. It tries a
    different trick each cycle: no signature, its own key, or a replayed report."""
    n = engine.tick_n % 3
    fake = dict(genuine, cpu=99.0, memory=97.0, battery=5)
    attacker = engine.faults['telemetry_forgery']['key']
    if n == 0:
        return dict(report=fake, body=b'{}', sig=b'', origin='forged', source=FORGE_SOURCE)
    if n == 1:
        return dict(engine._sign_report(attacker, fake), origin='forged', source=FORGE_SOURCE)
    old = engine.faults['telemetry_forgery'].setdefault('captured', engine._sign_report(engine.telemetry_signer,
                                                                                    dict(genuine, counter=1)))
    return dict(old, origin='forged', source=FORGE_SOURCE)


def _inject_forgery(engine, inc):
    from . import pqc
    engine.faults['telemetry_forgery'] = dict(source=FORGE_SOURCE, key=pqc.Signer('ML-DSA-65'), make=_forge)
    inc['state']['start_rejected'] = engine.telemetry_stats['rejected']
    return (f'An attacker on the management network ({FORGE_SOURCE}) starts injecting device reports claiming '
            f'99% CPU and 5% battery, to force the system into PQC-only mode or steer the advisor.')


def _forgeries(engine):
    return [t for t in engine.telemetry_log if t['origin'] == 'forged']


def _detect_forgery(engine, inc, s):
    bad = [t for t in _forgeries(engine) if not t['accepted']]
    if bad:
        return f'Rejected a device report from {bad[-1]["source"]}: {bad[-1]["reason"]}.'


def _criteria_forgery(engine, inc, s):
    last = engine.telemetry_log[-1] if engine.telemetry_log else None
    attempt_now = bool(_forgeries(engine)) and _forgeries(engine)[-1]['tick'] >= engine.tick_n - 1
    genuine = [t for t in engine.telemetry_log if t['origin'] == 'device']
    return [
        crit('No forged report is ever accepted', engine.telemetry_stats['forged_accepted'] == 0,
             f"{engine.telemetry_stats['forged_accepted']} accepted"),
        crit('Forged reports have stopped', FORGE_SOURCE in engine.blocked_sources and not attempt_now,
             'blocked' if FORGE_SOURCE in engine.blocked_sources else 'still arriving'),
        crit('Genuine device reports still verify', bool(genuine) and genuine[-1]['accepted'],
             'verified' if genuine and genuine[-1]['accepted'] else 'failing'),
    ]


def trace_forgery(engine, inc):
    from . import kbr as kbr_mod
    bad = _forgeries(engine)
    reasons = sorted({t['reason'] for t in bad if t['reason']})
    p = engine.effective_params()
    k = kbr_mod.compute(0.01, 9e5, p['threat'], 99.0, 5, engine.device['latency_ms'], p['latency_budget_ms'])
    return (f'{len(bad)} forged reports from {FORGE_SOURCE}, all rejected: ' + '; '.join(reasons) +
            f'. Had one been accepted, the blend would have dropped to {k["kbr"]:.0%} quantum '
            f'({k["state"].replace("_", " ").lower()}).')


def rotate_telemetry_key(engine, inc):
    from . import pqc
    engine.telemetry_signer = pqc.Signer('ML-DSA-65')
    engine.telemetry_pk = engine.telemetry_signer.pk
    return 'Device telemetry key rotated and re-enrolled. Forged reports keep arriving and keep failing.'


def block_source_forgery(engine, inc):
    engine.blocked_sources.add(FORGE_SOURCE)
    return f'Blocked {FORGE_SOURCE} at the gateway.'


def _cleanup_forgery(engine, inc):
    engine.blocked_sources.discard(FORGE_SOURCE)


NEW_DRILLS = {
    'stolen_device': dict(
        title='Stolen device', severity='critical', area='Endpoints and keys',
        what='Bob\'s phone is stolen with its signing key and live message keys. The thief impersonates Bob '
             'and reads new traffic. Order of response matters.',
        inject=_inject_stolen, each_cycle=_stolen_cycle, detect=_detect_stolen, criteria=_criteria_stolen,
        cleanup=_cleanup_stolen,
        actions=[
            A('assess', 'Test what the thief can decrypt', 'Tries the stolen keys against real past and current '
              'messages.', 'investigate', assess_stolen),
            A('revoke', 'Revoke the phone and enrol a replacement', 'Stops impersonation. Does not change the '
              'current session keys.', 'fix', revoke_device),
            A('rekey', 'Rotate the session keys', 'New QKD + ML-KEM session. An enrolled stolen phone takes part '
              'in it too.', 'fix', rekey_session),
            A('wipe', 'Send a remote wipe', 'Erases the phone if it ever checks in.', 'contain', wipe_device),
        ]),
    'key_rotation': dict(
        title='Failed key rotation', severity='high', area='Endpoints and keys',
        what='A scheduled session-key rotation fails, leaving messaging on keys that are past their policy '
             'lifetime.',
        inject=_inject_rotation, detect=_detect_rotation, criteria=_criteria_rotation,
        cleanup=_cleanup_rotation,
        actions=[
            A('verify', 'Check Bob\'s key certificate', 'Verifies the CA signature on Bob\'s directory entry.',
              'investigate', verify_directory),
            A('retry', 'Retry the rotation now', 'Runs a new BB84 + ML-KEM exchange with key confirmation.',
              'fix', retry_rotation),
            A('refetch', 'Re-publish Bob\'s key from his device', 'Replaces the directory entry with the key on '
              'Bob\'s device, freshly signed.', 'fix', refetch_key),
            A('extend', 'Extend the rotation policy', 'Raises the limit to 200 messages. Hides the symptom.',
              'contain', extend_policy),
        ]),
    'detector_blinding': dict(
        title='Detector blinding attack', severity='critical', area='Quantum channel',
        what='Bright light takes control of Bob\'s photon detectors on the 10 km link. The error rate stays '
             'clean and the key rate looks plausible, so the usual QKD checks miss it.',
        inject=_inject_blind, detect=_detect_blind,
        criteria=lambda e, inc, s: [
            crit('Detector passes the physics checks (test slots, key rate)', s['qpcv']['valid'],
                 'passing' if s['qpcv']['valid'] else
                 f"test slots at {s['qkd']['test_slots']['ratio']:.0%} of normal rate"),
            crit('Quantum key exchange succeeds', not s['qkd']['aborted'],
                 'aborted' if s['qkd']['aborted'] else f"{s['qkd']['final_bits']:,} secret bits"),
            crit('Error rate under 5%', s['qkd']['qber'] < 0.05, f"{s['qkd']['qber']:.1%}"),
        ],
        actions=[
            A('watchdog', 'Install an optical power watchdog', 'Detects bright-light control at Bob\'s detectors. '
              'Takes about 2 cycles.', 'fix', install_watchdog),
            A('reroute', 'Reroute to the backup fibre', 'Changes the fibre. The attack is on Bob\'s detectors.',
              'fix', reroute),
            A('hold', 'Stay in PQC-only mode', 'Contains the risk; does not fix it.', 'contain', hold_pqc),
        ]),
    'rsa_break': dict(
        title='RSA-4096 broken by a quantum computer', severity='critical', area='Integrity and compliance',
        what='A cryptographically relevant quantum computer appears. Every file protected only by RSA can now '
             'be decrypted from harvested copies.',
        inject=_inject_rsa, detect=_detect_rsa, criteria=_criteria_rsa,
        actions=[
            A('inventory', 'List RSA-dependent files', 'Shows exactly what is exposed.', 'investigate', inventory),
            A('ban', 'Block classical encryption', 'New files can never use RSA again.', 'fix', ban_classical),
            A('reencrypt', 'Re-encrypt exposed files', 'Decrypts each file and encrypts it again through the '
              'pipeline. The advisor chooses the configuration.', 'fix', reencrypt),
        ]),
    'advisor_drift': dict(
        title='Advisor input drift', severity='high', area='AI and data',
        what='A telemetry bug silently changes the units of one advisor input. Decisions keep coming, but '
             'they are made on wrong data.',
        inject=_inject_drift_ai, detect=_detect_drift_ai, criteria=_criteria_drift_ai,
        actions=[
            A('inspect', 'Inspect the drift and its impact', 'Shows drift scores and compares the advisor\'s '
              'answer with and without the bug.', 'investigate', inspect_drift),
            A('freeze', 'Freeze the advisor', 'Every decision goes to a person. Safe but slow.', 'contain',
              freeze_advisor),
            A('fix', 'Roll back the telemetry agent', 'Restores millisecond units. Needs a clean window to '
              'confirm.', 'fix', fix_units),
        ]),
    'message_replay': dict(
        title='Message replay attack', severity='high', area='Endpoints and keys',
        what='An attacker captures a payment approval and replays it, hoping it is acted on twice.',
        inject=_inject_replay, each_cycle=_replay_cycle, detect=_detect_replay, criteria=_criteria_replay,
        cleanup=_cleanup_replay,
        actions=[
            A('trace', 'Trace the replays', 'Identifies the source and what was replayed.', 'investigate',
              trace_replay),
            A('block', 'Block the source at the gateway', 'Stops the replay traffic.', 'fix', block_source),
            A('rekey', 'Rotate the session keys', 'Old messages now fail as expired. Attempts continue.',
              'contain', rekey_session),
        ]),
}

NEW_DRILLS['forged_telemetry'] = dict(
    title='Forged device telemetry', severity='high', area='Endpoints and keys',
    what='An attacker injects fake device reports to make the system think the device is overloaded and '
         'nearly out of battery.',
    inject=_inject_forgery, detect=_detect_forgery, criteria=_criteria_forgery, cleanup=_cleanup_forgery,
    actions=[
        A('trace', 'Trace the forged reports', 'Shows the source, why each report failed, and what would have '
          'happened had one been accepted.', 'investigate', trace_forgery),
        A('block', 'Block the source at the gateway', 'Stops the forged traffic.', 'fix', block_source_forgery),
        A('rotate', 'Rotate the device telemetry key', 'Re-enrols the device with a fresh ML-DSA key. Does not '
          'stop the attempts.', 'contain', rotate_telemetry_key),
    ])

AREAS = {'fibre_tap': 'Quantum channel', 'sensor_spoof': 'Quantum channel', 'fibre_drift': 'Quantum channel',
         'device_overload': 'Endpoints and keys', 'poisoned_batch': 'AI and data',
         'audit_tamper': 'Integrity and compliance'}
for _k, _a in AREAS.items():
    CATALOGUE[_k]['area'] = _a
CATALOGUE.update(NEW_DRILLS)


def catalogue_view():
    return [dict(kind=k, title=v['title'], severity=v['severity'], what=v['what'], area=v['area'],
                 actions=[dict(id=a['id'], label=a['label'], kind=a['kind']) for a in v['actions']])
            for k, v in CATALOGUE.items()]
