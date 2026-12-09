"""End-to-end checks for the X-QSO simulation.

    python backend/tests/test_xqso.py      (or: pytest backend/tests)

Uses throwaway data folders; trains nothing if backend/models exists. The zero-knowledge
checks start a real hub and its device agents on free ports and stop them afterwards.
"""

import atexit
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import ssl as _ssl

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'backend'))

from xqso import defense, kbr, mac, mixer, pqc, qkd  # noqa: E402
from xqso.engine import Engine  # noqa: E402

ENGINE = None
STACK = None


def engine():
    global ENGINE
    if ENGINE is None:
        ENGINE = Engine(Path(tempfile.mkdtemp()), log=lambda *_: None)
    return ENGINE


def _free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Stack:
    """A hub plus Alice's phone, Bob's phone and Bob's vault, each its own process."""

    def __init__(self, args=()):
        port = _free_port()
        self.data = Path(tempfile.mkdtemp())
        self.tls = '--mtls' in args
        self.base = 'https://localhost:8443' if self.tls else f'http://127.0.0.1:{port}'
        self.tokens = {}
        env = dict(os.environ, XQSO_DATA=str(self.data), XQSO_PORT=str(port),
                   XQSO_AGENT_PORT_BASE=str(_free_port()), PYTHONUNBUFFERED='1')
        new_group = dict(creationflags=subprocess.CREATE_NEW_PROCESS_GROUP) if os.name == 'nt' \
            else dict(start_new_session=True)
        self.proc = subprocess.Popen([sys.executable, str(ROOT / 'run.py'), *args], env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **new_group)
        atexit.register(self.stop)
        self.http = httpx.Client(timeout=300)
        if self.tls:                                # wait for the CA, then trust it and present the client cert
            while not (self.data / 'tls' / 'client.key').exists():
                time.sleep(0.5)
            time.sleep(0.5)
            ctx = _ssl.create_default_context(cafile=str(self.data / 'tls' / 'ca.crt'))
            ctx.load_cert_chain(self.data / 'tls' / 'client.crt', self.data / 'tls' / 'client.key')
            self.http = httpx.Client(timeout=300, verify=ctx)
        deadline = time.time() + 300
        while time.time() < deadline:
            try:
                if len(self.agents()) >= 3 and self.get('/api/zk/proof')['zero_knowledge']:
                    return                         # agents enrolled and start-up key wipe done
            except httpx.HTTPError:
                pass
            time.sleep(1)
        raise RuntimeError('The hub and its agents did not start within 300 s')

    def stop(self):
        if self.proc.poll() is None:               # take the agents (child processes) down too
            if os.name == 'nt':
                subprocess.run(['taskkill', '/T', '/F', '/PID', str(self.proc.pid)], capture_output=True)
            else:
                os.killpg(self.proc.pid, signal.SIGTERM)

    def get(self, path, **kw):
        return self.http.get(self.base + path, **kw).json()

    def post(self, path, body=None):
        return self.http.post(self.base + path, json=body or {}).json()

    def agents(self):
        return self.get('/api/zk/agents')

    def record(self, party):
        return next(a for a in self.agents() if a['party'] == party and a['current'] and not a['revoked'])

    def agent(self, party):
        return self.record(party)['url']

    def setup_code(self, party):
        """What the owner reads from the new device's SETUP-CODE.txt (the code in the box)."""
        a = self.record(party)
        text = (self.data / 'agents' / f"{a['party']}-{a['label']}" / 'SETUP-CODE.txt').read_text()
        return re.search(r': ([A-Z0-9]{5}-[A-Z0-9]{5})', text).group(1)

    def auth(self, party):
        """Sign in as the device's owner; a new device is set up with its code first."""
        url, owner = self.agent(party), self.http.get(self.agent(party) + '/owner').json()
        body = dict(passcode=f'passcode-{party}')
        if not owner['has_passcode']:
            body['setup_code'] = self.setup_code(party)
        r = self.http.post(url + '/owner/login', json=body)
        assert r.status_code == 200, r.text
        return {'Authorization': f"Bearer {r.json()['token']}"}

    def allow_drills(self, *parties):
        for p in parties:
            r = self.http.post(self.agent(p) + '/owner/drills', json=dict(minutes=30), headers=self.auth(p))
            assert r.status_code == 200 and r.json()['drills_allowed'], r.text

    def drill(self):
        return self.get('/api/incidents')['active']

    def wait(self, pred, seconds):
        deadline = time.time() + seconds
        while time.time() < deadline:
            d = self.drill()
            if pred(d):
                return d
            time.sleep(1.5)
        return self.drill()


def stack():
    global STACK
    if STACK is None:
        STACK = Stack()
    return STACK


def test_bb84_clean_channel_agrees():
    ka, kb, s = qkd.run(distance_km=10, noise=0.01)
    assert ka == kb and len(ka) >= 32, s
    assert s['qber'] < 0.05 and s['residual_errors'] == 0


def test_bb84_detects_intercept_resend():
    ka, _, s = qkd.run(eve=1.0)
    assert ka is None and s['aborted'] and s['qber'] > 0.15, s['qber']


def test_kbr_states_and_safety():
    assert kbr.compute(0.01, 9e5, 0, 30, 90, 20, 200)['state'] == 'NORMAL'
    assert kbr.compute(0.01, 9e5, 0, 95, 90, 20, 200)['kbr'] <= 0.20          # device stressed
    assert kbr.compute(0.01, 9e5, 2, 30, 90, 20, 200)['kbr'] >= 0.80          # threat elevated
    assert kbr.compute(0.01, 9e5, 0, 30, 90, 20, 200, override=1.0)['kbr'] == 0.95  # never single-source
    assert kbr.compute(0.25, 0, 0, 30, 90, 20, 200, aborted=True, override=0.9)['kbr'] == 0.0


def test_mixer_is_deterministic_given_salt():
    secret, _ = pqc.exchange()
    q = bytes(range(32))
    k1, n, salt = mixer.blend(q, secret, 1.0, ctx=b'a')
    k2, _, _ = mixer.blend(q, secret, n / 32, salt, ctx=b'a')
    assert k1 == k2 and n == 32
    # Full-secret combiner: every byte of BOTH secrets changes the key, and so does the context
    # (the old truncating combiner kept only 2 ML-KEM bytes at KBR 0.95).
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    assert all(mixer.blend(q, flip(secret, i), 1.0, salt, ctx=b'a')[0] != k1 for i in range(32))
    assert all(mixer.blend(flip(q, i), secret, 1.0, salt, ctx=b'a')[0] != k1 for i in range(32))
    assert mixer.blend(q, secret, 1.0, salt, ctx=b'b')[0] != k1
    assert mixer.blend(q[:31], secret, 1.0, salt)[1] == 0              # no whole QKD block: ML-KEM only
    assert mixer.blend(q, secret, 0.95, salt, kdf=2)[0] == mixer.blend(q, flip(secret, 31), 0.95, salt, kdf=2)[0]


def test_allocation_keeps_hard_rules():
    from xqso import orchestrator
    for policy in ('mpc', 'reactive', 'fixed', 'qkd'):
        o = orchestrator.Orchestrator(policy)
        seen = set()
        for i in range(30):
            q = 0.01 + 0.004 * i
            d = o.step(q < 0.11, q, os.urandom(96) if q < 0.11 else b'', 2, 8, reactive=0.7)
            blocks = d['hybrid_sensitive'] + d['hybrid_normal']
            assert len(d['keys']) == blocks and all(len(k) == 32 for k in d['keys'])
            assert d['hybrid_sensitive'] == 2 or d['hybrid_normal'] == 0     # sensitive sessions first
            assert not seen & set(d['keys']) and len(set(d['keys'])) == blocks  # each block used once
            seen |= set(d['keys'])
    assert orchestrator.Orchestrator('pqc').step(True, 0.01, bytes(96), 2, 8)['keys'] == []


def test_audit_chain_detects_edits():
    e = engine()
    e.store.audit('test', dict(note='record to tamper with'), e.signer)
    assert e.store.audit_verify(e.signer)['ok']
    id_, original = e.store.audit_tamper()
    assert not e.store.audit_verify(e.signer)['ok']
    e.store.audit_restore(id_, original)
    assert e.store.audit_verify(e.signer)['ok']


def test_qpcv_catches_spoofed_telemetry():
    e = engine()
    e.tick()
    r = defense.telemetry_injection(e.advisor, e.features(e.latest['qkd']))
    assert r['undefended']['compromised'] and not r['defended']['compromised']


def test_incident_drill_resolves_only_on_a_real_fix():
    e = engine()
    inc = e.start_incident('sensor_spoof')
    for _ in range(2):
        e.tick()
    assert e.incident['status'] == 'detected'
    e.incident_action(inc['id'], 'sensor')            # partial fix: the tap is still there
    for _ in range(6):
        e.tick()
    assert e.incident['status'] == 'mitigating'
    assert any(not c['ok'] for c in e.incident['criteria'])
    e.incident_action(inc['id'], 'reroute')           # completes the fix
    for _ in range(6):
        e.tick()
    assert e.incident['status'] == 'resolved', e.incident['criteria']


def test_blinding_detected_on_a_short_link():
    for _ in range(5):
        _, _, honest = qkd.run(distance_km=10)
        _, _, blind = qkd.run(distance_km=10, blind=True)
        rate = lambda s: dict(qber=s['qber'], key_rate_bps=s['key_rate_bps'])
        assert defense.qpcv(rate(honest), honest, 10)[0]            # no false alarm
        assert not defense.qpcv(rate(blind), blind, 10)[0]           # caught by test slots


def test_pqc_is_constant_time_openssl():
    secret, stats = pqc.exchange('ML-KEM-768')
    assert stats['constant_time'] and len(secret) == 32
    s = pqc.Signer('ML-DSA-65')
    sig, _ = s.sign(b'msg')
    assert s.verify(b'msg', sig) and not s.verify(b'other', sig)


def test_forged_telemetry_never_accepted():
    e = engine()
    inc = e.start_incident('forged_telemetry')
    for _ in range(4):
        e.tick()
    assert e.incident['status'] == 'detected' and e.telemetry_stats['forged_accepted'] == 0
    assert e.latest['device']['cpu'] < 90                             # the fake 99% never reached the engine
    e.incident_action(inc['id'], 'block')
    for _ in range(5):
        e.tick()
    assert e.incident['status'] == 'resolved', e.incident['criteria']


def test_signed_telemetry_stops_evasion():
    r = defense.evasion(engine().advisor, trials=500, eps=0.2)
    st = r['signed_telemetry']
    assert st['caused_by_attack'] == 0.0
    assert st['forged_reports_rejected'] == st['forged_reports_checked'] > 0


def test_mac_meets_prd_targets():
    s = mac.simulate()['summary']
    assert s['transition_fp_mac'] < 0.10        # FR-MAC-02
    assert s['phase_accuracy'] > 0.95           # FR-MAC-01
    assert s['peak_fp_naive'] > 0.30            # the problem MAC solves


# ------------------------------------------------- zero-knowledge hub (SEC-03)

def test_hub_holds_no_user_keys():
    p = stack().get('/api/zk/proof')
    assert p['zero_knowledge'] and p['user_private_keys_held'] == 0 and p['qkd_keys_in_hub_keystore'] == 0
    assert not p['file_decryption_keys_held']


def test_new_device_needs_its_setup_code():
    s = stack()
    url = s.agent('bob')
    assert not s.http.get(url + '/owner').json()['has_passcode']
    # A stranger who reaches the new device first cannot claim it without the code from the box.
    assert s.http.post(url + '/owner/login', json=dict(passcode='attacker-pass')).status_code == 400
    assert s.http.post(url + '/owner/login', json=dict(passcode='attacker-pass',
                                                       setup_code='AAAAA-AAAAA')).status_code == 401
    code = s.setup_code('bob')
    s.auth('bob')                                                      # the owner, with the real code
    a = s.record('bob')
    d = s.data / 'agents' / f"{a['party']}-{a['label']}"
    assert not (d / 'SETUP-CODE.txt').exists() and not (d / 'agent.key').exists()
    assert json.loads((d / 'keywrap.json').read_text())['kind'] == 'passcode'
    assert s.http.post(url + '/owner/login', json=dict(passcode='attacker-pass',   # the code works once
                                                       setup_code=code)).status_code == 401


def test_file_roundtrip_all_configs_only_vault_decrypts():
    s = stack()
    data = b'diagnosis: confidential ' * 500
    for cfg in (None, 'CLASSICAL', 'POST_QUANTUM', 'QUANTUM_HYBRID', 'MAXIMUM_QUANTUM'):
        q = dict(name='patient.txt', **({'config': cfg} if cfg else {}))
        r = s.http.post(s.agent('alice') + '/files/encrypt', params=q, content=data, headers=s.auth('alice'))
        assert r.status_code == 200, r.text
        fid = r.json()['id']
        out = s.http.post(s.agent('bob-vault') + f'/files/{fid}/decrypt', headers=s.auth('bob-vault'))
        assert out.content == data and all(c['ok'] for c in __import__('json').loads(out.headers['X-Checks'])), cfg
        assert s.http.post(s.agent('alice') + f'/files/{fid}/decrypt', headers=s.auth('alice')).status_code == 403
    assert s.get('/api/zk/proof')['zero_knowledge']


def test_messages_reject_tampering():
    s = stack()
    ok = s.http.post(s.agent('alice') + '/send', json=dict(to='bob', text='hello'), headers=s.auth('alice')).json()['id']
    bad = s.http.post(s.agent('bob') + '/send', json=dict(to='alice', text='hi', corrupt=True),
                      headers=s.auth('bob')).json()['id']
    time.sleep(2)
    got = {r['id']: r for r in s.http.get(s.agent('bob') + '/status').json()['received']}
    assert got[ok]['ok']
    back = {r['id']: r for r in s.http.get(s.agent('alice') + '/status').json()['received']}
    assert not back[bad]['ok'] and 'signature' in back[bad]['reason']


def test_devices_open_only_for_their_owner():
    s = stack()
    v, a = s.agent('bob-vault'), s.agent('alice')
    s.auth('bob-vault')                                                 # passcode is set
    fid = s.get('/api/files')[0]['id']
    assert s.http.post(v + f'/files/{fid}/decrypt').status_code == 401  # no sign-in
    assert s.http.get(a + '/inbox').status_code == 401
    assert s.http.post(a + '/send', json=dict(to='bob', text='x')).status_code == 401
    assert s.http.post(v + f'/files/{fid}/decrypt', headers={'Authorization': 'Bearer forged'}).status_code == 401
    codes = [s.http.post(v + '/owner/login', json=dict(passcode='wrong-guess')).status_code for _ in range(6)]
    assert codes[:5] == [401] * 5 and codes[5] == 429                   # locked after 5 wrong guesses
    forged = s.http.post(v + '/qkd', json=dict(qkd_id='x', key='AAAA', purpose='file', from_device='alice'))
    assert forged.status_code == 403                                    # unsigned QKD key refused


def _pid_on_port(port):
    out = subprocess.run(['netstat', '-ano', '-p', 'TCP'], capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[1].endswith(f':{port}') and parts[3] == 'LISTENING':
            return int(parts[4])


def test_keys_sealed_at_rest_after_restart():
    if os.name != 'nt':
        return                                                         # uses netstat / taskkill
    s = stack()
    s.auth('alice')
    old = s.record('alice')
    subprocess.run(['taskkill', '/F', '/PID', str(_pid_on_port(old['port']))], capture_output=True)
    deadline = time.time() + 120                                       # the hub restarts the crashed device
    while time.time() < deadline:
        try:
            a = s.record('alice')
            if a['port'] != old['port'] and s.http.get(a['url'] + '/status').json()['sealed']:
                break
        except (httpx.HTTPError, StopIteration):
            pass
        time.sleep(1)
    url = s.agent('alice')
    st = s.http.get(url + '/status').json()
    assert st['sealed'] and st['device_id'] == old['device_id']        # same device, keys still sealed
    assert s.http.post(url + '/owner/login', json=dict(passcode='not-the-passcode')).status_code == 401
    assert s.http.get(url + '/status').json()['sealed']
    s.auth('alice')                                                    # the owner unseals it
    assert not s.http.get(url + '/status').json()['sealed']


def test_drills_need_the_owners_consent():
    s = stack()
    r = s.http.post(s.base + '/api/incidents', json=dict(kind='message_replay'))
    assert r.status_code == 409 and 'allow drills' in r.json()['detail'], r.text


def test_stolen_device_needs_revoke():
    s = stack()
    s.allow_drills('alice', 'bob')
    iid = s.post('/api/incidents', dict(kind='stolen_device'))['id']
    s.wait(lambda d: d['status'] == 'detected', 30)
    s.post(f'/api/incidents/{iid}/actions/rekey')        # wrong first move: the stolen phone joins the rekey
    d = s.wait(lambda d: False, 6)
    assert d['status'] != 'resolved'
    reads = next(c for c in d['criteria'] if 'newest' in c['label'])
    assert not reads['ok'], d['criteria']                # the thief still decrypts live traffic
    s.post(f'/api/incidents/{iid}/actions/revoke')       # revoke and enrol a replacement device
    d = s.wait(lambda d: d['status'] == 'resolved', 180)
    assert d['status'] == 'resolved', d['criteria']
    assert d['criteria'] and all(c['ok'] for c in d['criteria'])


def test_every_explanation_is_signed():
    e = engine()
    e.tick()
    x = json.loads(json.dumps(e.explain(e.latest['advisor']['features'])))   # as a client would receive it
    assert x['signature']['alg'] == 'ML-DSA-65' and e.verify_explanation(x)['valid']   # FR-XAI-03
    x['recommendation'] = 'CLASSICAL' if x['recommendation'] != 'CLASSICAL' else 'POST_QUANTUM'
    assert not e.verify_explanation(x)['valid']
    assert e.latest['advisor']['signature']['sig']                              # the live cycle signs too


def test_oqsi_weights_configurable_and_audited():
    e = engine()
    e.tick()
    before = e.latest['oqsi']['weights']['alpha']
    r = e.set_oqsi_bias(dict(qkd=3, pqc=1, context=1))
    e.tick()
    assert e.latest['oqsi']['weights']['alpha'] > before and r['audit']['audit_hash']      # FR-OQSI-04
    try:
        e.set_oqsi_bias(dict(qkd=50))
        raise AssertionError('out-of-range weight accepted')
    except ValueError:
        pass
    e.set_oqsi_bias(dict(qkd=1, pqc=1, context=1))


def test_migration_rolls_back_one_phase_live():
    e = engine()
    e.set_params(migration_month=20)
    before = e.migration_phase()
    r = e.rollback_phase()
    assert e.migration_phase() == before - 1 and r['ms'] < 1000 and r['audit']['audit_hash']   # FR-MAC-04


def test_retrain_promotes_only_a_verified_model():
    import shutil
    from xqso import xaisa
    keep = xaisa.MODEL_DIR
    tmp = Path(tempfile.mkdtemp()) / 'models'
    shutil.copytree(keep, tmp)
    xaisa.MODEL_DIR = tmp
    try:
        live = xaisa.Advisor(lambda *_: None)
        before = (tmp / 'member_0.json').read_bytes()
        bad = xaisa.retrain_verified(live, label_noise=3.0, n=8000, log=lambda *_: None)   # labels close to random
        assert not bad['promoted'] and (tmp / 'member_0.json').read_bytes() == before        # FR-XAI-06
        assert next(c for c in bad['checks'] if 'SHAP' in c['label'])['ok']
    finally:
        xaisa.MODEL_DIR = keep


def test_malware_scan_on_upload():
    from xqso import content
    assert content.check_upload('ok.txt', b'routine ward report ' * 100)['bytes'] > 0
    for sample in (content.EICAR, b'padding ' * 10 + content.EICAR):
        try:
            content.check_upload('x.txt', sample)
            raise AssertionError('EICAR not caught')
        except ValueError:
            pass
    if content._engine():                                                # Windows AMSI available
        try:
            content.check_upload('t.txt', b'AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386')
            raise AssertionError('AMSI test sample not caught')
        except ValueError as e:
            assert 'antivirus' in str(e)                                  # SEC-07


def test_encryption_works_with_the_advisor_offline():
    s = stack()
    assert s.post('/api/xaisa/offline', dict(offline=True))['offline']
    try:
        r = s.http.post(s.agent('alice') + '/files/encrypt', params=dict(name='note.txt'), content=b'routine note',
                        headers=s.auth('alice'))
        assert r.status_code == 200 and r.json()['explanation']['source'] == 'policy', r.text   # REL-04
    finally:
        s.post('/api/xaisa/offline', dict(offline=False))


def test_blend_adapts_within_500ms():
    s = stack()
    s.post('/api/params', dict(threat=0))
    t0 = time.perf_counter()
    s.post('/api/params', dict(threat=2))
    k = s.get('/api/state')['snapshot']['kbr']
    elapsed = (time.perf_counter() - t0) * 1e3
    a = s.get('/api/kbr/adaptation')['recent'][-1]
    # SC-02: the new safety envelope applies at once; the MPC allocation stays inside its band
    assert k['state'] == 'THREAT_ELEVATED' and k['kbr'] <= k['band'][1] and elapsed < 500, (k, elapsed)
    assert a['ms'] < 500
    s.post('/api/params', dict(threat=1))


def test_100mb_file_streams_within_30s():
    s = stack()
    data = os.urandom(100 * 2 ** 20)
    t0 = time.perf_counter()
    r = s.http.post(s.agent('alice') + '/files/encrypt', params=dict(name='scan.bin'), content=data,
                    headers=s.auth('alice'), timeout=600)
    enc = time.perf_counter() - t0
    assert r.status_code == 200, r.text
    t0 = time.perf_counter()
    out = s.http.post(s.agent('bob-vault') + f"/files/{r.json()['id']}/decrypt", headers=s.auth('bob-vault'), timeout=600)
    dec = time.perf_counter() - t0
    assert out.status_code == 200 and out.content == data and enc < 30 and dec < 30, (enc, dec)
    print(f'   100 MB: encrypt {enc:.1f} s, decrypt {dec:.1f} s')


def test_backups_are_verified():
    s = stack()
    b = s.post('/api/backups')
    assert b['verified'] and b['files'] >= 1 and 'xqso.db' in b['contents']                    # REL-03
    assert s.get('/api/backups')['backups'][0]['name'] == b['name']


def test_tls_key_exchange_is_post_quantum():
    if _ssl.OPENSSL_VERSION_INFO < (3, 5):
        print('   skipped: needs Python linked to OpenSSL 3.5+ (.venv)')
        return
    s = Stack(('--mtls',))
    try:
        assert len(s.agents()) == 3 and all(a['url'].startswith('https://') for a in s.agents())
        assert s.http.get(s.agent('alice') + '/status').json()['device_id']          # agents speak TLS too
        conf = s.data / 'tls' / 'classical.cnf'
        conf.write_text((s.data / 'tls' / 'openssl-pq.cnf').read_text().replace(
            'X25519MLKEM768:SecP256r1MLKEM768', 'X25519:P-256'))
        probe = ('import httpx, ssl, sys; d = sys.argv[1]; c = ssl.create_default_context(cafile=d + "/ca.crt"); '
                 'c.load_cert_chain(d + "/client.crt", d + "/client.key"); '
                 'print(httpx.get("https://localhost:8443/api/zk/proof", verify=c).status_code)')
        hybrid = subprocess.run([sys.executable, '-c', probe, str(s.data / 'tls')], capture_output=True, text=True)
        classical = subprocess.run([sys.executable, '-c', probe, str(s.data / 'tls')], capture_output=True,
                                   text=True, env=dict(os.environ, OPENSSL_CONF=str(conf)))
        assert hybrid.stdout.strip() == '200', hybrid.stderr[-300:]
        assert classical.returncode != 0 and 'SSL' in classical.stderr, classical.stdout   # classical-only refused
    finally:
        s.stop()


if __name__ == '__main__':
    tests = [v for k, v in dict(globals()).items() if k.startswith('test_')]
    for t in tests:
        t()
        print('ok ', t.__name__)
    print(f'{len(tests)} checks passed')
