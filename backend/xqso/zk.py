"""Zero-knowledge hub (SEC-03).

The hub never holds a user's private keys or plaintext. It keeps:
  directory    each party's current device: public keys only, signed by the hub CA
  revocations  fingerprints of revoked device keys
  relay        store-and-forward queues of ciphertext wires, plus a network tap
               (what any observer of the network could capture)
  files        encrypted envelopes and their metadata

Device agents (agent.py) run as separate processes and hold the keys. The hub
starts them, but each agent generates its own keys and only ever sends public
keys here. QKD keys go agent-to-agent over a direct link, never through the hub.
"""

import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path

import httpx

from .store import canonical

b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode
DEFAULT_LABELS = {'alice': 'phone', 'bob': 'phone', 'bob-vault': 'vault'}
DEVICE_NAMES = {'alice': "Alice's phone", 'bob': "Bob's phone", 'bob-vault': "Bob's vault"}
# Drills that act on devices need their owners' consent first.
DRILL_DEVICES = {'stolen_device': ('alice', 'bob'), 'key_rotation': ('alice', 'bob'),
                 'message_replay': ('alice', 'bob'), 'rsa_break': ('alice', 'bob-vault')}


def fingerprint(pk):
    return hashlib.sha3_256(pk).hexdigest()[:16]


class ZKHub:
    def __init__(self, engine, data_dir, hub_url, port_base=8101, tls=None):
        self.e = engine
        self.dir = Path(data_dir)
        self.state_file = self.dir / 'zk.json'
        self.hub_url, self.port_base, self.tls = hub_url, port_base, tls
        self.token = secrets.token_hex(16)
        self.lock = threading.RLock()
        self.arrived = threading.Condition(self.lock)   # wakes long-polling agents
        self.generation = 0                             # bumped on revocation, so agents re-read it
        self.agents = {}                      # device_id -> public record
        self.directory = {}                   # party -> signed entry
        self.queues = defaultdict(list)       # device_id -> wires waiting for pickup
        self.tap = deque(maxlen=2000)         # every wire that crossed the network
        self.tap_index = {}
        self.procs = {}                       # (party, label) -> Popen
        self.allocated = set()
        self.stopping = False
        self.heartbeats = deque(maxlen=300)
        self.decrypt_log = deque(maxlen=100)
        st = json.loads(self.state_file.read_text()) if self.state_file.exists() else {}
        self.revoked = set(st.get('revoked', []))
        self.labels = st.get('labels', dict(DEFAULT_LABELS))
        self.migrated = st.get('migrated', False)
        self.scheme = 'https' if tls else 'http'
        self.client = httpx.Client(timeout=60, headers={'X-Hub-Token': self.token},   # drill traffic only
                                   verify=__import__('ssl').create_default_context(cafile=str(tls / 'ca.crt'))
                                   if tls else True)

    def save(self):
        self.state_file.write_text(json.dumps(dict(revoked=sorted(self.revoked), labels=self.labels,
                                                   migrated=self.migrated), indent=2))

    # ------------------------------------------------------------ processes
    def _free_port(self):
        # Ports already handed out count as used even before their agent has bound them.
        used = {a['port'] for a in self.agents.values()} | self.allocated
        p = self.port_base
        while True:
            if p not in used:
                with socket.socket() as s:
                    if s.connect_ex(('127.0.0.1', p)) != 0:
                        self.allocated.add(p)
                        return p
            p += 1

    def spawn(self, party, label):
        port = self._free_port()
        env = dict(os.environ, XQSO_AGENT_TOKEN=self.token, PYTHONUNBUFFERED='1')
        cmd = [sys.executable, '-m', 'xqso.agent', '--party', party, '--label', label, '--port', str(port),
               '--hub', self.hub_url, '--data', str(self.dir / 'agents')]
        if self.tls:
            cmd += ['--hub-ca', str(self.tls / 'ca.crt')]
            env.update(XQSO_CLIENT_CERT=str(self.tls / 'client.crt'), XQSO_CLIENT_KEY=str(self.tls / 'client.key'))
        flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
        (self.dir / 'agents').mkdir(parents=True, exist_ok=True)
        log = open(self.dir / 'agents' / f'{party}-{label}.log', 'ab')
        self.procs[(party, label)] = subprocess.Popen(cmd, cwd=Path(__file__).resolve().parents[1], env=env,
                                                      stdout=log, stderr=subprocess.STDOUT, creationflags=flags)
        return port

    def supervise(self):
        """Restart agents that crash. qiskit_aer's native extension intermittently dies with an
        access violation while importing on Windows (about 1 start in 3), before the agent enrols."""
        retries = defaultdict(int)
        while True:
            time.sleep(1)
            for (party, label), p in list(self.procs.items()):
                code = p.poll()
                if self.stopping or code in (None, 0) or self.labels.get(party) != label or retries[(party, label)] >= 5:
                    continue                      # running, shut down on purpose, retired, or given up
                retries[(party, label)] += 1
                print(f'agent {party}/{label} exited with code {code:#x}; restarting', flush=True)
                self.spawn(party, label)

    def wait_for(self, party, label, timeout=90):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for d, a in list(self.agents.items()):
                if a['party'] == party and a['label'] == label:
                    return d
            time.sleep(0.2)
        raise RuntimeError(f'Agent {party}/{label} did not register within {timeout} s')

    def start_all(self):
        for party, label in self.labels.items():
            self.spawn(party, label)
        threading.Thread(target=self.supervise, daemon=True).start()

    def stop_all(self):
        self.stopping = True
        for p in self.procs.values():
            if p.poll() is None:
                p.terminate()

    # ------------------------------------------------------------ directory
    def _entry_body(self, device_id, dsa_pk, kem_ek, rsa_pk):
        return device_id.encode() + dsa_pk + kem_ek + (rsa_pk or '').encode()

    def register(self, body):
        if body.get('token') != self.token:
            raise PermissionError('Unknown agent: registration needs the token the hub gave its agents.')
        dsa_pk, kem_ek = unb64(body['dsa_pk']), unb64(body['kem_ek'])
        if fingerprint(dsa_pk) in self.revoked:
            raise PermissionError('This device key is revoked and cannot re-enrol.')
        with self.lock:
            rec = dict(party=body['party'], label=body['label'], device_id=body['device_id'], port=body['port'],
                       dsa_pk=dsa_pk, kem_ek=kem_ek, rsa_pk=body.get('rsa_pk'), registered=time.time())
            self.agents[body['device_id']] = rec
            if self.labels.get(body['party']) == body['label']:          # the party's current device
                sig = self.e.signer.sign(self._entry_body(rec['device_id'], dsa_pk, kem_ek, rec['rsa_pk']))[0]
                self.directory[body['party']] = dict(device_id=rec['device_id'], port=rec['port'], dsa_pk=dsa_pk,
                                                     kem_ek=kem_ek, rsa_pk=rec['rsa_pk'], sig=sig)
        return dict(ca_pk=b64(self.e.signer.pk))

    def directory_json(self, party):
        e = self.directory.get(party)
        if not e:
            raise KeyError(party)
        return dict(e, dsa_pk=b64(e['dsa_pk']), kem_ek=b64(e['kem_ek']), sig=b64(e['sig']))

    def directory_valid(self, party):
        e = self.directory.get(party)
        return bool(e) and self.e.signer.verify(self._entry_body(e['device_id'], e['dsa_pk'], e['kem_ek'],
                                                                 e['rsa_pk']), e['sig'])

    def device(self, device_id):
        a = self.agents[device_id]
        return dict(device_id=device_id, party=a['party'], label=a['label'], port=a['port'],
                    dsa_pk=b64(a['dsa_pk']), revoked=fingerprint(a['dsa_pk']) in self.revoked)

    def current(self, party):
        if party not in self.directory:
            raise RuntimeError(f'{party} has no enrolled device right now (a replacement may still be enrolling).')
        return self.directory[party]['device_id']

    def revoke(self, device_id):
        self.revoked.add(fingerprint(self.agents[device_id]['dsa_pk']))
        self.save()
        with self.arrived:
            self.generation += 1
            self.arrived.notify_all()

    def public_agents(self):
        cur = {p: e['device_id'] for p, e in self.directory.items()}
        return [dict(party=a['party'], label=a['label'], device_id=d, port=a['port'],
                     url=f"{self.scheme}://127.0.0.1:{a['port']}",
                     current=cur.get(a['party']) == d, revoked=fingerprint(a['dsa_pk']) in self.revoked,
                     dsa_fingerprint=fingerprint(a['dsa_pk']))
                for d, a in self.agents.items()]

    # ------------------------------------------------------------ relay
    def relay(self, wire):
        """Store-and-forward. The hub sees only ciphertext and routing metadata."""
        if wire.get('source') in self.e.blocked_sources:
            return False
        with self.lock:
            self.queues[wire['to_device']].append(wire)
            self.tap.append(wire)
            self.tap_index[wire['id']] = wire
            self.arrived.notify_all()
        return True

    def inbox(self, device_id, wait=0.0):
        """Long poll: returns as soon as a wire is queued (or a revocation lands), else after wait s."""
        with self.arrived:
            g = self.generation
            self.arrived.wait_for(lambda: self.queues[device_id] or self.generation != g, timeout=wait)
            out, self.queues[device_id] = self.queues[device_id], []
        return out

    def wires(self, kind='msg', from_device=None, to_party=None, since=0.0):
        out = []
        for w in list(self.tap):
            if w['type'] != kind or (from_device and w['from_device'] != from_device):
                continue
            if to_party and self.agents.get(w['to_device'], {}).get('party') != to_party:
                continue
            ts = (w.get('header') or {}).get('ts', 0)
            if ts >= since:
                out.append(w)
        return out

    # ------------------------------------------------------------ agent calls
    def url(self, device_id):
        return f"{self.scheme}://127.0.0.1:{self.agents[device_id]['port']}"

    def control(self, device_id, action, **body):
        r = self.client.post(f'{self.url(device_id)}/control/{action}', json=dict(body, token=self.token))
        r.raise_for_status()
        return r.json()

    def status(self, device_id):
        return self.client.get(f'{self.url(device_id)}/status').json()

    def owner(self, device_id, path, **body):
        """Act as the device's owner (drill traffic). Returns the agent's JSON."""
        r = self.client.post(f'{self.url(device_id)}{path}', json=body)
        r.raise_for_status()
        return r.json()

    def received(self, device_id, wire_id):
        return [r for r in self.status(device_id)['received'] if r['id'] == wire_id]

    def require_drill_consent(self, kind):
        missing = []
        for p in DRILL_DEVICES.get(kind, ()):
            try:
                st = self.status(self.current(p))
            except Exception:
                st = {}
            if st.get('sealed', True) or not st.get('drills_allowed'):
                missing.append(DEVICE_NAMES[p])
        if missing:
            raise ValueError(f"This drill acts on {' and '.join(missing)}. Their owner must unlock "
                             f"{'them' if len(missing) > 1 else 'it'} and allow drills first.")

    def announce(self):
        """Tell whoever started the platform which devices need their owner (codes stay on the device)."""
        for d, a in list(self.agents.items()):
            try:
                o = self.client.get(f'{self.url(d)}/owner').json()
            except httpx.HTTPError:
                continue
            if not o['has_passcode']:
                print(f"{DEVICE_NAMES.get(a['party'], d)} ({d}) is new. Its setup code is in {o['setup_file']}",
                      flush=True)
            elif o['sealed']:
                print(f"{DEVICE_NAMES.get(a['party'], d)} ({d}) is locked until its owner signs in.", flush=True)

    # ------------------------------------------------------------ files
    def store_file(self, fid, body, envelope_bytes):
        """Register an envelope the device has already streamed into objects/."""
        meta = dict(config=body['config'], kbr=body['kbr'], sensitivity=body['sensitivity'],
                    recommendation=body['recommendation'], overridden=body['overridden'], failover=body['failover'],
                    envelope_bytes=envelope_bytes, sender=body['sender'], recipient=body['recipient'], zk=True,
                    v=body.get('v', 3), advisor=body.get('advisor', 'model'))
        self.e.store.file_register(fid, body['name'], body['size'], meta)
        audit = self.e.store.audit('file', dict(file=fid, name=body['name'], config=body['config'],
                                                recommendation=body['recommendation'], overridden=body['overridden'],
                                                kbr=body['kbr'], sender=body['sender'], recipient=body['recipient'],
                                                zero_knowledge=True), self.e.signer)
        self.e.emit('file', 'info', f'Stored "{body["name"]}" for {body["recipient"]} '
                                    f'({body["config"].replace("_", " ").lower()}); the hub holds only ciphertext')
        return dict(id=fid, audit=audit)

    # ------------------------------------------------------------ proof
    def proof(self):
        """What the hub actually holds, checked from its own state."""
        ident = self.e.identity_fields()
        files = self.e.store.files()
        legacy = [f for f in files if not f['meta'].get('zk')]
        held = [k for k in ('kem_dk', 'kem_legacy_dk', 'rsa') if ident.get(k)]
        return dict(
            user_private_keys_held=len(held),         # private keys in the hub's identity besides its own
            file_decryption_keys_held=held, legacy_files_hub_can_decrypt=len(legacy),
            qkd_keys_in_hub_keystore=self.e.store.key_count(),
            hub_own_keys=['CA / audit signing key (ML-DSA-65)', 'edge-node telemetry key (ML-DSA-65)'],
            public_keys_in_directory=len(self.agents), ciphertexts_relayed=len(self.tap), files_stored=len(files),
            zero_knowledge=not held and not legacy and self.e.store.key_count() == 0,
        )

    def migrate_legacy(self):
        """Move files the hub could decrypt (pre-split) to the vault, then delete the hub's
        file keys so it can no longer decrypt anything."""
        legacy = [f for f in self.e.store.files() if not f['meta'].get('zk')]
        alice = self.current('alice')
        moved = []
        for f in legacy:
            name, data, _ = self.e.decrypt_legacy(f['id'])
            r = self.client.post(f'{self.url(alice)}/files/encrypt', params=dict(name=name), content=data)
            r.raise_for_status()
            self.e.store.file_delete(f['id'])
            moved.append(name)
        self.e.wipe_file_keys()
        self.migrated = True
        self.save()
        if moved:
            self.e.emit('zk', 'info', f'Moved {len(moved)} files to Bob\'s vault and deleted the hub\'s file keys')
        return moved
