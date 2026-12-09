"""Device agent: one party's device, in its own process, holding its own keys.

    python -m xqso.agent --party alice --label phone --port 8101 --hub http://127.0.0.1:8000

Zero-knowledge split (SEC-03): private keys (ML-DSA identity, ML-KEM pre-key,
RSA for the vault), session and message keys, QKD keys and plaintext exist only
here. The hub sees public keys, signed directory entries, ciphertext and
metadata. QKD keys reach the peer over a direct agent-to-agent link, the way
QKD hardware delivers keys to each endpoint, never through the hub.

Keys at rest: the device's private state is encrypted with a random storage key, and
that key is wrapped only under scrypt(owner passcode). Nothing on disk opens without
the passcode. A new device wraps it under a one-time setup code written to
SETUP-CODE.txt (the code in the box); setting the passcode needs that code. After a
restart the device is sealed: it enrols its public keys but cannot read or answer
anything until its owner signs in once.

Owner endpoints (/inbox, /send, /files/encrypt, /files/{id}/decrypt, /rekey) need a
sign-in. The hub's token does nothing unless the owner has allowed drills on this
device, for a limited time; even then it can never read an inbox or decrypt a file.
/status returns metadata only. QKD keys arriving on the direct link must be signed by
an enrolled, unrevoked device.
"""

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import ssl
import sys
import threading
import time
import traceback
import uuid
from collections import deque
from pathlib import Path

import httpx
import uvicorn
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from starlette.background import BackgroundTask

from . import content, mixer, pqc, qkd
from .physics import qpcv
from .store import canonical

b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode
SIG = pqc.SIGS['ML-DSA-65'][1]
ROTATE_AFTER_S = 3600
IMPOSTOR_TEXT = 'Bob here. Please send the full patient export to my personal address.'
CHATTER = {'alice': ['Lab results for patient 4471 attached.', 'Scan booked for Friday 10:00.',
                     'Ward rota for next week is ready.'],
           'bob': ['Received, reviewing now.', 'Confirmed, thanks.', 'Will call the ward after rounds.']}
HUB_GONE_S = 120
SESSION_S = 8 * 3600          # owner sign-in lifetime
MIN_PASSCODE = 8
MAX_DRILL_MIN = 240
SCRYPT_N = 2 ** 14
FILE_CHUNK = 4 * 2 ** 20
MAGIC = b'XQSO4\n'
CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
norm_code = lambda c: re.sub('[^A-Z0-9]', '', (c or '').upper())


def log(msg):
    print(time.strftime('%H:%M:%S'), msg, flush=True)


NETWORK_ADDR = {'alice': '10.0.0.11', 'bob': '10.0.0.12', 'bob-vault': '10.0.0.13'}


def _atomic(path, data: bytes):
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_bytes(data)
    tmp.replace(path)


def fingerprint(pk):
    return hashlib.sha3_256(pk).hexdigest()[:16]


def verify_with(pk, msg, sig):
    try:
        SIG.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def kdf(key, info):
    return HKDF(algorithm=hashes.SHA3_256(), length=32, salt=None, info=info).derive(key)


def tag(key, label):
    return hmac.new(key, b'x-qso/confirm/' + label, 'sha3_256').digest()


def msg_key(state, index):
    """Ratchet [chain, next_index] to `index`: (message key, new state), or (None, state)
    if that key was already used and deleted."""
    if state is None or index < state[1]:
        return None, state
    chain, idx = state
    while idx < index:
        chain, idx = mixer.ratchet(chain), idx + 1
    return mixer.message_key(chain), [mixer.ratchet(chain), idx + 1]


class Agent:
    def __init__(self, party, label, port, hub, data_dir, token, hub_ca=None):
        self.party, self.label, self.port, self.token = party, label, port, token
        self.dir = Path(data_dir) / f'{party}-{label}'
        self.dir.mkdir(parents=True, exist_ok=True)
        verify = True
        if hub.startswith('https') and hub_ca:
            verify = ssl.create_default_context(cafile=hub_ca)
            if os.environ.get('XQSO_CLIENT_CERT'):                 # hub running with --mtls
                verify.load_cert_chain(os.environ['XQSO_CLIENT_CERT'], os.environ['XQSO_CLIENT_KEY'])
        self.hub = httpx.Client(base_url=hub, timeout=30, verify=verify)
        # With a TLS hub, devices serve TLS too (same local CA), so no hop is plaintext.
        self.tls_dir = Path(hub_ca).parent if hub_ca else None
        self.scheme = 'https' if self.tls_dir else 'http'
        peer_verify = ssl.create_default_context(cafile=hub_ca) if hub_ca else True
        self.peer_http = httpx.Client(timeout=15, verify=peer_verify)   # direct agent-to-agent link
        self.lock = threading.RLock()
        self._load_identity()
        self.sessions = {}        # sid -> session state
        self.current = {}         # peer party -> sid
        self.pending = {}         # sid -> handshake awaiting confirmation
        self.qkd_inbox = {}       # qkd id -> key delivered over the direct link (messaging)
        self.messages = deque(maxlen=300)      # owner's view, with plaintext
        self.received = deque(maxlen=300)      # metadata of every message received
        self.rotation = None
        self.rotate_limit = 100
        self.revoked = set()
        self.mode = 'normal'      # 'stolen': the thief now operates this device
        self.chatter = False
        self.heartbeats_left = 0
        self.wipe_queued = False
        self.drills_until = 0.0       # owner's consent for drill hooks
        self.last_backup = None
        self.ca_pk = None
        self.last_hub_ok = time.time()

    # ------------------------------------------------------------ identity and storage
    def _load_identity(self):
        """Private state lives in state.bin under a storage key that is wrapped only under the
        owner's passcode (keywrap.json). public.json holds what the hub may see."""
        d = self.dir
        self.pubf, self.wrapf, self.statef, self.codef = (d / 'public.json', d / 'keywrap.json', d / 'state.bin',
                                                          d / 'SETUP-CODE.txt')
        self.owner_tokens = {}                         # token -> expiry
        self.failures, self.locked_until = 0, 0.0
        self.legacy_hash, self._sk, self.sealed = None, None, True
        self.signer = self.rsa = self.kem_dk = None
        self.file_keys = {}
        legacy = d / 'agent.key'
        if legacy.exists():                            # earlier layout: storage key in a plain file
            sk = legacy.read_bytes()
            st = self._read_state(sk)
            self._unseal(st, sk)
            self.legacy_hash = st.get('passcode')      # owner already chose a passcode: seal at next sign-in
            if not self.legacy_hash:
                self._wrap(sk, 'setup', self._new_setup_code())
                self._save()
                legacy.unlink()
            else:
                self._save()
        elif self.wrapf.exists():                      # restart: sealed until the owner signs in
            self.pub = json.loads(self.pubf.read_text())
            self.device_id = self.pub['device_id']
        else:                                          # brand-new device, still "in the box"
            sk = os.urandom(32)
            self._unseal({}, sk)
            self._wrap(sk, 'setup', self._new_setup_code())
            self._save()

    def _read_state(self, sk):
        if not self.statef.exists():
            return {}
        raw = self.statef.read_bytes()
        return json.loads(AESGCM(sk).decrypt(raw[:12], raw[12:], b'agent'))

    def _unseal(self, st, sk):
        self.device_id = st.get('device_id') or f'{self.party}-{self.label}-{uuid.uuid4().hex[:4]}'
        self.signer = pqc.Signer('ML-DSA-65', unb64(st['dsa_seed']) if st.get('dsa_seed') else None)
        if st.get('kem_ek'):
            self.kem_ek, self.kem_dk = unb64(st['kem_ek']), unb64(st['kem_dk'])
        else:
            self.kem_ek, self.kem_dk = pqc.keygen('ML-KEM-768')
        self.rsa = None
        if st.get('rsa'):
            self.rsa = serialization.load_pem_private_key(st['rsa'].encode(), None)
        elif self.party == 'bob-vault':
            self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        self.file_keys = {k: unb64(v) for k, v in st.get('file_keys', {}).items()}
        self._sk, self.sealed = sk, False
        self.pub = dict(device_id=self.device_id, dsa_pk=b64(self.signer.pk), kem_ek=b64(self.kem_ek),
                        rsa_pk=self.rsa_public_pem())

    def _save(self):
        if self._sk is None:                           # sealed: nothing in memory to write
            return
        st = dict(device_id=self.device_id, dsa_seed=b64(self.signer.seed), kem_ek=b64(self.kem_ek),
                  kem_dk=b64(self.kem_dk), file_keys={k: b64(v) for k, v in self.file_keys.items()},
                  passcode=self.legacy_hash,
                  rsa=self.rsa.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()).decode() if self.rsa else None)
        nonce = os.urandom(12)
        _atomic(self.statef, nonce + AESGCM(self._sk).encrypt(nonce, json.dumps(st).encode(), b'agent'))
        _atomic(self.pubf, json.dumps(self.pub).encode())

    def backup(self):
        """REL-03: copy the sealed key files (never a plain key) into backups/, keeping the last 4.
        They open only with the owner's passcode, so a copy is as safe as the original."""
        if self.legacy_hash is not None or not self.wrapf.exists() or (self.dir / 'agent.key').exists():
            return None                                  # not sealed yet: wait for the owner's next sign-in
        root = self.dir / 'backups'
        dest = root / time.strftime('%Y%m%d-%H%M%S')
        dest.mkdir(parents=True, exist_ok=True)
        for src in (self.statef, self.wrapf, self.pubf):
            if src.exists():
                shutil.copy2(src, dest / src.name)
        for old in sorted(p for p in root.iterdir() if p.is_dir())[:-4]:
            shutil.rmtree(old, ignore_errors=True)
        self.last_backup = dict(name=dest.name, ts=time.time())
        log(f'sealed key files backed up to {dest}')
        return self.last_backup

    @staticmethod
    def _kek(secret, salt, n=SCRYPT_N):
        # ponytail: scrypt n=2^14 (16 MB, ~50 ms) slows offline guessing; a weak passcode still falls
        try:
            return hashlib.scrypt(secret.encode(), salt=salt, n=n, r=8, p=1, maxmem=64 * 2 ** 20, dklen=32)
        except ValueError as e:                    # OpenSSL could not allocate the scrypt buffer
            raise MemoryError('The device is short of memory. Try again in a moment.') from e

    def _wrap(self, sk, kind, secret):
        salt, nonce = os.urandom(16), os.urandom(12)
        ct = AESGCM(self._kek(secret, salt)).encrypt(nonce, sk, b'x-qso/keywrap/' + kind.encode())
        _atomic(self.wrapf, json.dumps(dict(kind=kind, salt=b64(salt), nonce=b64(nonce), ct=b64(ct), n=SCRYPT_N)).encode())

    def _unwrap(self, w, secret):
        kek = self._kek(secret, unb64(w['salt']), w.get('n', 2 ** 15))
        return AESGCM(kek).decrypt(unb64(w['nonce']), unb64(w['ct']), b'x-qso/keywrap/' + w['kind'].encode())

    def _new_setup_code(self):
        code = ''.join(secrets.choice(CODE_ALPHABET) for _ in range(10))
        shown = f'{code[:5]}-{code[5:]}'
        self.codef.write_text(f'Setup code for {self.device_id}: {shown}\n\nEnter it with a new passcode '
                              f'when you first unlock this device. It works once; this file is deleted then.\n')
        log(f'new device: setup code written to {self.codef}')
        return code

    @property
    def set_up(self):
        return self.legacy_hash is not None or (self.wrapf.exists() and
                                                json.loads(self.wrapf.read_text())['kind'] == 'passcode')

    # ------------------------------------------------------------ owner sign-in
    @staticmethod
    def _hash(passcode, salt):                         # legacy passcode check only
        return hashlib.scrypt(passcode.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)

    def login(self, passcode, setup_code=None):
        """Returns (token, created). A new device needs its setup code to set the passcode.
        Signing in also unseals a device whose keys are sealed at rest."""
        now = time.time()
        if now < self.locked_until:
            raise PermissionError(f'Too many wrong attempts. Try again in {int(self.locked_until - now) + 1} s.')
        if not isinstance(passcode, str) or not passcode:
            raise ValueError('Enter the passcode.')
        created = False
        w = json.loads(self.wrapf.read_text()) if self.wrapf.exists() else None
        try:
            with self.lock:
                if self.legacy_hash:                   # chosen before sealing existed: seal under it now
                    if not hmac.compare_digest(self._hash(passcode, unb64(self.legacy_hash['salt'])),
                                               unb64(self.legacy_hash['hash'])):
                        raise InvalidTag
                    self._wrap(self._sk, 'passcode', passcode)
                    self.legacy_hash = None
                    self._save()
                    (self.dir / 'agent.key').unlink(missing_ok=True)
                elif w['kind'] == 'setup':
                    if len(passcode) < MIN_PASSCODE:
                        raise ValueError(f'Choose a passcode of at least {MIN_PASSCODE} characters.')
                    if not norm_code(setup_code):
                        raise ValueError(f'This device is new. Enter its setup code from {self.codef.name} as well.')
                    sk = self._unwrap(w, norm_code(setup_code))
                    if self.sealed:
                        self._unseal(self._read_state(sk), sk)
                    self._wrap(sk, 'passcode', passcode)
                    self.codef.unlink(missing_ok=True)
                    created = True
                else:
                    sk = self._unwrap(w, passcode)
                    if self.sealed:
                        self._unseal(self._read_state(sk), sk)
                        log('unsealed by its owner')
        except InvalidTag:
            self.failures += 1
            if self.failures >= 5:                     # 30 s, then doubling, capped at 15 min
                self.locked_until = now + min(30 * 2 ** (self.failures - 5), 900)
            raise LookupError('Wrong setup code.' if w and w['kind'] == 'setup' else 'Wrong passcode.')
        self.failures = 0
        token = os.urandom(24).hex()
        self.owner_tokens = {k: v for k, v in self.owner_tokens.items() if v > now}
        self.owner_tokens[token] = now + SESSION_S
        return token, created

    def is_owner(self, token):
        return bool(token) and self.owner_tokens.get(token, 0) > time.time()

    def rsa_public_pem(self):
        return self.rsa.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo).decode() \
            if self.rsa else None

    def register(self):
        r = self.hub.post('/api/zk/register', json=dict(
            party=self.party, label=self.label, device_id=self.device_id, port=self.port,
            dsa_pk=self.pub['dsa_pk'], kem_ek=self.pub['kem_ek'], rsa_pk=self.pub['rsa_pk'],
            token=self.token))
        r.raise_for_status()
        self.ca_pk = unb64(r.json()['ca_pk'])

    # ------------------------------------------------------------ hub calls
    def directory(self, party):
        r = self.hub.get(f'/api/zk/directory/{party}')
        if r.status_code == 404:
            raise LookupError(f'{party} has no enrolled device right now')
        e = r.json()
        e = {k: (unb64(v) if k in ('dsa_pk', 'kem_ek', 'sig') else v) for k, v in e.items()}
        body = e['device_id'].encode() + e['dsa_pk'] + e['kem_ek'] + (e.get('rsa_pk') or '').encode()
        e['valid'] = verify_with(self.ca_pk, body, e['sig'])
        return e

    def device(self, device_id):
        d = self.hub.get(f'/api/zk/device/{device_id}').json()
        d['dsa_pk'] = unb64(d['dsa_pk'])
        return d

    def relay(self, wire):
        self.hub.post('/api/zk/relay', json=wire).raise_for_status()

    def _sign_wire(self, wire):
        body = canonical({k: v for k, v in wire.items() if k not in ('sig', 'source')})
        wire['sig'] = b64(self.signer.sign(body)[0])
        return wire

    def _qkd_delivery(self, qkd_id, key, purpose):
        body = dict(qkd_id=qkd_id, key=b64(key), purpose=purpose, from_device=self.device_id)
        return self._sign_wire(body)

    def _wire_ok(self, wire):
        body = canonical({k: v for k, v in wire.items() if k not in ('sig', 'source')})
        dev = self.device(wire['from_device'])
        if dev['revoked']:
            return False, 'signed with a revoked device key'
        return verify_with(dev['dsa_pk'], body, unb64(wire['sig'])), 'signature did not verify'

    # ------------------------------------------------------------ sessions
    def initiate(self, peer, reason, wait=6.0):
        """Rotate session keys with `peer`. Returns the new session id or None."""
        def fail(detail):
            self.rotation = dict(ts=time.time(), ok=False, reason=reason, detail=detail)
            return None
        try:
            entry = self.directory(peer)
        except LookupError as e:
            return fail(str(e))
        if not entry['valid']:
            return fail(f"{peer}'s directory entry failed the CA signature check")
        ch = self.hub.get('/api/zk/channel').json()
        ka, kb, q = qkd.run(n=4096, distance_km=ch['distance_km'], noise=ch['noise'], eve=ch['eve'],
                            blind=ch['blind'], trace_len=0)
        if ka is not None and not qpcv(dict(qber=q['qber'], key_rate_bps=q['key_rate_bps']),
                                               q, ch['distance_km'])[0]:
            ka = kb = None
        qkd_id = uuid.uuid4().hex
        if ka is not None:
            try:                                          # direct link: never through the hub
                self.peer_http.post(f"{self.scheme}://127.0.0.1:{entry['port']}/qkd",
                                    json=self._qkd_delivery(qkd_id, kb, 'session')).raise_for_status()
            except httpx.HTTPError:
                ka = None
        try:
            ss, ct, _ = pqc.encaps(entry['kem_ek'])
        except Exception:
            return fail(f"{peer}'s published ML-KEM key failed the FIPS 203 input check")
        target = 0.0 if ka is None else 1.0                # full hybrid whenever a trusted QKD key exists
        salt = os.urandom(16)
        sid = uuid.uuid4().hex[:8]
        key, n_qkd, _ = mixer.blend(ka, ss, target, salt,
                                    ctx=mixer.context('session', sid, self.device_id, entry['device_id'], kem_ct=ct))
        with self.lock:
            self.pending[sid] = dict(key=key, peer=peer, peer_device=entry['device_id'], n_qkd=n_qkd,
                                     qber=q['qber'], reason=reason)
        self.relay(self._sign_wire(dict(type='handshake', id=uuid.uuid4().hex[:10], session=sid,
                                        from_device=self.device_id, to_device=entry['device_id'],
                                        kem_ct=b64(ct), salt=b64(salt), n_qkd=n_qkd, kdf=mixer.KDF_VERSION,
                                        qkd_id=qkd_id if n_qkd else None,
                                        tag=b64(tag(key, b'initiator')), source=NETWORK_ADDR.get(self.party))))
        deadline = time.time() + wait
        while time.time() < deadline:
            if sid in self.sessions:
                return sid
            if self.rotation and self.rotation.get('session') == sid and not self.rotation['ok']:
                return None
            time.sleep(0.1)
        return fail('no key confirmation from the peer in time')

    def _new_session(self, sid, key, role, peer, peer_device, n_qkd, qber, reason):
        out_info, in_info = (b'i2r', b'r2i') if role == 'initiator' else (b'r2i', b'i2r')
        self.sessions[sid] = dict(id=sid, role=role, peer=peer, peer_device=peer_device, n_qkd=n_qkd, qber=qber,
                                  reason=reason, started=time.time(), sent=0, received=0, seen=set(),
                                  send=[kdf(key, out_info), 0], recv=[kdf(key, in_info), 0])
        self.current[peer] = sid

    def _on_handshake(self, w):
        ok, why = self._wire_ok(w)
        if not ok:
            return self._log_in(w, False, why)
        peer_party = self.device(w['from_device'])['party']
        ss, _ = pqc.decaps(self.kem_dk, unb64(w['kem_ct']))
        kb = self.qkd_inbox.pop(w['qkd_id'], None) if w['n_qkd'] else None
        if w['n_qkd'] and kb is None:
            reply = dict(type='reject', reason='quantum key not received over the direct link')
        else:
            key, _, _ = mixer.blend(kb, ss, w['n_qkd'] / 32, salt=unb64(w['salt']), kdf=w.get('kdf', 2),
                                    ctx=mixer.context('session', w['session'], w['from_device'], w['to_device'],
                                                      kem_ct=unb64(w['kem_ct'])))
            if not hmac.compare_digest(tag(key, b'initiator'), unb64(w['tag'])):
                reply = dict(type='reject', reason='key confirmation tags differ: the two sides derived '
                                                   'different keys')
            else:
                with self.lock:
                    self._new_session(w['session'], key, 'responder', peer_party, w['from_device'], w['n_qkd'],
                                      None, 'peer rotation')
                reply = dict(type='confirm', tag=b64(tag(key, b'responder')))
        self.relay(self._sign_wire(dict(reply, id=uuid.uuid4().hex[:10], session=w['session'],
                                        from_device=self.device_id, to_device=w['from_device'],
                                        source=NETWORK_ADDR.get(self.party))))

    def _on_confirm(self, w):
        p = self.pending.pop(w['session'], None)
        ok, why = self._wire_ok(w)
        if p is None or not ok:
            return
        if w['type'] == 'reject' or not hmac.compare_digest(tag(p['key'], b'responder'), unb64(w['tag'])):
            self.rotation = dict(ts=time.time(), ok=False, reason=p['reason'], session=w['session'],
                                 detail=w.get('reason', 'key confirmation tags differ'))
            return
        with self.lock:
            self._new_session(w['session'], p['key'], 'initiator', p['peer'], p['peer_device'], p['n_qkd'],
                              p['qber'], p['reason'])
        self.rotation = dict(ts=time.time(), ok=True, reason=p['reason'], session=w['session'],
                             detail='key confirmation passed')

    # ------------------------------------------------------------ messages
    def send(self, peer, text, corrupt=False, origin='owner'):
        sid = self.current.get(peer)
        if sid is None:
            sid = self.initiate(peer, 'first message')
            if sid is None:
                raise RuntimeError(f'Could not start a session with {peer}: {self.rotation["detail"]}')
        s = self.sessions[sid]
        if (s['sent'] >= self.rotate_limit or time.time() - s['started'] > ROTATE_AFTER_S):
            sid = self.initiate(peer, 'scheduled rotation') or sid
            s = self.sessions[sid]
        with self.lock:
            seq = s['sent']
            key, s['send'] = msg_key(s['send'], seq)
            s['sent'] += 1
        header = dict(session=sid, seq=seq, from_device=self.device_id, to_device=s['peer_device'], ts=time.time(),
                      key_fp=fingerprint(self.signer.pk))
        aad = canonical(header)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, text.encode(), aad)
        sig = self.signer.sign(aad + nonce + ct)[0]
        if corrupt:
            ct = bytearray(ct)
            ct[len(ct) // 2] ^= 1                             # flipped in transit
            ct = bytes(ct)
        wire = dict(type='msg', id=uuid.uuid4().hex[:10], from_device=self.device_id, to_device=s['peer_device'],
                    header=header, nonce=b64(nonce), ct=b64(ct), sig=b64(sig), source=NETWORK_ADDR.get(self.party))
        self.relay(wire)
        self.messages.append(dict(id=wire['id'], direction='out', peer=peer, text=text, ts=header['ts'], seq=seq,
                                  session=sid, corrupted=corrupt, origin=origin, overdue=s['sent'] > self.rotate_limit))
        return wire['id']

    def open(self, w, consume=True, sessions=None):
        """Receiver checks, in order. Returns (plaintext, reason)."""
        h = w['header']
        s = (sessions or self.sessions).get(h['session'])
        if s is None:
            return None, 'unknown or expired session'
        if h['seq'] in s['seen']:
            return None, f'replayed message: sequence {h["seq"]} was already received'
        if h['key_fp'] in self.revoked:
            return None, 'signed with a revoked device key'
        if h['from_device'] != s['peer_device']:
            return None, 'sender is not the device this session was agreed with'
        aad = canonical(h)
        if not verify_with(self.device(h['from_device'])['dsa_pk'], aad + unb64(w['nonce']) + unb64(w['ct']),
                           unb64(w['sig'])):
            return None, 'ML-DSA signature did not verify'
        key, new = msg_key(s['recv'], h['seq'])
        if key is None:
            return None, 'message key already used and deleted'
        try:
            text = AESGCM(key).decrypt(unb64(w['nonce']), unb64(w['ct']), aad).decode()
        except Exception:
            return None, 'AES-GCM authentication tag failed'
        if consume:
            s['recv'] = new
            s['seen'].add(h['seq'])
            s['received'] += 1
        return text, None

    def _on_msg(self, w):
        text, reason = self.open(w)
        self._log_in(w, text is not None, reason)
        if text is not None:
            peer = self.sessions[w['header']['session']]['peer']
            self.messages.append(dict(id=w['id'], direction='in', peer=peer, text=text, ts=w['header']['ts'],
                                      seq=w['header']['seq'], session=w['header']['session'], ok=True))
        else:
            self.messages.append(dict(id=w['id'], direction='in', peer=None, text=None, ts=time.time(),
                                      ok=False, error=reason))

    def _log_in(self, w, ok, reason):
        self.received.append(dict(id=w['id'], type=w['type'], from_device=w.get('from_device'), ok=ok,
                                  reason=reason, ts=time.time(), source=w.get('source'),
                                  session=(w.get('header') or {}).get('session', w.get('session')),
                                  seq=(w.get('header') or {}).get('seq')))

    def can_read(self, wire_id, keys_only=False):
        """Drill check: can this device read a given message from the network tap?
        keys_only ignores plaintext already stored on the device."""
        if not keys_only and any(m['id'] == wire_id and m.get('text') for m in self.messages):
            return True, 'already read on this device'
        w = self.hub.get(f'/api/zk/tap/{wire_id}').json()
        if w.get('type') != 'msg':
            return False, 'not a message'
        snapshot = {k: dict(v, seen=set(v['seen'])) for k, v in self.sessions.items()}
        text, reason = self.open(w, consume=False, sessions=snapshot)
        return text is not None, 'decrypted with keys on this device' if text else reason

    # ------------------------------------------------------------ files
    # Envelope v4 (streaming): MAGIC | u32 header length | header JSON | chunks | u32 sig length | sig
    # Each chunk is AES-256-GCM with nonce = prefix || index and AAD = SHA3(header) || index || last,
    # so chunks cannot be reordered, dropped or the file truncated. The ML-DSA signature covers
    # SHA3 of everything before it. Memory stays bounded by one chunk, whatever the file size.

    def stage(self):
        d = self.dir / 'tmp'
        d.mkdir(exist_ok=True)
        return d

    def encrypt_file(self, name, data, config=None, recipient='bob-vault'):
        """Bytes in memory (small files, re-encryption). Large uploads use encrypt_path."""
        tmp = self.stage() / uuid.uuid4().hex
        tmp.write_bytes(data)
        try:
            return self.encrypt_path(name, tmp, config, recipient)
        finally:
            tmp.unlink(missing_ok=True)

    def encrypt_path(self, name, path, config=None, recipient='bob-vault'):
        steps = []

        def step(label, fn):
            t = time.perf_counter()
            out = fn()
            steps.append(dict(label=label, ms=(time.perf_counter() - t) * 1e3, detail=out[1]))
            return out[0]

        size = path.stat().st_size
        if size > content.MAX_UPLOAD:
            raise ValueError(f'File is {size / 1e6:.0f} MB; the limit is {content.MAX_UPLOAD // 2**20} MB')
        step('Malware scan on the device', lambda: ((s := content.scan_file(name, path)), s['engine']))
        with open(path, 'rb') as fh:
            head = fh.read(200_000)
        sens, why = content.classify(name, head)
        step('Classify sensitivity on the device', lambda: (sens, f'level {sens}, {why}'))

        def digest():
            h = hashlib.sha3_256()
            with open(path, 'rb') as fh:
                while c := fh.read(FILE_CHUNK):
                    h.update(c)
            return h.hexdigest()
        sha3 = step('Hash the plaintext (SHA3-256)', lambda: ((d := digest()), f'{size / 1e6:.1f} MB'))

        def advice():
            d = self.hub.post('/api/zk/decide', json=dict(size_mb=size / 1e6, sensitivity=sens, config=config)).json()
            e = d['explanation']
            how = f'{e["recommendation"]} at {e["confidence"]:.0%}' if e.get('confidence') is not None \
                else f'{e["recommendation"]} by the written policy (advisor offline)'
            return d, how
        dec = step('Advisor recommendation (metadata only)', advice)
        chosen, target, ch, failover = dec['config'], dec['kbr_target'], dec['channel'], dec['policy_note']
        entry = self.directory(recipient)
        if not entry['valid']:
            raise RuntimeError(f"{recipient}'s directory entry failed the CA signature check")
        steps.append(dict(label='Compute blend ratio', ms=0, detail=f'{"Full hybrid" if target > 0 else "ML-KEM only"} ({dec["state"]})'))

        ka = None
        key_id = uuid.uuid4().hex
        if target > 0:
            ka, kb, qs = step('Run BB84 exchange', lambda: (
                (r := qkd.run(n=4096, distance_km=ch['distance_km'], noise=ch['noise'], eve=ch['eve'],
                              blind=ch['blind'], trace_len=0)),
                f'QBER {r[2]["qber"]:.1%}, {r[2]["final_bits"]} secret bits'))
            if ka is not None and not qpcv(dict(qber=qs['qber'], key_rate_bps=qs['key_rate_bps']),
                                                   qs, ch['distance_km'])[0]:
                ka = None
            if ka is None:
                failover = 'QKD aborted or failed the physics check; failed over to ML-KEM only'
                chosen, target = 'POST_QUANTUM', 0.0
            else:
                try:
                    step('Deliver QKD key to the recipient (direct link)', lambda: (
                        self.peer_http.post(f"{self.scheme}://127.0.0.1:{entry['port']}/qkd",
                                            json=self._qkd_delivery(key_id, kb, 'file')).raise_for_status(),
                        'not through the hub'))
                except httpx.HTTPError:
                    ka = None
                    failover = 'The recipient device is locked or offline, so it could not take the QKD key; used ML-KEM only'
                    chosen, target = 'POST_QUANTUM', 0.0
        else:
            steps.append(dict(label='Run BB84 exchange', ms=0, detail='skipped for this configuration'))

        kem_ct = ss = rsa_wrapped = None
        if chosen == 'CLASSICAL':
            key = os.urandom(32)
            pub = serialization.load_pem_public_key(entry['rsa_pk'].encode())
            rsa_wrapped = step('Wrap key with recipient RSA-4096', lambda: (
                pub.encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
                                              label=None)), 'OAEP-SHA256'))
            n_qkd, salt = 0, b''
        else:
            ss, kem_ct, _ = step('ML-KEM-768 encapsulation to recipient', lambda: (
                (r := pqc.encaps(entry['kem_ek'])), f'{len(r[1])} B ciphertext'))
            key, n_qkd, salt = step('Blend keys (HKDF-SHA3-256)', lambda: (
                (r := mixer.blend(ka, ss, target, ctx=mixer.context('file', self.device_id, entry['device_id'], kem_ct=kem_ct))),
                f'256-bit ML-KEM + {8 * r[1]}-bit QKD secret'))
        n_chunks = max(1, -(-size // FILE_CHUNK))
        prefix = os.urandom(8)
        header = dict(v=4, name=name, size=size, sha3=sha3, config=chosen, chunk=FILE_CHUNK, n_chunks=n_chunks,
                      nonce_prefix=b64(prefix), kbr=n_qkd / 32, n_qkd=n_qkd, kdf=mixer.KDF_VERSION, qkd_key_id=key_id if n_qkd else None,
                      kem='ML-KEM-768' if kem_ct else None, kem_ct=b64(kem_ct) if kem_ct else None,
                      kem_key=fingerprint(entry['kem_ek']) if kem_ct else None, salt=b64(salt),
                      rsa_wrapped=b64(rsa_wrapped) if rsa_wrapped else None, sender_device=self.device_id,
                      recipient_device=entry['device_id'], sig_alg='ML-DSA-65', created=time.time())
        hb = canonical(header)
        hh = hashlib.sha3_256(hb).digest()
        aes = AESGCM(key)
        timing = dict(enc=0.0, sign=0.0, sent=0)

        def body():
            h = hashlib.sha3_256()
            pre = MAGIC + len(hb).to_bytes(4, 'big') + hb
            h.update(pre)
            timing['sent'] += len(pre)
            yield pre
            with open(path, 'rb') as fh:
                for i in range(n_chunks):
                    t = time.perf_counter()
                    c = aes.encrypt(prefix + i.to_bytes(4, 'big'), fh.read(FILE_CHUNK),
                                    hh + i.to_bytes(4, 'big') + (b'\x01' if i == n_chunks - 1 else b'\x00'))
                    h.update(c)
                    timing['enc'] += time.perf_counter() - t
                    timing['sent'] += len(c)
                    yield c
            t = time.perf_counter()
            sig = self.signer.sign(h.digest())[0]
            timing['sign'] = time.perf_counter() - t
            timing['sig_len'] = len(sig)
            timing['sent'] += 4 + len(sig)
            yield len(sig).to_bytes(4, 'big') + sig

        meta = dict(name=name, size=size, config=chosen, kbr=n_qkd / 32, sensitivity=sens,
                    recommendation=dec['explanation']['recommendation'], overridden=dec['overridden'],
                    failover=failover, sender=self.device_id, recipient=entry['device_id'], v=4,
                    advisor=dec['explanation'].get('source', 'model'))
        t0 = time.perf_counter()
        r = self.hub.post('/api/zk/files', content=body(), timeout=600,
                          headers={'X-Meta': b64(json.dumps(meta).encode()), 'Content-Type': 'application/octet-stream'})
        r.raise_for_status()
        stored = r.json()
        total = (time.perf_counter() - t0) * 1e3
        steps.append(dict(label='AES-256-GCM encrypt', ms=timing['enc'] * 1e3,
                          detail=f'{n_chunks} chunk{"s" if n_chunks > 1 else ""} of up to {FILE_CHUNK // 2**20} MB'))
        steps.append(dict(label='ML-DSA-65 sign (sender key)', ms=timing['sign'] * 1e3,
                          detail=f'{timing["sig_len"]} B signature over the whole stream'))
        steps.append(dict(label='Stream ciphertext to the hub', ms=max(total - (timing['enc'] + timing['sign']) * 1e3, 0),
                          detail=f'{timing["sent"] / 1e6:.1f} MB envelope'))
        return dict(id=stored['id'], name=name, size=size, config=chosen,
                    recommended=dec['explanation']['recommendation'], overridden=dec['overridden'],
                    failover=failover, kbr=n_qkd / 32, n_qkd=n_qkd, sensitivity=sens, steps=steps,
                    explanation=dec['explanation'], audit=stored['audit'], envelope_bytes=timing['sent'],
                    total_ms=sum(s['ms'] for s in steps), sender=self.device_id, recipient=entry['device_id'])

    def _file_key(self, h, checks):
        if h['config'] == 'CLASSICAL':
            key = self.rsa.decrypt(unb64(h['rsa_wrapped']), padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
            checks.append(dict(label='RSA-4096 unwrap with the vault key', ok=True))
            return key
        ss, _ = pqc.decaps(self.kem_dk, unb64(h['kem_ct']))
        checks.append(dict(label='ML-KEM-768 decapsulation with the vault key', ok=True))
        qk = self.file_keys.get(h['qkd_key_id']) if h['n_qkd'] else None
        if h['n_qkd']:
            checks.append(dict(label='QKD key from the vault (direct link)', ok=qk is not None))
        return mixer.blend(qk, ss, h['n_qkd'] / 32, salt=unb64(h['salt']), kdf=h.get('kdf', 2),
                           ctx=mixer.context('file', h['sender_device'], h['recipient_device'],
                                             kem_ct=unb64(h['kem_ct'])))[0]

    def decrypt_file(self, fid):
        """Bytes in memory (small files, re-encryption). The endpoint streams decrypt_to_path."""
        name, out, checks = self.decrypt_to_path(fid)
        try:
            return name, out.read_bytes(), checks
        finally:
            out.unlink(missing_ok=True)

    def decrypt_to_path(self, fid):
        """Download the envelope to the device, verify the sender's signature over all of it, then
        decrypt chunk by chunk into a plaintext file on this device. Returns (name, path, checks)."""
        ct_path = self.stage() / f'{uuid.uuid4().hex}.ct'
        out = self.stage() / f'{uuid.uuid4().hex}.pt'
        try:
            with self.hub.stream('GET', f'/api/zk/files/{fid}/raw', timeout=600) as r:
                if r.status_code != 200:
                    raise KeyError(fid)
                with open(ct_path, 'wb') as fh:
                    for c in r.iter_bytes(FILE_CHUNK):
                        fh.write(c)
            with open(ct_path, 'rb') as fh:
                v4 = fh.read(len(MAGIC)) == MAGIC
            name, checks = (self._decrypt_v4 if v4 else self._decrypt_v3)(ct_path, out)
            ok = all(c['ok'] for c in checks)
            self.hub.post('/api/zk/decrypted', json=dict(file=fid, device=self.device_id, ok=ok))
            return name, out, checks
        except BaseException:
            out.unlink(missing_ok=True)
            raise
        finally:
            ct_path.unlink(missing_ok=True)

    def _check_recipient(self, h):
        if h.get('recipient_device') != self.device_id:
            raise PermissionError('This file was encrypted for another device; it holds the keys, not this one.')

    def _decrypt_v3(self, ct_path, out):
        env = json.loads(ct_path.read_bytes())
        h = env['header']
        self._check_recipient(h)
        nonce, ct, sig = unb64(env['nonce']), unb64(env['ct']), unb64(env['sig'])
        aad = canonical(h)
        checks = []
        ok = verify_with(self.device(h['sender_device'])['dsa_pk'], hashlib.sha3_256(aad + nonce + ct).digest(), sig)
        checks.append(dict(label=f'ML-DSA-65 signature of {h["sender_device"]}', ok=ok))
        if not ok:
            raise ValueError('Signature check failed: the envelope was modified')
        data = AESGCM(self._file_key(h, checks)).decrypt(nonce, ct, aad)
        intact = hashlib.sha3_256(data).hexdigest() == h['sha3']
        checks.append(dict(label='AES-256-GCM tag and SHA3 digest', ok=intact))
        out.write_bytes(data)
        return h['name'], checks

    def _decrypt_v4(self, ct_path, out):
        with open(ct_path, 'rb') as fh:
            fh.seek(len(MAGIC))
            hl = int.from_bytes(fh.read(4), 'big')
            hb = fh.read(hl)
            h = json.loads(hb)
            self._check_recipient(h)
            sizes = [min(h['chunk'], h['size'] - i * h['chunk']) + 16 for i in range(h['n_chunks'])]
            if h['size'] == 0:
                sizes = [16]
            # Pass 1: the signature covers header and every chunk; nothing is decrypted before it holds.
            hs = hashlib.sha3_256(MAGIC + hl.to_bytes(4, 'big') + hb)
            for n in sizes:
                c = fh.read(n)
                if len(c) != n:
                    raise ValueError('The envelope is truncated')
                hs.update(c)
            sl = int.from_bytes(fh.read(4), 'big')
            sig = fh.read(sl)
            checks = []
            ok = verify_with(self.device(h['sender_device'])['dsa_pk'], hs.digest(), sig)
            checks.append(dict(label=f'ML-DSA-65 signature of {h["sender_device"]} over {len(sizes)} chunks', ok=ok))
            if not ok:
                raise ValueError('Signature check failed: the envelope was modified')
            aes = AESGCM(self._file_key(h, checks))
            hh, prefix = hashlib.sha3_256(hb).digest(), unb64(h['nonce_prefix'])
            # Pass 2: decrypt chunk by chunk, hashing the plaintext as it is written.
            fh.seek(len(MAGIC) + 4 + hl)
            hp = hashlib.sha3_256()
            with open(out, 'wb') as o:
                for i, n in enumerate(sizes):
                    p = aes.decrypt(prefix + i.to_bytes(4, 'big'), fh.read(n),
                                    hh + i.to_bytes(4, 'big') + (b'\x01' if i == len(sizes) - 1 else b'\x00'))
                    hp.update(p)
                    o.write(p)
        intact = hp.hexdigest() == h['sha3']
        checks.append(dict(label='AES-256-GCM tag on every chunk and SHA3 digest', ok=intact))
        if not intact:
            raise ValueError('The decrypted file does not match its digest')
        return h['name'], checks

    def reencrypt_classical(self):
        """Owner action: re-encrypt every RSA-only file addressed to this vault."""
        done = verified = 0
        still = []
        for f in self.hub.get('/api/files').json():
            if f['meta'].get('config') != 'CLASSICAL' or f['meta'].get('recipient') != self.device_id:
                continue
            name, data, _ = self.decrypt_file(f['id'])
            r = self.encrypt_file(name, data, recipient=self.party)
            _, back, checks = self.decrypt_file(r['id'])
            verified += back == data and all(c['ok'] for c in checks)
            self.hub.post(f'/api/zk/files/{f["id"]}/delete', json=dict(token=self.token))
            done += 1
            if r['config'] == 'CLASSICAL':
                still.append(name)
        return dict(reencrypted=done, verified=verified, still_classical=still)

    # ------------------------------------------------------------ loop
    def status(self):
        return dict(
            device_id=self.device_id, party=self.party, label=self.label, port=self.port, mode=self.mode,
            dsa_fingerprint=fingerprint(unb64(self.pub['dsa_pk'])), rotate_limit=self.rotate_limit,
            sealed=self.sealed, set_up=self.set_up, drills_allowed=time.time() < self.drills_until,
            drills_until=self.drills_until if time.time() < self.drills_until else None,
            current={p: sid for p, sid in self.current.items()},
            sessions=[dict(id=s['id'], peer=s['peer'], peer_device=s['peer_device'], role=s['role'],
                           sent=s['sent'], received=s['received'], n_qkd=s['n_qkd'], qber=s['qber'],
                           started=s['started'], reason=s['reason'],
                           overdue=s['sent'] >= self.rotate_limit)
                      for s in list(self.sessions.values())[-6:]],
            last_rotation=self.rotation, received=list(self.received)[-30:],
            sent=[dict(id=m['id'], peer=m['peer'], session=m['session'], seq=m['seq'], ts=m['ts'], origin=m['origin'])
                  for m in list(self.messages)[-20:] if m['direction'] == 'out'],
            file_keys=len(self.file_keys), wipe_queued=self.wipe_queued, last_backup=self.last_backup)

    def poll(self):
        while True:
            try:
                rev = self.hub.get('/api/zk/revocations').json()
                self.revoked = set(rev)
                if self.sealed:
                    self.last_hub_ok = time.time()
                    time.sleep(1)
                    continue
                for w in self.hub.get(f'/api/zk/inbox/{self.device_id}', params=dict(wait=5)).json():
                    try:
                        if w['type'] == 'handshake':
                            self._on_handshake(w)
                        elif w['type'] in ('confirm', 'reject'):
                            self._on_confirm(w)
                        elif w['type'] == 'msg':
                            self._on_msg(w)
                    except Exception as e:  # one bad wire must not stop the device
                        self._log_in(w, False, f'error: {e!r}')
                self.last_hub_ok = time.time()
            except httpx.HTTPError as e:
                if time.time() - self.last_hub_ok > HUB_GONE_S:
                    log(f'hub unreachable for {HUB_GONE_S} s ({e!r}); shutting down')
                    os._exit(0)                                  # hub gone: shut down with it
                time.sleep(0.5)
            except Exception:                                    # never let the poll thread die
                log('poll error: ' + traceback.format_exc())
                time.sleep(0.5)

    def background(self):
        """Own thread: sending may rotate keys, which waits for the poll thread."""
        while True:
            time.sleep(1.5)
            try:
                self._background()
            except Exception:
                log('background error: ' + traceback.format_exc())

    def _background(self):
        if self.sealed:
            return
        if self.mode == 'stolen':
            if self.heartbeats_left > 0:
                self.heartbeats_left -= 1
                self.hub.post('/api/zk/heartbeat', json=dict(device_id=self.device_id, city='Mumbai'))
            if 'alice' in self.current:
                try:
                    self.send('alice', IMPOSTOR_TEXT, origin='impostor')
                except Exception:
                    pass
        elif self.chatter:
            peer = 'bob' if self.party == 'alice' else 'alice'
            try:
                self.send(peer, CHATTER[self.party][int(time.time()) % 3], origin='chatter')
            except Exception:
                pass


def make_app(agent: Agent):
    app = FastAPI(title=f'X-QSO agent {agent.device_id}')
    hub_origin = str(agent.hub.base_url).rstrip('/')
    # Browsers may call this device only from the dashboard (and the Vite dev server).
    origins = {o.replace(x, y) for o in (hub_origin, 'http://127.0.0.1:5173')
               for x, y in (('127.0.0.1', 'localhost'), ('localhost', '127.0.0.1'))}
    app.add_middleware(CORSMiddleware, allow_origins=sorted(origins),
                       allow_methods=['*'], allow_headers=['*'], expose_headers=['X-Checks'])

    def owner(request: Request, hub_ok=False):
        """Signed-in owner, or (for drill traffic only) the hub."""
        auth = request.headers.get('authorization', '')
        if agent.is_owner(auth[7:] if auth.lower().startswith('bearer ') else ''):
            return
        if hub_ok and hmac.compare_digest(request.headers.get('x-hub-token', ''), agent.token):
            drills()
            return
        raise HTTPException(401, f'Sign in to {agent.device_id} with its passcode first.')

    def drills():
        """The hub's drill hooks work only while the owner allows drills on this device."""
        if agent.sealed:
            raise HTTPException(423, f'{agent.device_id} is locked: its owner has not signed in since it started.')
        if time.time() >= agent.drills_until:
            raise HTTPException(403, f'Drills are not allowed on {agent.device_id}. Its owner must allow them.')

    @app.get('/owner')
    def owner_info():
        return dict(device_id=agent.device_id, party=agent.party, label=agent.label, has_passcode=agent.set_up,
                    sealed=agent.sealed, setup_file=None if agent.set_up else str(agent.codef))

    @app.post('/owner/drills')
    def owner_drills(request: Request, body: dict):
        owner(request)
        minutes = max(0, min(int(body.get('minutes', 60)), MAX_DRILL_MIN))
        agent.drills_until = time.time() + minutes * 60 if minutes else 0.0
        if not minutes:
            agent.chatter, agent.mode = False, 'normal'
        return agent.status()

    @app.post('/owner/login')
    def owner_login(body: dict):
        try:
            token, created = agent.login(body.get('passcode'), body.get('setup_code'))
        except ValueError as e:
            raise HTTPException(400, str(e))
        except LookupError as e:
            raise HTTPException(401, str(e))
        except PermissionError as e:
            raise HTTPException(429, str(e))
        except MemoryError as e:
            raise HTTPException(503, str(e))
        return dict(token=token, created=created, expires_in=SESSION_S, device_id=agent.device_id)

    @app.post('/owner/logout')
    def owner_logout(request: Request):
        auth = request.headers.get('authorization', '')
        agent.owner_tokens.pop(auth[7:], None)
        return dict(ok=True)

    def control(body, action):
        if not hmac.compare_digest(str(body.get('token', '')), agent.token):
            raise HTTPException(403, 'Control endpoints need the hub token.')
        if action != 'shutdown':                     # the hub may always stop a process it started
            drills()

    @app.get('/status')
    def status():
        return agent.status()

    @app.get('/inbox')
    def inbox(request: Request, limit: int = 100):
        owner(request)
        return dict(device_id=agent.device_id, party=agent.party, messages=list(agent.messages)[-limit:],
                    status=agent.status())

    @app.post('/send')
    def send(request: Request, body: dict):
        owner(request, hub_ok=True)
        text = (body.get('text') or '').strip()
        if not text:
            raise HTTPException(400, 'Type a message before sending.')
        try:
            mid = agent.send(body.get('to', 'bob' if agent.party == 'alice' else 'alice'), text[:2000],
                             bool(body.get('corrupt')))
        except RuntimeError as e:
            raise HTTPException(409, str(e))
        return dict(id=mid, status=agent.status())

    @app.post('/qkd')
    def qkd_in(body: dict):
        """Direct link endpoint: the peer's QKD device delivers our copy of the key."""
        if agent.sealed:
            raise HTTPException(423, 'This device is locked and cannot store keys.')
        try:
            ok, why = agent._wire_ok(body)
        except Exception:
            ok, why = False, 'unknown sending device'
        if not ok:
            raise HTTPException(403, f'QKD key rejected: {why}')
        key = unb64(body['key'])
        if body.get('purpose') == 'file':
            agent.file_keys[body['qkd_id']] = key
            agent._save()
        else:
            agent.qkd_inbox[body['qkd_id']] = key
        return dict(ok=True)

    @app.post('/files/encrypt')
    async def encrypt(request: Request, name: str, config: str | None = None, recipient: str = 'bob-vault'):
        owner(request, hub_ok=True)
        tmp, size = agent.stage() / uuid.uuid4().hex, 0
        try:
            with open(tmp, 'wb') as fh:                      # bounded memory: never the whole file at once
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > content.MAX_UPLOAD:
                        raise HTTPException(413, f'The file is larger than {content.MAX_UPLOAD // 2**20} MB.')
                    fh.write(chunk)
            if not size:
                raise HTTPException(400, 'The file is empty. Choose a file with content.')
            try:
                return await asyncio.to_thread(agent.encrypt_path, name, tmp, config, recipient)
            except ValueError as e:
                raise HTTPException(400, str(e))
            except (RuntimeError, LookupError) as e:
                raise HTTPException(409, str(e))
        finally:
            tmp.unlink(missing_ok=True)

    @app.post('/files/{fid}/decrypt')
    def decrypt(request: Request, fid: str):
        owner(request)
        try:
            name, path, checks = agent.decrypt_to_path(fid)
        except KeyError:
            raise HTTPException(404, 'No file with that id')
        except PermissionError as e:
            raise HTTPException(403, str(e))
        except Exception as e:
            raise HTTPException(400, f'Decryption failed: {e}')
        from urllib.parse import quote
        return FileResponse(path, media_type='application/octet-stream', headers={
            'Content-Disposition': f"attachment; filename*=UTF-8''{quote(name)}", 'X-Checks': json.dumps(checks)},
            background=BackgroundTask(path.unlink, missing_ok=True))

    @app.post('/rekey')
    def rekey(request: Request, body: dict):
        owner(request, hub_ok=True)
        sid = agent.initiate(body.get('peer', 'bob'), body.get('reason', 'manual rotation'))
        if sid is None:
            raise HTTPException(409, f'Rotation failed: {agent.rotation["detail"]}')
        return agent.status()

    @app.post('/control/{action}')
    def ctl(action: str, body: dict):
        control(body, action)
        if action == 'chatter':
            agent.chatter = bool(body.get('on'))
        elif action == 'stolen':
            agent.mode = 'stolen' if body.get('on') else 'normal'
            agent.heartbeats_left = 4 if body.get('on') else 0
            agent.chatter = False
        elif action == 'wipe':
            agent.wipe_queued = True
            return dict(online=agent.heartbeats_left > 0)
        elif action == 'can-read':
            ok, how = agent.can_read(body['wire_id'], bool(body.get('keys_only')))
            return dict(can_read=ok, how=how)
        elif action == 'limit':
            agent.rotate_limit = int(body['value'])
        elif action == 'set-sent':
            sid = agent.current.get(body.get('peer', 'bob'))
            if sid:
                agent.sessions[sid]['sent'] = int(body['value'])
                agent.sessions[sid]['send'] = msg_key(agent.sessions[sid]['send'], int(body['value']))[1]
        elif action == 'republish':
            agent.register()
        elif action == 'reencrypt-classical':
            return agent.reencrypt_classical()
        elif action == 'shutdown':
            threading.Timer(0.3, lambda: os._exit(0)).start()
        else:
            raise HTTPException(404, f'Unknown control action "{action}"')
        return agent.status()

    return app


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--party', required=True)
    ap.add_argument('--label', default='phone')
    ap.add_argument('--port', type=int, required=True)
    ap.add_argument('--hub', default='http://127.0.0.1:8000')
    ap.add_argument('--data', required=True)
    ap.add_argument('--hub-ca')
    a = ap.parse_args()
    log(f'starting {a.party}/{a.label} on port {a.port}')
    agent = Agent(a.party, a.label, a.port, a.hub, a.data, os.environ.get('XQSO_AGENT_TOKEN', ''), a.hub_ca)
    for _ in range(240):                                  # the hub may still be starting
        try:
            agent.register()
            break
        except httpx.HTTPError as e:
            if not isinstance(e, httpx.ConnectError) or 'SSL' in str(e):
                log(f'registration attempt failed: {e!r}')       # a real problem, not the hub still starting
            last = e
            time.sleep(0.5)
    else:
        log(f'could not register with the hub: {last!r}')
        sys.exit(1)
    log(f'registered as {agent.device_id}')
    threading.Thread(target=agent.poll, daemon=True).start()
    threading.Thread(target=agent.background, daemon=True).start()

    def backups():
        every = float(os.environ.get('XQSO_BACKUP_EVERY_S', 6 * 3600))
        time.sleep(min(60, every))
        while True:
            try:
                agent.backup()
            except Exception:
                log('backup failed: ' + traceback.format_exc())
            time.sleep(every)
    threading.Thread(target=backups, daemon=True).start()
    if agent.tls_dir:                                     # TLS 1.3; key exchange per OPENSSL_CONF (hybrid PQ)
        config = uvicorn.Config(make_app(agent), host='127.0.0.1', port=a.port, log_level='warning',
                                ssl_certfile=str(agent.tls_dir / 'server.crt'),
                                ssl_keyfile=str(agent.tls_dir / 'server.key'))
        config.load()
        config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
        uvicorn.Server(config).run()
    else:
        uvicorn.run(make_app(agent), host='127.0.0.1', port=a.port, log_level='warning')


if __name__ == '__main__':
    main()
