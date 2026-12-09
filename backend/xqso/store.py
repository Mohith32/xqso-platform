"""Persistence: one SQLite file plus an object folder.

The PRD lists Redis, InfluxDB, MongoDB, PostgreSQL and MinIO. For a single-node
simulation SQLite covers all five roles (time series, events, documents, audit,
key buffer) and needs no servers. Each table notes which store it stands in for.

Audit log is a hash chain: every record carries the previous record's
SHA3-256 hash and an ML-DSA-65 signature over its own hash (COM-XAI-02,
FR-XAI-03/04). Editing any row breaks every hash after it.
"""

import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RETENTION_S = 90 * 24 * 3600          # FR-OQSI-03

SCHEMA = """
CREATE TABLE IF NOT EXISTS ticks (      -- InfluxDB role
  ts REAL, oqsi REAL, kbr REAL, qber REAL, key_rate REAL, state TEXT, rec TEXT);
CREATE INDEX IF NOT EXISTS ticks_ts ON ticks(ts);
CREATE TABLE IF NOT EXISTS events (     -- Redis Streams role
  id INTEGER PRIMARY KEY, ts REAL, kind TEXT, severity TEXT, message TEXT, snapshot TEXT);
CREATE TABLE IF NOT EXISTS audit (      -- tamper-evident ledger
  id INTEGER PRIMARY KEY, ts REAL, hash TEXT UNIQUE, prev_hash TEXT, kind TEXT,
  record TEXT, signature BLOB);
CREATE TABLE IF NOT EXISTS files (      -- MongoDB role (metadata)
  id TEXT PRIMARY KEY, ts REAL, name TEXT, size INTEGER, meta TEXT);
CREATE TABLE IF NOT EXISTS keystore (   -- receiver's QKD key buffer, wrapped
  key_id TEXT PRIMARY KEY, ts REAL, blob BLOB);
"""


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), default=str).encode()


class Store:
    def __init__(self, data_dir: Path):
        self.dir = Path(data_dir)
        self.objects = self.dir / 'objects'            # MinIO role
        self.objects.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.dir / 'xqso.db', check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()
        key_file = self.dir / 'master.key'
        if not key_file.exists():
            key_file.write_bytes(os.urandom(32))
        self.master = AESGCM(key_file.read_bytes())    # SEC-01 keys at rest

    # -------------------------------------------------------------- wrapping
    def wrap(self, data: bytes, label: str) -> bytes:
        nonce = os.urandom(12)
        return nonce + self.master.encrypt(nonce, data, label.encode())

    def unwrap(self, blob: bytes, label: str) -> bytes:
        return self.master.decrypt(blob[:12], blob[12:], label.encode())

    def _exec(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    def _query(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    # ----------------------------------------------------------------- ticks
    def tick(self, s):
        self._exec('INSERT INTO ticks VALUES (?,?,?,?,?,?,?)',
                   (s['ts'], s['oqsi']['score'], s['kbr']['kbr'], s['qkd']['qber'],
                    s['qkd']['key_rate_bps'], s['kbr']['state'], s['advisor']['recommendation']))

    def prune(self):
        cutoff = time.time() - RETENTION_S
        self._exec('DELETE FROM ticks WHERE ts < ?', (cutoff,))

    def tick_count(self):
        return self._query('SELECT COUNT(*) FROM ticks')[0][0]

    # ---------------------------------------------------------------- events
    def event(self, kind, severity, message, snapshot=None):
        ts = time.time()
        cur = self._exec('INSERT INTO events (ts,kind,severity,message,snapshot) VALUES (?,?,?,?,?)',
                         (ts, kind, severity, message, json.dumps(snapshot or {}, default=str)))
        return dict(id=cur.lastrowid, ts=ts, kind=kind, severity=severity, message=message)

    def events(self, limit=100):
        rows = self._query('SELECT id,ts,kind,severity,message FROM events ORDER BY id DESC LIMIT ?', (limit,))
        return [dict(id=r[0], ts=r[1], kind=r[2], severity=r[3], message=r[4]) for r in rows]

    # ----------------------------------------------------------------- audit
    def audit(self, kind, record, signer):
        with self.lock:
            last = self.db.execute('SELECT hash FROM audit ORDER BY id DESC LIMIT 1').fetchone()
            prev = last[0] if last else '0' * 64
            body = dict(record, prev_hash=prev, kind=kind)
            digest = hashlib.sha3_256(canonical(body)).hexdigest()
            sig, _ = signer.sign(digest.encode())
            ts = time.time()
            self.db.execute('INSERT INTO audit (ts,hash,prev_hash,kind,record,signature) VALUES (?,?,?,?,?,?)',
                            (ts, digest, prev, kind, canonical(body).decode(), sig))
            self.db.commit()
        return dict(audit_hash=f'sha3-256:{digest}', prev_hash=prev, signature_bytes=len(sig), ts=ts)

    def audit_list(self, limit=50):
        rows = self._query('SELECT id,ts,hash,prev_hash,kind,record FROM audit ORDER BY id DESC LIMIT ?', (limit,))
        return [dict(id=r[0], ts=r[1], hash=r[2], prev_hash=r[3], kind=r[4], record=json.loads(r[5])) for r in rows]

    def audit_get(self, digest):
        r = self._query('SELECT id,ts,hash,prev_hash,kind,record FROM audit WHERE hash=?',
                        (digest.removeprefix('sha3-256:'),))
        return dict(id=r[0][0], ts=r[0][1], hash=r[0][2], prev_hash=r[0][3], kind=r[0][4],
                    record=json.loads(r[0][5])) if r else None

    def audit_verify(self, signer, signatures=True):
        """Walk the chain. signatures=False checks hashes and links only: fast
        enough to run every cycle; ML-DSA verification costs ~10 ms per record."""
        rows = self._query('SELECT id,hash,prev_hash,record,signature FROM audit ORDER BY id')
        prev = '0' * 64
        for id_, digest, prev_hash, record, sig in rows:
            body = json.loads(record)
            ok_link = prev_hash == prev and body.get('prev_hash') == prev
            ok_hash = hashlib.sha3_256(canonical(body)).hexdigest() == digest
            ok_sig = signer.verify(digest.encode(), sig) if signatures else True
            if not (ok_link and ok_hash and ok_sig):
                what = 'link' if not ok_link else 'content hash' if not ok_hash else 'signature'
                return dict(ok=False, checked=len(rows), broken_at=id_, failed=what)
            prev = digest
        return dict(ok=True, checked=len(rows), broken_at=None, failed=None)

    def audit_tamper(self):
        """Demo only: silently edit the oldest record, as an insider would.
        Returns (id, original_text) so the demo can restore it."""
        row = self._query('SELECT id, record FROM audit ORDER BY id LIMIT 1')
        if not row:
            return None, None
        body = json.loads(row[0][1])
        body['recommendation'] = 'CLASSICAL'
        self._exec('UPDATE audit SET record=? WHERE id=?', (canonical(body).decode(), row[0][0]))
        return row[0][0], row[0][1]

    def audit_restore(self, id_, original):
        self._exec('UPDATE audit SET record=? WHERE id=?', (original, id_))

    def audit_record_text(self, id_):
        r = self._query('SELECT record FROM audit WHERE id=?', (id_,))
        return r[0][0] if r else None

    # ----------------------------------------------------------- files, keys
    def file_put(self, fid, name, size, meta, envelope: bytes):
        (self.objects / f'{fid}.xqso').write_bytes(envelope)
        self._exec('INSERT INTO files VALUES (?,?,?,?,?)', (fid, time.time(), name, size, json.dumps(meta)))

    def file_path(self, fid):
        return self.objects / f'{fid}.xqso'

    def file_register(self, fid, name, size, meta):
        """For envelopes already streamed into objects/ (large files)."""
        self._exec('INSERT INTO files VALUES (?,?,?,?,?)', (fid, time.time(), name, size, json.dumps(meta)))

    def file_get(self, fid):
        r = self._query('SELECT id,ts,name,size,meta FROM files WHERE id=?', (fid,))
        if not r:
            return None, None
        path = self.objects / f'{fid}.xqso'
        return dict(id=r[0][0], ts=r[0][1], name=r[0][2], size=r[0][3], meta=json.loads(r[0][4])), path.read_bytes()

    def file_delete(self, fid):
        (self.objects / f'{fid}.xqso').unlink(missing_ok=True)
        self._exec('DELETE FROM files WHERE id=?', (fid,))

    def files(self):
        rows = self._query('SELECT id,ts,name,size,meta FROM files ORDER BY ts DESC LIMIT 100')
        return [dict(id=r[0], ts=r[1], name=r[2], size=r[3], meta=json.loads(r[4])) for r in rows]

    def backup(self, dest: Path, extra=()):
        """Consistent copy of the database (SQLite online backup), the encrypted objects and
        the given extra files. Returns what was copied."""
        import shutil
        dest.mkdir(parents=True)
        with self.lock:
            dst = sqlite3.connect(dest / 'xqso.db')
            self.db.backup(dst)
            dst.close()
        shutil.copytree(self.objects, dest / 'objects')
        for f in extra:
            if Path(f).exists():
                shutil.copy2(f, dest / Path(f).name)
        return sorted(p.name for p in dest.iterdir())

    def key_count(self):
        return self._query('SELECT COUNT(*) FROM keystore')[0][0]

    def clear_keystore(self):
        self._exec('DELETE FROM keystore')

    def key_put(self, key_id, key: bytes):
        self._exec('INSERT INTO keystore VALUES (?,?,?)', (key_id, time.time(), self.wrap(key, key_id)))

    def key_get(self, key_id):
        r = self._query('SELECT blob FROM keystore WHERE key_id=?', (key_id,))
        return self.unwrap(r[0][0], key_id) if r else None
