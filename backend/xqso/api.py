"""Hub HTTP + WebSocket API. Serves the built dashboard from frontend/dist.

Since the zero-knowledge split, messaging and file encryption run in the device
agents; the /api/zk endpoints are the hub side: directory, relay, envelopes.
"""

import asyncio
import json
import uuid
import base64
import os
import shutil
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import defense, incidents, kbr, mac, qkd, xaisa
from .engine import SCENARIOS, Engine
from .zk import ZKHub

ROOT = Path(__file__).resolve().parents[2]
DATA = Path(os.environ.get('XQSO_DATA', ROOT / 'data'))
DIST = ROOT / 'frontend' / 'dist'
TICK_S = 1.5
BACKUP_EVERY_S = float(os.environ.get('XQSO_BACKUP_EVERY_S', 6 * 3600))   # REL-03
BACKUPS_KEPT = 8
RATE_LIMIT = 100                      # SEC-06: write requests per minute per client

engine: Engine = None
zk: ZKHub = None
clients: set[WebSocket] = set()


def _json(obj):
    return json.loads(json.dumps(obj, default=lambda o: o.item() if hasattr(o, 'item') else str(o)))


async def broadcast(msg):
    dead = []
    for ws in list(clients):
        try:
            await ws.send_json(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        clients.discard(ws)


async def ticker():
    while True:
        try:
            snap = await asyncio.to_thread(engine.tick)
            await broadcast(dict(type='tick', snapshot=_json(snap)))
        except Exception as e:  # keep the loop alive; surface the error
            print('tick failed:', repr(e))
        # SC-02: a change to conditions wakes the loop at once instead of waiting out the cycle.
        await asyncio.to_thread(engine.wake.wait, TICK_S)
        engine.wake.clear()


@asynccontextmanager
async def lifespan(app):
    global engine, zk
    DATA.mkdir(exist_ok=True)
    engine = await asyncio.to_thread(Engine, DATA)
    loop = asyncio.get_running_loop()
    engine.listeners.append(lambda m: loop.call_soon_threadsafe(asyncio.create_task, broadcast(_json(m))))
    tls = os.environ.get('XQSO_TLS_DIR')
    zk = ZKHub(engine, DATA, os.environ.get('XQSO_HUB_URL', 'http://127.0.0.1:8000'),
               int(os.environ.get('XQSO_AGENT_PORT_BASE', 8101)), Path(tls) if tls else None)
    engine.zk = zk
    zk.start_all()
    threading.Thread(target=_after_agents, daemon=True).start()
    threading.Thread(target=_backup_loop, daemon=True).start()
    task = asyncio.create_task(ticker())
    yield
    task.cancel()
    zk.stop_all()


# ------------------------------------------------------------------- backups (REL-03)

def backup_now(reason='scheduled'):
    """Copy the hub's database, encrypted file store and own keys, then prove the copy is good
    by re-verifying its audit chain and ML-DSA signatures. Device keys are not here: each
    device backs up its own sealed key files."""
    from .store import Store
    root = DATA / 'backups'
    dest = root / time.strftime('%Y%m%d-%H%M%S')
    while dest.exists():
        dest = dest.with_name(dest.name + 'b')
    t0 = time.perf_counter()
    files = engine.store.backup(dest, [DATA / n for n in ('identity.bin', 'master.key', 'zk.json', 'oqsi_weights.json')])
    copy = Store(dest)
    check = copy.audit_verify(engine.signer)
    n_files = len(copy.files())
    copy.db.close()
    info = dict(name=dest.name, ts=time.time(), reason=reason, seconds=round(time.perf_counter() - t0, 2),
                verified=check['ok'], audit_records=check.get('checked'), files=n_files,
                contents=files)
    (dest / 'backup.json').write_text(json.dumps(info, indent=2))
    for old in sorted(p for p in root.iterdir() if p.is_dir())[:-BACKUPS_KEPT]:
        shutil.rmtree(old, ignore_errors=True)
    engine.emit('backup', 'info' if check['ok'] else 'critical',
                f'Backup {dest.name}: {n_files} files, audit chain {"verified" if check["ok"] else "FAILED"}')
    return info


def backups():
    root = DATA / 'backups'
    out = []
    for d in sorted((p for p in root.iterdir() if p.is_dir()), reverse=True) if root.exists() else []:
        try:
            out.append(json.loads((d / 'backup.json').read_text()))
        except (OSError, ValueError):
            out.append(dict(name=d.name, verified=None))
    return out


def _backup_loop():
    time.sleep(min(60, BACKUP_EVERY_S))
    while True:
        try:
            backup_now()
        except Exception as e:
            print('backup failed:', repr(e), flush=True)
        time.sleep(BACKUP_EVERY_S)


def _after_agents():
    """Once the agents have enrolled, move any pre-split files out of the hub's reach."""
    try:
        for party, label in zk.labels.items():
            zk.wait_for(party, label)
        if not zk.migrated or engine.store.files() and any(not f['meta'].get('zk') for f in engine.store.files()):
            zk.migrate_legacy()
        zk.announce()
    except Exception as e:
        print('agent start-up / migration failed:', repr(e))


app = FastAPI(title='X-QSO', version='2.1', lifespan=lifespan)
hits = defaultdict(deque)


@app.middleware('http')
async def rate_limit(request: Request, call_next):
    p = request.url.path
    if request.method == 'POST' and p.startswith('/api') and p != '/api/xaisa/explain' and not p.startswith('/api/zk/'):
        who = request.client.host if request.client else '?'
        q, now = hits[who], time.time()
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return JSONResponse({'detail': 'Rate limit reached: 100 requests per minute. Try again shortly.'}, 429)
        q.append(now)
    return await call_next(request)


# ---------------------------------------------------------------- live state

@app.get('/api/state')
def state():
    return _json(dict(snapshot=engine.latest, history=list(engine.history), params=engine.params,
                      scenarios={k: v['label'] for k, v in SCENARIOS.items()},
                      transitions=list(engine.transitions), events=engine.store.events(60),
                      model=engine.advisor.meta, kbr_states=kbr.STATES, ticks_stored=engine.store.tick_count(),
                      advisor_offline=engine.advisor_offline, oqsi_weights=engine.oqsi_bias,
                      retraining=engine.retraining, adaptation=engine.adaptation_stats()))


@app.get('/api/kbr/adaptation')
def kbr_adaptation():
    return _json(engine.adaptation_stats())


@app.get('/api/oqsi/weights')
def oqsi_weights():
    from . import oqsi
    return dict(weights=engine.oqsi_bias, default=oqsi.DEFAULT_BIAS, range=oqsi.BIAS_RANGE)


@app.put('/api/oqsi/weights')
def oqsi_weights_set(body: dict):
    try:
        return _json(engine.set_oqsi_bias(body))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post('/api/xaisa/offline')
def advisor_offline(body: dict):
    engine.set_advisor_offline(body.get('offline', True))
    return dict(offline=engine.advisor_offline)


@app.get('/api/xaisa/retrain')
def retrain_status():
    return _json(engine.retraining)


@app.post('/api/xaisa/retrain')
async def retrain(body: dict = None):
    body = body or {}
    if getattr(engine, '_retrain_busy', False):
        raise HTTPException(409, 'A retrain is already running.')
    engine._retrain_busy = True
    try:
        kw = {k: body[k] for k in ('seed', 'n', 'label_noise') if k in body}
        return _json(await asyncio.to_thread(engine.retrain, **kw))
    finally:
        engine._retrain_busy = False


@app.post('/api/mac/rollback')
def mac_rollback():
    try:
        return _json(engine.rollback_phase())
    except ValueError as e:
        raise HTTPException(409, str(e))


@app.get('/api/backups')
def backup_list():
    return dict(every_hours=BACKUP_EVERY_S / 3600, kept=BACKUPS_KEPT, backups=backups())


@app.post('/api/backups')
async def backup_create():
    return _json(await asyncio.to_thread(backup_now, 'manual'))


@app.post('/api/params')
async def params(body: dict):
    return engine.set_params(**body)


@app.post('/api/scenario/{name}')
def scenario(name: str):
    if name not in SCENARIOS:
        raise HTTPException(404, f'Unknown scenario "{name}"')
    return engine.set_scenario(name)


@app.post('/api/kbr/override')
def override(body: dict):
    engine.set_override(body.get('value'))
    return {'override': engine.override}


@app.get('/api/events')
def events(limit: int = 100):
    return engine.store.events(limit)


@app.post('/api/qkd/run')
def qkd_run(body: dict):
    """One-off BB84 run with a longer photon trace for the channel view."""
    p = engine.params
    _, _, s = qkd.run(n=int(body.get('n', 4096)), distance_km=float(body.get('distance_km', p['distance_km'])),
                      noise=float(body.get('noise', p['noise'])), eve=float(body.get('eve', p['eve'])), trace_len=40)
    return _json(s)


@app.get('/api/qkd/sweep')
def qkd_sweep(noise: float = 0.01, eve: float = 0.0):
    """Key rate and QBER against distance, 10 real BB84 runs."""
    out = []
    for d in (5, 20, 40, 60, 80, 100, 120, 140, 160, 180):
        _, _, s = qkd.run(n=4096, distance_km=d, noise=noise, eve=eve, trace_len=0)
        out.append(dict(distance_km=d, qber=s['qber'], key_rate_bps=s['key_rate_bps'], aborted=s['aborted']))
    return out


# --------------------------------------------------------------------- files

@app.get('/api/files')
def files():
    return engine.store.files()


@app.get('/api/files/{fid}/envelope')
def envelope(fid: str):
    path = engine.store.file_path(fid)
    if not path.exists():
        raise HTTPException(404, 'No file with that id')
    with open(path, 'rb') as fh:                         # v4: read the header only, never the whole file
        if fh.read(6) == b'XQSO4\n':
            hl = int.from_bytes(fh.read(4), 'big')
            h = json.loads(fh.read(hl))
            body = path.stat().st_size - 10 - hl
            return dict(format='v4 streaming envelope', header=h, chunks=h['n_chunks'],
                        chunk_bytes=h['chunk'], ciphertext_and_signature_bytes=body)
    info, raw = engine.store.file_get(fid)
    env = json.loads(raw)
    env['ct'] = env['ct'][:96] + '...'
    env['sig'] = env['sig'][:96] + '...'
    return env


# ------------------------------------------------------------------- advisor

@app.post('/api/xaisa/explain')
def explain(body: dict):
    f = {k: float(body[k]) for k in xaisa.FEATURES}
    t = time.perf_counter()
    e = engine.explain(f)
    e['latency_ms'] = (time.perf_counter() - t) * 1e3
    return _json(e)


@app.post('/api/xaisa/verify')
def explain_verify(body: dict):
    return engine.verify_explanation(body)


@app.get('/api/audit')
def audit(limit: int = 50):
    return engine.store.audit_list(limit)


@app.get('/api/audit/verify')
def audit_verify():
    return engine.store.audit_verify(engine.signer)


@app.get('/api/audit/{digest}')
def audit_get(digest: str):
    r = engine.store.audit_get(digest)
    if not r:
        raise HTTPException(404, 'No audit record with that hash')
    return r


@app.post('/api/audit/tamper')
def audit_tamper():
    id_, original = engine.store.audit_tamper()
    if id_ is None:
        raise HTTPException(400, 'The audit log is empty')
    # The demo's undo must survive a restart, or a demo edit becomes a permanent break in the log.
    (DATA / 'tamper_backup.json').write_text(json.dumps(dict(id=id_, original=original)))
    return dict(tampered=id_)


@app.post('/api/audit/restore')
def audit_restore():
    f = DATA / 'tamper_backup.json'
    if f.exists():
        b = json.loads(f.read_text())
        engine.store.audit_restore(b['id'], b['original'])
        f.unlink()
    return engine.store.audit_verify(engine.signer)


# ---------------------------------------------------------------------- ARV

def _base_features():
    return engine.features(engine.latest['qkd']) if engine.latest else None


@app.post('/api/arv/telemetry')
def arv_telemetry():
    return _json(defense.telemetry_injection(engine.advisor, _base_features(), engine.params['distance_km']))


@app.post('/api/arv/evasion')
def arv_evasion(body: dict):
    return _json(defense.evasion(engine.advisor, trials=min(int(body.get('trials', 500)), 5000),
                                 eps=float(body.get('eps', 0.1))))


@app.post('/api/arv/poisoning')
async def arv_poisoning(body: dict):
    return _json(await asyncio.to_thread(defense.poisoning, engine.advisor, float(body.get('rate', 0.15))))


@app.get('/api/arv/robustness')
def arv_robustness():
    return _json(defense.robustness_curve(engine.advisor))


# --------------------------------------------------------- zero-knowledge hub

def _zk_call(fn, *a):
    try:
        return fn(*a)
    except KeyError as e:
        raise HTTPException(404, f'Unknown {e}')
    except PermissionError as e:
        raise HTTPException(403, str(e))


@app.get('/api/zk/agents')
def zk_agents():
    return zk.public_agents()


@app.get('/api/zk/proof')
def zk_proof():
    return zk.proof()


@app.post('/api/zk/register')
def zk_register(body: dict):
    return _zk_call(zk.register, body)


@app.get('/api/zk/directory/{party}')
def zk_directory(party: str):
    return _zk_call(zk.directory_json, party)


@app.get('/api/zk/device/{device_id}')
def zk_device(device_id: str):
    return _zk_call(zk.device, device_id)


@app.get('/api/zk/revocations')
def zk_revocations():
    return sorted(zk.revoked)


@app.post('/api/zk/relay')
def zk_relay(wire: dict):
    return dict(relayed=zk.relay(wire))


@app.get('/api/zk/inbox/{device_id}')
def zk_inbox(device_id: str, wait: float = 0):
    return zk.inbox(device_id, min(max(wait, 0), 10))


@app.get('/api/zk/tap/{wire_id}')
def zk_tap(wire_id: str):
    w = zk.tap_index.get(wire_id)
    if not w:
        raise HTTPException(404, 'No such wire')
    return w


@app.get('/api/zk/channel')
def zk_channel():
    return _json(engine.channel())


@app.post('/api/zk/decide')
def zk_decide(body: dict):
    return _json(engine.decide(float(body['size_mb']), int(body['sensitivity']), body.get('config')))


@app.post('/api/zk/files')
async def zk_store(request: Request):
    """A device streams its envelope here. The hub writes ciphertext to disk as it arrives and
    never holds a whole file in memory."""
    from .content import MAX_UPLOAD
    try:
        meta = json.loads(base64.b64decode(request.headers['x-meta']))
    except (KeyError, ValueError):
        raise HTTPException(400, 'Missing or unreadable X-Meta header')
    fid = uuid.uuid4().hex[:12]
    path = engine.store.file_path(fid)
    part, n = path.with_suffix('.part'), 0
    try:
        with open(part, 'wb') as fh:
            async for chunk in request.stream():
                n += len(chunk)
                if n > MAX_UPLOAD + 2 ** 20:
                    raise HTTPException(413, 'Envelope too large')
                fh.write(chunk)
        part.replace(path)
    finally:
        part.unlink(missing_ok=True)
    return _json(await asyncio.to_thread(zk.store_file, fid, meta, n))


@app.get('/api/zk/files/{fid}/raw')
def zk_file_raw(fid: str):
    path = engine.store.file_path(fid)
    if not path.exists():
        raise HTTPException(404, 'No file with that id')
    return FileResponse(path, media_type='application/octet-stream')


@app.post('/api/zk/files/{fid}/delete')
def zk_file_delete(fid: str, body: dict):
    if body.get('token') != zk.token:
        raise HTTPException(403, 'Only the owner\'s device can replace its files.')
    engine.store.file_delete(fid)
    return dict(deleted=fid)


@app.post('/api/zk/decrypted')
def zk_decrypted(body: dict):
    engine.store.audit('decrypt', dict(file=body['file'], device=body['device'], ok=body['ok'],
                                       zero_knowledge=True), engine.signer)                  # SEC-08
    return dict(ok=True)


@app.post('/api/zk/heartbeat')
def zk_heartbeat(body: dict):
    a = zk.agents.get(body['device_id'])
    if a:
        from .zk import fingerprint
        zk.heartbeats.append(dict(device=body['device_id'], identity=a['party'], city=body['city'], ts=time.time(),
                                  accepted=fingerprint(a['dsa_pk']) not in zk.revoked))
    return dict(ok=True)


# ---------------------------------------------------------------- incidents

@app.get('/api/incidents')
def incident_list():
    return _json(dict(catalogue=incidents.catalogue_view(), active=engine.incident_view(engine.incident),
                      history=list(engine.incident_history)))


@app.post('/api/incidents')
async def incident_start(body: dict):
    kind = body.get('kind')
    if kind not in incidents.CATALOGUE:
        raise HTTPException(404, f'Unknown drill "{kind}"')
    try:
        return _json(await asyncio.to_thread(engine.start_incident, kind))
    except (ValueError, RuntimeError) as e:
        raise HTTPException(409, str(e))


@app.post('/api/incidents/{iid}/actions/{action}')
async def incident_act(iid: str, action: str):
    try:
        return _json(await asyncio.to_thread(engine.incident_action, iid, action))
    except (ValueError, RuntimeError) as e:
        raise HTTPException(409, str(e))


@app.post('/api/incidents/{iid}/close')
def incident_close(iid: str):
    try:
        return _json(engine.close_incident(iid))
    except (ValueError, RuntimeError) as e:
        raise HTTPException(409, str(e))


# ---------------------------------------------------------------------- MAC

@app.get('/api/mac')
def mac_sim(velocity: float = 1.0, rollback_at: int | None = None):
    return _json(mac.simulate(velocity=velocity, rollback_at=rollback_at))


# ------------------------------------------------------------------ socket

@app.websocket('/ws')
async def ws(sock: WebSocket):
    await sock.accept()
    clients.add(sock)
    try:
        if engine.latest:
            await sock.send_json(dict(type='tick', snapshot=_json(engine.latest)))
        while True:
            await sock.receive_text()
    except WebSocketDisconnect:
        clients.discard(sock)


if DIST.exists():
    app.mount('/', StaticFiles(directory=DIST, html=True), name='dashboard')
