"""X-QSO MCP server: lets an LLM operate the running X-QSO platform.

Every tool calls the live X-QSO API, so the LLM and the dashboard share one
system: a drill the LLM starts shows up on the dashboard, and the reverse.

    python mcp_server/server.py            (stdio, for Claude Code / Desktop)

Environment: XQSO_URL (default http://127.0.0.1:8000).
"""

import base64
import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Literal

import httpx
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError    # messages reach the LLM; other errors are hidden
from mcp.types import ToolAnnotations

BASE = os.environ.get('XQSO_URL', 'http://127.0.0.1:8000').rstrip('/')
ROOT = Path(__file__).resolve().parents[1]
CYCLE_S = 1.5
def _tls_context():
    """For https:// URLs: trust the local X-QSO CA, and present a client certificate when
    the platform runs with --mtls. Defaults to the certificates in data/tls/."""
    import ssl
    certs = ROOT / 'data' / 'tls'
    ctx = ssl.create_default_context(cafile=os.environ.get('XQSO_CA', str(certs / 'ca.crt')))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    cert = os.environ.get('XQSO_CLIENT_CERT', str(certs / 'client.crt'))
    if Path(cert).exists():
        ctx.load_cert_chain(cert, os.environ.get('XQSO_CLIENT_KEY', str(certs / 'client.key')))
    return ctx


http = httpx.Client(base_url=BASE, timeout=120, verify=_tls_context() if BASE.startswith('https') else True)
logging.getLogger('httpx').setLevel(logging.WARNING)      # keep the MCP client's log readable

READ = ToolAnnotations(read_only_hint=True, open_world_hint=False)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
RISKY = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=False)

mcp = MCPServer(
    name='xqso-mcp',
    title='X-QSO Quantum Security Orchestrator',
    version='3.0',
    instructions="""X-QSO is a working simulation of a security platform that blends quantum key distribution
(BB84 on Qiskit) with post-quantum cryptography (ML-KEM-768, ML-DSA-65) into AES-256 keys. An XGBoost
advisor with exact SHAP explanations recommends one of four crypto configurations. A control cycle runs
every 1.5 s; all numbers are measured live.

Key terms: QBER = quantum bit error rate (BB84 aborts above 11%); KBR = share of each key from the
quantum channel; OQSI = 0-100 security score; QPCV = physics check on sensor telemetry.

Incident response workflow:
1. list_drills, then start_drill(kind). 2. get_drill shows live checks, timeline and available responses.
3. Investigate first (responses of kind 'investigate'), then apply fixes with run_drill_action.
4. Call wait_for_drill to let cycles pass; a drill resolves only when every live check passes for
   3 consecutive cycles after a fix. If it stays open, read the failing checks and adjust.
Some obvious responses are wrong on purpose (for example rekeying a stolen device before revoking it).

Keys live on device agents (Alice's phone, Bob's phone, Bob's vault), not on the hub. File and message
tools act through those devices, and each device must first be unlocked with sign_in_device using the
passcode the user gives you (ask; never guess). A new device also needs its one-time setup code. Drills
that use devices (stolen_device, key_rotation, message_replay, rsa_break) need allow_drills on those devices
first. verify_zero_knowledge shows what the hub actually holds.

If a tool says the platform is not running, call start_platform first.""",
)


# ------------------------------------------------------------------ helpers

class PlatformDown(ToolError):
    pass


def _req(method, path, **kw):
    try:
        r = http.request(method, path, **kw)
    except httpx.TransportError:
        raise PlatformDown(f'X-QSO is not running at {BASE}. Call start_platform first.')
    if r.status_code >= 400:
        try:
            detail = r.json().get('detail')
        except Exception:
            detail = r.text[:300]
        raise ToolError(f'X-QSO returned {r.status_code}: {detail}')
    return r


def get(path, **params):
    return _req('GET', path, params=params).json()


def post(path, body=None, **kw):
    return _req('POST', path, json=body if body is not None else {}, **kw).json()


# Device agents hold every user key (zero-knowledge hub). File and message tools act as the
# owner of a device and call its agent directly, so plaintext never passes through the hub.
agent_http = httpx.Client(timeout=300, verify=_tls_context() if BASE.startswith('https') else True)
device_tokens = {}            # device_id -> owner session token from sign_in_device
DEVICE_NAMES = {'alice': "Alice's phone", 'bob': "Bob's phone", 'bob-vault': "Bob's vault"}


def _agent(party):
    for a in get('/api/zk/agents'):
        if a['party'] == party and a['current'] and not a['revoked']:
            return a
    raise ToolError(f'{party} has no enrolled device right now (a replacement may still be enrolling).')


def _areq(party, method, path, **kw):
    a = _agent(party)
    try:
        tok = device_tokens.get(a['device_id'])
        headers = {**kw.pop('headers', {}), **({'Authorization': f'Bearer {tok}'} if tok else {})}
        r = agent_http.request(method, a.get('url', f"http://127.0.0.1:{a['port']}") + path, headers=headers, **kw)
    except httpx.TransportError:
        raise ToolError(f"{a['device_id']} is not answering on port {a['port']}.")
    if r.status_code == 401:
        device_tokens.pop(a['device_id'], None)
        raise ToolError(f"{DEVICE_NAMES[party]} ({a['device_id']}) is locked. Ask the user for its passcode, "
                           f"then call sign_in_device(party='{party}', passcode=...). Never guess passcodes.")
    if r.status_code >= 400:
        try:
            detail = r.json().get('detail')
        except Exception:
            detail = r.text[:300]
        raise ToolError(f"{a['device_id']} returned {r.status_code}: {detail}")
    return r


def _round(x, d=4):
    return round(x, d) if isinstance(x, float) else x


def _summary(s):
    """Compact view of one control-cycle snapshot."""
    if not s:
        return None
    q, k, o, e = s['qkd'], s['kbr'], s['oqsi'], s['advisor']
    out = dict(
        cycle=s['tick'],
        quantum_channel=dict(qber=_round(q['qber']), key_rate_bps=round(q['key_rate_bps']),
                             secret_bits=q['final_bits'], aborted=q['aborted'], abort_reason=q['reason'] or None,
                             distance_km=q['distance_km'], route=s['params'].get('path')),
        sensor_check=dict(passed=s['qpcv']['valid'], findings=s['qpcv']['findings']),
        key_blend=dict(quantum_share=_round(k['kbr']), state=k['state'], allowed_range=k['band'],
                       action=k['action'], quantum_bytes=s['key']['n_qkd'], override=s['override']),
        security_score=dict(oqsi=round(o['score'], 1), band=o['band'],
                            weights={a: _round(b, 3) for a, b in o['weights'].items()}),
        advisor=dict(recommendation=e['recommendation'], confidence=_round(e['confidence'], 3),
                     agreement=e['ensemble']['agreement'], escalate=e['escalate'],
                     flags=e['consistency_flags'], reasons=[r['text'] for r in e['reasons']]),
        device=dict(cpu=round(s['device']['cpu'], 1), memory=round(s['device']['memory'], 1)),
        active_faults=s.get('faults', []),
    )
    inc = s.get('incident')
    if inc and inc['status'] not in ('resolved', 'closed'):
        out['active_drill'] = dict(kind=inc['kind'], title=inc['title'], status=inc['status'])
    return out


def _drill(inc, timeline=12):
    if not inc:
        return None
    return dict(
        id=inc['id'], kind=inc['kind'], title=inc['title'], severity=inc['severity'], status=inc['status'],
        what_happened=inc['what'],
        time_to_detect_s=_round(inc['ttd_s'], 2), time_to_resolve_s=_round(inc['ttr_s'], 2),
        verification=f"{inc['good_cycles']} of {inc['need_cycles']} clean cycles",
        checks=[dict(check=c['label'], passing=c['ok'], value=c['value']) for c in inc['criteria']],
        responses=[dict(action=a['id'], label=a['label'], kind=a['kind'], effect=a['detail'], used=a['done'])
                   for a in inc['actions']],
        in_progress=inc['pending'],
        timeline=[dict(cycle=t['tick'], kind=t['kind'], text=t['text']) for t in inc['timeline'][-timeline:]],
    )


def _active():
    return get('/api/incidents')['active']


# ----------------------------------------------------------------- platform

@mcp.tool(annotations=WRITE)
def start_platform(wait_seconds: int = 90) -> dict:
    """Start the X-QSO platform (API + dashboard) if it is not already running, and wait until it answers."""
    try:
        get('/api/state')
        return dict(running=True, url=BASE, started=False)
    except PlatformDown:
        pass
    py = ROOT / '.venv' / 'Scripts' / 'python.exe'                  # Python 3.13 / OpenSSL 3.5: PQ TLS
    py = py if py.exists() else Path(sys.executable)
    # XQSO_START_FLAGS e.g. "--mtls"; an https:// URL implies at least --tls.
    flags = os.environ.get('XQSO_START_FLAGS', '--tls' if BASE.startswith('https') else '').split()
    if sys.platform == 'win32':
        # MCP clients put this server in a Job Object that kills every child when the
        # session ends. Creating the process through WMI places it outside that job,
        # so the platform (and the dashboard) keeps running for the user.
        cmd = f'"{py}" "{ROOT / "run.py"}" ' + ' '.join(flags)
        ps = (f"Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments "
              f"@{{CommandLine='{cmd}'; CurrentDirectory='{ROOT}'}} | Out-Null")
        subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', ps], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    else:
        subprocess.Popen([str(py), str(ROOT / 'run.py'), *flags], cwd=ROOT, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, start_new_session=True)
    deadline = time.time() + wait_seconds
    while time.time() < deadline:
        time.sleep(2)
        try:
            get('/api/state')
            return dict(running=True, url=BASE, started=True)
        except PlatformDown:
            continue
    raise ToolError(f'X-QSO did not answer within {wait_seconds} s. Check {ROOT / "run.py"} manually.')


@mcp.tool(annotations=READ)
def get_status() -> dict:
    """Live state of the system from the latest 1.5 s control cycle: quantum channel, sensor check,
    key blend, security score, advisor decision with reasons, device load, and any active drill."""
    st = get('/api/state')
    return dict(summary=_summary(st['snapshot']), scenario=st['params']['scenario'],
                advisor_model=st['model'], cycles_stored=st['ticks_stored'])


@mcp.tool(annotations=READ)
def get_events(limit: int = 20) -> list[dict]:
    """Recent events (state changes, alerts, operator actions), newest first."""
    return [dict(time=time.strftime('%H:%M:%S', time.localtime(e['ts'])), severity=e['severity'],
                 kind=e['kind'], message=e['message']) for e in get('/api/events', limit=limit)]


# ----------------------------------------------------------- scenario setup

@mcp.tool(annotations=WRITE)
def set_scenario(name: Literal['clean', 'longhaul', 'tap', 'eavesdropper', 'stressed', 'threat', 'spoof']) -> dict:
    """Switch the live simulation to a preset condition: clean metro link, long-haul fibre, partial tap,
    full intercept-resend, device under load, threat elevated, or spoofed telemetry."""
    post(f'/api/scenario/{name}')
    time.sleep(CYCLE_S * 2)
    return _summary(get('/api/state')['snapshot'])


@mcp.tool(annotations=WRITE)
def set_conditions(distance_km: float | None = None, channel_noise: float | None = None,
                   eavesdropper_fraction: float | None = None, threat_level: int | None = None,
                   device_load_percent: float | None = None, battery_percent: float | None = None,
                   spoof_sensor: bool | None = None, data_sensitivity: int | None = None) -> dict:
    """Tune the live simulation by hand. noise and eavesdropper_fraction are 0-1; threat_level 0-3
    (low, guarded, elevated, critical); data_sensitivity 1-5. Returns the state two cycles later."""
    body = {k: v for k, v in dict(distance_km=distance_km, noise=channel_noise, eve=eavesdropper_fraction,
                                  threat=threat_level, cpu_base=device_load_percent, battery=battery_percent,
                                  spoof=spoof_sensor, sensitivity=data_sensitivity).items() if v is not None}
    if not body:
        raise ToolError('Give at least one condition to change.')
    post('/api/params', body)
    time.sleep(CYCLE_S * 2)
    return _summary(get('/api/state')['snapshot'])


@mcp.tool(annotations=WRITE)
def set_blend_override(quantum_share: float | None = None) -> dict:
    """Emergency manual override of the quantum share of each key (clamped to 0.05-0.95).
    Pass nothing to clear it. A QKD abort always takes precedence."""
    return post('/api/kbr/override', dict(value=quantum_share))


# ------------------------------------------------------------ quantum layer

@mcp.tool(annotations=READ)
def run_bb84(distance_km: float | None = None, noise: float | None = None, eavesdropper_fraction: float | None = None,
             show_photons: bool = False) -> dict:
    """Run one real BB84 exchange (4,096 photons on Qiskit Aer) outside the control loop and return
    its statistics: QBER, sifting, CASCADE leak, secret bits, key rate, what Eve learned."""
    body = {k: v for k, v in dict(distance_km=distance_km, noise=noise, eve=eavesdropper_fraction).items()
            if v is not None}
    s = post('/api/qkd/run', body)
    if not show_photons:
        s.pop('trace', None)
    return {k: _round(v) for k, v in s.items()}


@mcp.tool(annotations=READ)
def sweep_key_rate(noise: float = 0.01, eavesdropper_fraction: float = 0.0) -> list[dict]:
    """Key rate and QBER from 5 to 180 km (ten real BB84 runs). Takes a few seconds."""
    return [{k: _round(v) for k, v in p.items()} for p in get('/api/qkd/sweep', noise=noise, eve=eavesdropper_fraction)]


# ---------------------------------------------------------- incident drills

@mcp.tool(annotations=READ)
def list_drills() -> dict:
    """Available incident drills grouped by area, the active drill (if any), and recent results."""
    d = get('/api/incidents')
    areas = {}
    for c in d['catalogue']:
        areas.setdefault(c['area'], []).append(dict(kind=c['kind'], title=c['title'], severity=c['severity'],
                                                    scenario=c['what'], responses=[a['id'] for a in c['actions']]))
    return dict(drills=areas, active=_drill(d['active']),
                history=[dict(title=h['title'], status=h['status'], time_to_detect_s=_round(h['ttd_s'], 2),
                              time_to_resolve_s=_round(h['ttr_s'], 2),
                              responses=[a['label'] for a in h['actions_taken']]) for h in d['history'][:10]])


@mcp.tool(annotations=WRITE)
def start_drill(kind: Literal['fibre_tap', 'sensor_spoof', 'fibre_drift', 'detector_blinding', 'device_overload',
                              'stolen_device', 'key_rotation', 'message_replay', 'forged_telemetry', 'poisoned_batch',
                              'advisor_drift', 'audit_tamper', 'rsa_break']) -> dict:
    """Inject a real fault into the running system. Only one drill can be open at a time. Returns the drill
    after two cycles, usually already detected."""
    post('/api/incidents', dict(kind=kind))
    time.sleep(CYCLE_S * 2)
    return _drill(_active())


@mcp.tool(annotations=READ)
def get_drill(timeline_entries: int = 12) -> dict | None:
    """The current drill: status, live checks (what is still failing and why), available responses,
    work in progress, and the timeline with evidence."""
    return _drill(_active(), timeline_entries)


@mcp.tool(annotations=WRITE)
def run_drill_action(action: str) -> dict:
    """Apply one response to the open drill (use the 'action' ids from get_drill). Investigate responses
    return findings; fixes change the simulation. Some fixes take several cycles."""
    inc = _active()
    if not inc or inc['status'] in ('resolved', 'closed'):
        raise ToolError('No drill is open. Call start_drill first.')
    after = _drill(post(f'/api/incidents/{inc["id"]}/actions/{action}'))
    after['result'] = after['timeline'][-1]['text'] if after['timeline'] else None
    return after


@mcp.tool(annotations=READ)
def wait_for_drill(max_seconds: int = 30, until: Literal['resolved', 'any_change'] = 'resolved') -> dict:
    """Let control cycles pass, then return the drill. Stops early when the drill resolves (or, with
    until='any_change', when its status or checks change). Use this after applying a fix."""
    first = _active()
    if not first:
        raise ToolError('No drill to wait for.')
    sig = lambda d: (d['status'], tuple(c['ok'] for c in d['criteria']))
    start, deadline = sig(first), time.time() + max(3, min(max_seconds, 120))
    cur = first
    while time.time() < deadline:
        time.sleep(CYCLE_S)
        cur = _active()
        if cur['status'] in ('resolved', 'closed'):
            break
        if until == 'any_change' and sig(cur) != start:
            break
    out = _drill(cur)
    out['waited_s'] = round(max(3, min(max_seconds, 120)) - max(deadline - time.time(), 0), 1)
    return out


@mcp.tool(annotations=RISKY)
def end_drill() -> dict:
    """End the open drill without a verified fix. Clears its faults and restores the baseline."""
    inc = _active()
    if not inc:
        raise ToolError('No drill is open.')
    return _drill(post(f'/api/incidents/{inc["id"]}/close'))


# --------------------------------------------------------------------- files

CONFIGS = Literal['CLASSICAL', 'POST_QUANTUM', 'QUANTUM_HYBRID', 'MAXIMUM_QUANTUM']


@mcp.tool(annotations=WRITE)
def encrypt_file(path: str | None = None, text: str | None = None, name: str | None = None,
                 configuration: CONFIGS | None = None) -> dict:
    """Encrypt a local file (path) or a piece of text (text + name) on Alice's device for Bob's vault.
    Leave configuration empty to let the advisor decide. The hub receives only the ciphertext.
    Returns the decision, reasons and step timings."""
    if path:
        p = Path(path).expanduser()
        if not p.is_file():
            raise ToolError(f'No file at {p}')
        data, name = p.read_bytes(), name or p.name
    elif text is not None:
        data, name = text.encode(), name or 'note.txt'
    else:
        raise ToolError('Give either path or text.')
    params = dict(name=name)
    if configuration:
        params['config'] = configuration
    r = _areq('alice', 'POST', '/files/encrypt', params=params, content=data).json()
    return dict(file_id=r['id'], name=r['name'], size=r['size'], configuration=r['config'],
                advisor_recommended=r['recommended'], overridden=r['overridden'], note=r['failover'],
                quantum_bytes=r['n_qkd'], sensitivity=r['sensitivity'],
                narrative=r['explanation']['narrative'], audit=r['audit']['audit_hash'],
                total_ms=round(r['total_ms'], 1), sender=r['sender'], recipient=r['recipient'],
                steps=[dict(step=s['label'], ms=round(s['ms'], 1), detail=s['detail']) for s in r['steps']])


@mcp.tool(annotations=READ)
def list_files() -> list[dict]:
    """Encrypted files stored by the hub (ciphertext only) and which device can open each."""
    return [dict(file_id=f['id'], name=f['name'], size=f['size'], configuration=f['meta']['config'],
                 recipient=f['meta'].get('recipient'),
                 quantum_share=f['meta']['kbr'], added=time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(f['ts'])))
            for f in get('/api/files')]


@mcp.tool(annotations=WRITE)
def decrypt_file(file_id: str, save_to: str | None = None) -> dict:
    """Decrypt a stored file on Bob's vault, the only device holding the keys: verifies the ML-DSA
    signature, rebuilds the key, checks the digest. Saves to save_to if given; otherwise returns a text
    preview when the content is text."""
    r = _areq('bob-vault', 'POST', f'/files/{file_id}/decrypt')
    checks = json.loads(r.headers.get('X-Checks', '[]'))
    out = dict(file_id=file_id, bytes=len(r.content), checks=checks)
    if save_to:
        Path(save_to).expanduser().write_bytes(r.content)
        out['saved_to'] = str(Path(save_to).expanduser())
    else:
        try:
            out['preview'] = r.content[:2000].decode('utf-8')
        except UnicodeDecodeError:
            out['preview'] = None
    return out


@mcp.tool(annotations=READ)
def get_envelope(file_id: str) -> dict:
    """What is stored on disk for a file: header, KEM ciphertext, salt, signature (truncated)."""
    return get(f'/api/files/{file_id}/envelope')


# ------------------------------------------------------------------ messages

@mcp.tool(annotations=WRITE)
def send_message(sender: Literal['alice', 'bob'], text: str, corrupt_in_transit: bool = False) -> dict:
    """Send a secure message from the sender's device (BB84 + ML-KEM session, AES-256-GCM, ML-DSA).
    corrupt_in_transit flips one bit on the wire to show tamper detection. Returns the wire as the
    hub saw it and whether the receiving device accepted it."""
    to = 'bob' if sender == 'alice' else 'alice'
    t0 = time.perf_counter()
    r = _areq(sender, 'POST', '/send', json=dict(to=to, text=text, corrupt=corrupt_in_transit)).json()
    ms = (time.perf_counter() - t0) * 1e3
    w = get(f"/api/zk/tap/{r['id']}")
    verdict = None
    for _ in range(12):                                # the receiver polls the relay every 0.5 s
        verdict = next((x for x in _areq(to, 'GET', '/status').json()['received'] if x['id'] == r['id']), None)
        if verdict:
            break
        time.sleep(0.5)
    sid = r['status']['current'].get(to)
    return dict(wire_id=r['id'], from_device=w['from_device'], to_device=w['to_device'],
                ciphertext_bytes=len(base64.b64decode(w['ct'])), signature_bytes=len(base64.b64decode(w['sig'])),
                send_ms=round(ms, 1), delivered=verdict['ok'] if verdict else None,
                error=verdict['reason'] if verdict else 'receiver has not picked it up yet',
                session=next((s for s in r['status']['sessions'] if s['id'] == sid), None))


@mcp.tool(annotations=READ)
def get_messages(party: Literal['alice', 'bob'] = 'bob', limit: int = 10) -> dict:
    """Messages as one person's device holds them (newest last), with its sessions and last rotation result."""
    d = _areq(party, 'GET', '/inbox', params=dict(limit=limit)).json()
    st = d['status']
    return dict(device=d['device_id'], last_rotation=st['last_rotation'], rotate_limit=st['rotate_limit'],
                sessions=st['sessions'],
                messages=[dict(direction=m['direction'], peer=m.get('peer'), text=m.get('text'), ok=m.get('ok', True),
                               error=m.get('error'), origin=m.get('origin')) for m in d['messages']])


@mcp.tool(annotations=WRITE)
def rotate_session_keys() -> dict:
    """Rotate Alice's session with Bob now (fresh BB84 + ML-KEM with key confirmation), run on Alice's device."""
    st = _areq('alice', 'POST', '/rekey', json=dict(peer='bob')).json()
    return dict(last_rotation=st['last_rotation'], current_session=st['current'].get('bob'))


@mcp.tool(annotations=WRITE)
def sign_in_device(party: Literal['alice', 'bob', 'bob-vault'], passcode: str, setup_code: str | None = None) -> dict:
    """Unlock one person's device with the passcode its owner gave you. Needed before reading or sending
    messages (alice / bob), encrypting files (alice) or decrypting them (bob-vault), and it unseals a device
    whose keys are locked at rest after a restart. A new device also needs its one-time setup_code (the user
    reads it from the device's SETUP-CODE.txt) and the passcode must be at least 8 characters. Ask the user
    for codes and passcodes; never guess or read them yourself."""
    a = _agent(party)
    r = agent_http.post(a.get('url', f"http://127.0.0.1:{a['port']}") + '/owner/login',
                        json=dict(passcode=passcode, setup_code=setup_code))
    if r.status_code >= 400:
        raise ToolError(f"{DEVICE_NAMES[party]}: {r.json().get('detail')}")
    j = r.json()
    device_tokens[a['device_id']] = j['token']
    return dict(device=a['device_id'], signed_in=True, passcode_created=j['created'],
                expires_in_hours=round(j['expires_in'] / 3600, 1))


@mcp.tool(annotations=WRITE)
def allow_drills(party: Literal['alice', 'bob', 'bob-vault'], minutes: int = 60) -> dict:
    """As the signed-in owner, let incident drills act on this device for a while (0 turns it off, max 240).
    Drills on messaging and files need it on the devices they use; without it the hub can do nothing to them."""
    st = _areq(party, 'POST', '/owner/drills', json=dict(minutes=minutes)).json()
    return dict(device=st['device_id'], drills_allowed=st['drills_allowed'],
                until=time.strftime('%H:%M:%S', time.localtime(st['drills_until'])) if st['drills_until'] else None)


@mcp.tool(annotations=WRITE)
def retrain_advisor() -> dict:
    """Train a new advisor ensemble beside the live one and promote it only if it passes every check
    (probe accuracy, exact SHAP sums, restricted-data safety, agreement, consistency flags). Takes ~10-60 s."""
    r = post('/api/xaisa/retrain')
    return dict(promoted=r['promoted'], checks=r['checks'], seconds=r['seconds'],
                candidate=r['candidate_version'], live=r['live_version'])


@mcp.tool(annotations=RISKY)
def set_advisor_offline(offline: bool) -> dict:
    """Simulate an AI advisor outage (or end it). While offline, the written policy decides and every
    decision is marked for review; encryption keeps working."""
    return post('/api/xaisa/offline', dict(offline=offline))


@mcp.tool(annotations=WRITE)
def set_score_weights(qkd: float = 1.0, pqc: float = 1.0, context: float = 1.0) -> dict:
    """Per-deployment weighting of the security score's quantum, post-quantum and context terms
    (each x0.25-4; 1/1/1 is the PRD default). Signed into the audit log."""
    return _req('PUT', '/api/oqsi/weights', json=dict(qkd=qkd, pqc=pqc, context=context)).json()


@mcp.tool(annotations=RISKY)
def rollback_migration_phase() -> dict:
    """Roll the live PQC migration back one phase (for a step that broke something). Signed into the audit log."""
    return post('/api/mac/rollback')


@mcp.tool(annotations=WRITE)
def backup_now() -> dict:
    """Back up the hub (database, encrypted files, own keys) and re-verify the copy's audit chain.
    Backups also run every 6 hours; list_backups shows them."""
    return post('/api/backups')


@mcp.tool(annotations=READ)
def list_backups() -> dict:
    """Recent hub backups with their verification result."""
    return get('/api/backups')


@mcp.tool(annotations=READ)
def verify_zero_knowledge() -> dict:
    """Check that the hub holds no user keys: what it stores, plus each device agent and its key fingerprint."""
    return dict(hub=get('/api/zk/proof'), devices=get('/api/zk/agents'))


# ------------------------------------------------------------------- advisor

@mcp.tool(annotations=READ)
def explain_decision(qber: float | None = None, key_rate_bps: float | None = None,
                     channel_loss_db: float | None = None, cpu_percent: float | None = None,
                     memory_percent: float | None = None, file_size_mb: float | None = None,
                     sensitivity: int | None = None, threat_level: int | None = None,
                     latency_ms: float | None = None, migration_phase: int | None = None,
                     user_trust: int | None = None, compliance_required: bool | None = None) -> dict:
    """Ask the AI advisor what it would recommend in a situation. Unset inputs use live values.
    Returns the recommendation, confidence, all four class probabilities, the 5-model vote,
    plain-language reasons and exact SHAP values for all 12 inputs."""
    import math
    f = dict(get('/api/state')['snapshot']['advisor']['features'])
    given = dict(qber_normalized=None if qber is None else min(qber / 0.25, 1.0),
                 key_rate_log=None if key_rate_bps is None else math.log10(key_rate_bps + 1),
                 channel_loss_db=channel_loss_db, device_cpu_percent=cpu_percent,
                 device_memory_percent=memory_percent, file_size_mb=file_size_mb,
                 data_sensitivity_level=sensitivity, threat_level_encoded=threat_level,
                 network_latency_ms=latency_ms, migration_phase=migration_phase, user_trust_level=user_trust,
                 compliance_required=None if compliance_required is None else int(compliance_required))
    f.update({k: v for k, v in given.items() if v is not None})
    e = post('/api/xaisa/explain', f)
    return dict(recommendation=e['recommendation'], configuration=e['config'], confidence=_round(e['confidence'], 3),
                probabilities={k: _round(v, 3) for k, v in e['probabilities'].items()},
                ensemble_votes=e['ensemble']['votes'], needs_human_review=e['escalate'],
                consistency_flags=e['consistency_flags'], narrative=e['narrative'],
                shap_values={k: _round(v, 3) for k, v in e['shap_values'].items()},
                latency_ms=_round(e['latency_ms'], 1))


# --------------------------------------------------------------------- audit

@mcp.tool(annotations=READ)
def verify_audit_log() -> dict:
    """Verify every audit record: SHA3-256 fingerprints, chain links and ML-DSA signatures."""
    return get('/api/audit/verify')


@mcp.tool(annotations=READ)
def list_audit(limit: int = 20) -> list[dict]:
    """Recent audit records (decisions, files, drills) with their fingerprints."""
    return [dict(id=r['id'], kind=r['kind'], fingerprint=r['hash'],
                 time=time.strftime('%H:%M:%S', time.localtime(r['ts'])),
                 decision=r['record'].get('recommendation') or r['record'].get('config') or r['record'].get('title'))
            for r in get('/api/audit', limit=limit)]


@mcp.tool(annotations=READ)
def get_audit_record(fingerprint: str) -> dict:
    """Full audit record by its SHA3-256 fingerprint."""
    return get(f'/api/audit/{fingerprint}')


# ------------------------------------------------------- attacks, migration

@mcp.tool(annotations=READ)
def run_attack(kind: Literal['telemetry_spoof', 'evasion', 'poisoning', 'robustness'],
               perturbation_budget: float = 0.1, targets: int = 1000, poison_rate: float = 0.15) -> dict | list:
    """Run an adversarial experiment against the live models and protocol, with and without defences.
    telemetry_spoof: fake QBER sensor during a tap. evasion: bounded input manipulation toward classical crypto.
    poisoning: relabelled training data before retraining. robustness: output change versus input budget."""
    if kind == 'telemetry_spoof':
        return post('/api/arv/telemetry')
    if kind == 'evasion':
        return post('/api/arv/evasion', dict(eps=perturbation_budget, trials=targets))
    if kind == 'poisoning':
        return post('/api/arv/poisoning', dict(rate=poison_rate))
    return get('/api/arv/robustness')


@mcp.tool(annotations=READ)
def simulate_migration(speed: float = 1.0, rollback_at_month: int | None = None, include_months: bool = False) -> dict:
    """Simulate a 30-month RSA-to-PQC migration: false alarms and attacks caught by a standard detector
    versus migration-aware calibration (MAC)."""
    params = dict(velocity=speed)
    if rollback_at_month is not None:
        params['rollback_at'] = rollback_at_month
    d = get('/api/mac', **params)
    out = dict(summary={k: _round(v) for k, v in d['summary'].items()})
    if include_months:
        out['months'] = [dict(month=r['month'], phase=r['phase'], pqc_share=_round(r['observed_ratio'], 3),
                              false_alarms_standard=_round(r['fp_naive'], 3), false_alarms_mac=_round(r['fp_mac'], 3),
                              caught_mac=_round(r['tpr_mac'], 3)) for r in d['rows']]
    return out


@mcp.tool(annotations=WRITE)
def set_migration_month(month: int) -> dict:
    """Move the live system to a month of the PQC migration (0-30). The advisor uses the phase as an input."""
    post('/api/params', dict(migration_month=max(0, min(30, month))))
    return dict(migration_month=month)


# -------------------------------------------------------------------- prompts

@mcp.prompt(title='Respond to an incident drill')
def incident_response(drill: str = 'stolen_device') -> str:
    """Run one incident drill end to end and write a short report."""
    return f"""Run the X-QSO incident drill "{drill}" as an on-call security engineer.

1. Call get_status to record the baseline.
2. Call start_drill with kind="{drill}". Note how it was detected and how long it took.
3. Run every response of kind "investigate" first and read the findings.
4. Decide on fixes. Think about order: some responses only work after others, and some obvious
   ones do not work. Apply one fix at a time with run_drill_action.
5. Call wait_for_drill. If the drill is still open, read the failing checks, explain why, and adjust.
6. When it resolves, call verify_audit_log and get_events.
7. Report: what happened, how it was detected (with the evidence), what you did and why, what did not
   work, time to detect, time to resolve, and one recommendation to prevent a repeat."""


@mcp.prompt(title='Security review of the live system')
def security_review() -> str:
    """Review the live system and report risks."""
    return """Review the live X-QSO system.
Call get_status, get_events, verify_audit_log, verify_zero_knowledge, list_files, get_messages and simulate_migration.
Report: current security score and why; whether the quantum channel and sensors are trustworthy;
any stored files that rely on RSA; message session health and key rotation; audit log integrity;
migration readiness. End with the three most important actions, most urgent first."""


@mcp.prompt(title='Run every drill')
def drill_campaign() -> str:
    """Run all incident drills one after another and compare the results."""
    return """Call list_drills. For each drill, run the incident_response procedure (start, investigate,
fix, wait, verify). Only one drill can be open at a time, so finish each before starting the next.
At the end, produce a table: drill, detected by, time to detect, responses that worked, responses
that did not, time to resolve. Then list the three weakest areas of the system."""


if __name__ == '__main__':
    mcp.run()
